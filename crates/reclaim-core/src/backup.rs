use std::cell::RefCell;
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use chrono::{Local, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;
use walkdir::WalkDir;
use zeroize::{Zeroize, Zeroizing};

use crate::checksum::{
    format_checksums, sha256_bytes, sha256_file, write_checksums, ChecksumEntry, ChecksumError,
};
pub use crate::checksum::{
    verify_backup_integrity, verify_copied_binaries_checksums_in_dir,
    BINARIES_CHECKSUMS_ENC_FILENAME, BINARIES_CHECKSUMS_FILENAME, BINARIES_CHECKSUMS_FILE_ID,
};
use crate::crypto::{CryptoError, RecoveryKey, VaultCrypto, CHUNK_SIZE, CIPHER_NAME, KDF_NAME};
use crate::exclusions::ExclusionRules;
use crate::models::{
    DiscoveredItem, HardwareDriverEntry, ItemCategory, Manifest, ManifestEntry, OsCompat, OsInfo,
    PackageEntry, Sensitivity, SkippedFile, VaultHeader,
};
use crate::path_safety::{
    clear_readonly_attribute, clear_readonly_recursively, is_reparse_point_dir,
    is_symlink_or_junction_path, is_windows_reserved_device_name, read_bounded_bytes,
    to_windows_extended_if_drive_anchored, verify_existing_file_inside_root, windows_long_path,
    write_and_sync_bytes, ContainedPathError, MAX_MANIFEST_BYTES, MAX_VAULT_HEADER_BYTES,
};

pub const MANIFEST_FORMAT_VERSION: u32 = 1;
pub const VAULT_HEADER_FILENAME: &str = "vault_header.json";
pub const MANIFEST_FILENAME: &str = "manifest.json";
pub const MANIFEST_ENC_FILENAME: &str = "manifest.json.enc";
pub const CHECKSUMS_FILENAME: &str = "checksums.sha256";
pub const CHECKSUMS_ENC_FILENAME: &str = "checksums.sha256.enc";
pub const RESTORE_GUIDE_FILENAME: &str = "RESTORE_GUIDE.md";
pub const RESTORE_GUIDE_ENC_FILENAME: &str = "RESTORE_GUIDE.md.enc";

#[derive(Debug, Error)]
pub enum BackupError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("checksum error: {0}")]
    Checksum(#[from] ChecksumError),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("backup cancelled")]
    Cancelled,
    #[error("backup destination already exists: {0}")]
    DestinationExists(PathBuf),
    #[error("recovery key required to unlock encrypted backup")]
    KeyRequired,
    #[error("invalid recovery key for this vault")]
    InvalidRecoveryKey,
    #[error("invalid vault header: {0}")]
    InvalidVaultHeader(String),
}

#[derive(Debug, Clone)]
pub struct BackupArtifact {
    pub item_id: String,
    pub item_name: String,
    pub category: ItemCategory,
    pub relative_payload_path: String,
    pub restore_target: String,
    pub bytes: Vec<u8>,
    pub os_compat: OsCompat,
    pub sensitivity: Sensitivity,
    pub requires_admin: bool,
    pub restore_phase: u8,
}

impl Drop for BackupArtifact {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

#[derive(Debug, Clone)]
pub struct BackupRequest {
    pub destination_root: PathBuf,
    pub backup_folder_name: Option<String>,
    pub source_os: OsInfo,
    pub items: Vec<DiscoveredItem>,
    pub packages: Vec<PackageEntry>,
    pub hardware_drivers: Vec<HardwareDriverEntry>,
    pub extra_artifacts: Vec<BackupArtifact>,
    pub manual_checklist: Vec<String>,
    pub user_note: Option<String>,
    pub exclusion_rules: ExclusionRules,
    pub item_exclude_patterns: BTreeMap<String, Vec<String>>,
    pub encrypt: bool,
    pub recovery_key: Option<RecoveryKey>,
    pub copy_binaries: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupProgress {
    pub current_item: String,
    pub current_path: String,
    pub files_processed: u64,
    pub total_files_estimated: u64,
    pub bytes_processed: u64,
    pub total_bytes_estimated: u64,
}

#[derive(Debug, Clone)]
pub struct BackupResult {
    pub backup_dir: PathBuf,
    pub vault_header: VaultHeader,
    pub manifest: Manifest,
    pub recovery_key: Option<RecoveryKey>,
    pub checksums_path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct BackupInspection {
    pub backup_dir: PathBuf,
    pub vault_header: VaultHeader,
    pub manifest: Manifest,
    pub checksums_path: PathBuf,
}

struct StagingGuard {
    path: PathBuf,
    armed: bool,
}

impl StagingGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        let long_path = windows_long_path(&self.path);
        if self.armed && long_path.exists() {
            clear_readonly_recursively(&self.path);
            let _ = fs::remove_dir_all(&long_path);
        }
    }
}

fn validate_backup_folder_name(name: &str) -> Result<(), BackupError> {
    if name.is_empty()
        || name.trim().is_empty()
        || name == "."
        || name == ".."
        || name.ends_with('.')
        || name.ends_with(' ')
        || name.contains('/')
        || name.contains('\\')
        || name.contains(':')
        || name.chars().any(char::is_control)
        || is_windows_reserved_device_name(name)
        || is_reclaim_staging_component(name)
    {
        return Err(BackupError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid backup_folder_name: '{name}'"),
        )));
    }
    let mut comps = Path::new(name).components();
    if !matches!(
        (comps.next(), comps.next()),
        (Some(std::path::Component::Normal(_)), None)
    ) {
        return Err(BackupError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid backup_folder_name: '{name}'"),
        )));
    }
    Ok(())
}

pub fn execute_backup(
    req: &BackupRequest,
    cancel: &AtomicBool,
    is_cloud_only: &(dyn Fn(&Path) -> bool + Sync),
    on_progress: &(dyn Fn(BackupProgress) + Sync),
) -> Result<BackupResult, BackupError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(BackupError::Cancelled);
    }

    if let Some(custom_name) = req.backup_folder_name.as_deref() {
        validate_backup_folder_name(custom_name)?;
    }

    fs::create_dir_all(windows_long_path(&req.destination_root))?;

    let created_at = Utc::now();
    let local_created_at = created_at.with_timezone(&Local);
    let backup_id = Uuid::new_v4().to_string();
    let folder_name = req.backup_folder_name.clone().unwrap_or_else(|| {
        format!(
            "ReclaimBackup_{}",
            local_created_at.format("%Y-%m-%d_%H%M%S")
        )
    });
    validate_backup_folder_name(&folder_name)?;
    let final_dir = req.destination_root.join(&folder_name);
    if windows_long_path(&final_dir).exists() {
        return Err(BackupError::DestinationExists(final_dir));
    }

    let staging_dir = req
        .destination_root
        .join(format!(".reclaim_staging_{backup_id}"));
    fs::create_dir_all(windows_long_path(&staging_dir))?;
    let mut staging_guard = StagingGuard::new(staging_dir.clone());
    let norm_dest_root = normalize_path_components_for_containment(&req.destination_root);
    let norm_staging_dir = normalize_path_components_for_containment(&staging_dir);
    let norm_final_dir = extend_normalized_components(&norm_dest_root, Path::new(&folder_name));
    let dest_is_root = is_filesystem_root_components(&norm_dest_root);

    let (recovery_key, crypto) = if req.encrypt {
        let key = req
            .recovery_key
            .clone()
            .unwrap_or_else(RecoveryKey::generate);
        let salt = VaultCrypto::generate_salt();
        let vault_crypto = VaultCrypto::new(&key, salt);
        fs::create_dir_all(windows_long_path(&staging_dir.join("vault")))?;
        (Some(key), Some(vault_crypto))
    } else {
        fs::create_dir_all(windows_long_path(&staging_dir.join("payload")))?;
        (None, None)
    };

    let total_files_estimated: u64 = req
        .items
        .iter()
        .map(|i| i.file_count)
        .sum::<u64>()
        .saturating_add(req.extra_artifacts.len() as u64);
    let total_bytes_estimated: u64 = req
        .items
        .iter()
        .map(|i| i.size_bytes)
        .sum::<u64>()
        .saturating_add(
            req.extra_artifacts
                .iter()
                .map(|a| a.bytes.len() as u64)
                .sum::<u64>(),
        );

    let mut manifest_entries: Vec<ManifestEntry> = Vec::new();
    let mut skipped_files: Vec<SkippedFile> = Vec::new();
    let mut checksum_entries: Vec<ChecksumEntry> = Vec::new();
    let mut used_item_dirs: HashSet<(String, String)> = HashSet::new();
    let mut used_payload_paths: HashSet<String> = HashSet::new();
    let mut files_processed: u64 = 0;
    let mut bytes_processed: u64 = 0;

    for item in &req.items {
        if cancel.load(Ordering::Relaxed) {
            return Err(BackupError::Cancelled);
        }

        let item_patterns = req
            .item_exclude_patterns
            .get(&item.id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let bucket = payload_bucket(item.category);
        let safe_item_id = allocate_unique_item_dir(bucket, &item.id, &mut used_item_dirs);
        let uses_mappings = !item.source_mappings.is_empty();
        let sources: Vec<(&str, &str)> = if uses_mappings {
            item.source_mappings
                .iter()
                .map(|m| (m.source_path.as_str(), m.restore_target.as_str()))
                .collect()
        } else {
            item.source_paths
                .iter()
                .map(|s| (s.as_str(), item.restore_target.as_str()))
                .collect()
        };
        let multi_source = sources.len() > 1;

        for (src_idx, (raw_src, target_root)) in sources.into_iter().enumerate() {
            if cancel.load(Ordering::Relaxed) {
                return Err(BackupError::Cancelled);
            }

            let src_path = PathBuf::from(raw_src);
            let long_src = windows_long_path(&src_path);
            let meta = match fs::symlink_metadata(&long_src) {
                Ok(m) => m,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    skipped_files.push(SkippedFile {
                        path: raw_src.to_string(),
                        reason: "source_not_found".to_string(),
                        locking_processes: Vec::new(),
                    });
                    continue;
                }
                Err(err) => {
                    skipped_files.push(SkippedFile {
                        path: raw_src.to_string(),
                        reason: classify_io_error(&err),
                        locking_processes: Vec::new(),
                    });
                    continue;
                }
            };

            if is_symlink_or_junction_path(&src_path, &meta) {
                skipped_files.push(SkippedFile {
                    path: raw_src.to_string(),
                    reason: "symlink_skipped".to_string(),
                    locking_processes: Vec::new(),
                });
                continue;
            }

            let norm_src = normalize_path_components_for_containment(&src_path);
            if is_self_referential_source(
                &norm_src,
                &norm_dest_root,
                &norm_staging_dir,
                &norm_final_dir,
                dest_is_root,
            ) {
                return Err(BackupError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "refusing self-referential backup source inside destination or staging directory: {raw_src}"
                    ),
                )));
            }

            if meta.is_file() {
                if is_cloud_only(&src_path) {
                    skipped_files.push(SkippedFile {
                        path: raw_src.to_string(),
                        reason: "cloud_only_placeholder".to_string(),
                        locking_processes: Vec::new(),
                    });
                    continue;
                }

                let file_size = meta.len();
                if req.exclusion_rules.should_exclude_in_context(
                    &src_path,
                    &src_path,
                    false,
                    file_size,
                    item_patterns,
                    item.category,
                ) {
                    continue;
                }

                let file_name = src_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("file");
                let candidate_payload = if multi_source {
                    format!("payload/{bucket}/{safe_item_id}/{src_idx}_{file_name}")
                } else {
                    format!("payload/{bucket}/{safe_item_id}/{file_name}")
                };
                let rel_payload =
                    allocate_unique_payload_path(candidate_payload, &mut used_payload_paths);
                let entry_restore_target = if target_root.ends_with('\\')
                    || target_root.ends_with('/')
                    || (!uses_mappings && multi_source)
                {
                    join_restore_target(target_root, Path::new(file_name))
                } else {
                    target_root.to_string()
                };

                process_source_file(
                    &staging_dir,
                    crypto.as_ref(),
                    item,
                    &src_path,
                    file_size,
                    rel_payload,
                    entry_restore_target,
                    &mut manifest_entries,
                    &mut skipped_files,
                    &mut checksum_entries,
                    &mut files_processed,
                    &mut bytes_processed,
                )?;

                on_progress(BackupProgress {
                    current_item: item.name.clone(),
                    current_path: raw_src.to_string(),
                    files_processed,
                    total_files_estimated,
                    bytes_processed,
                    total_bytes_estimated,
                });
            } else if meta.is_dir() {
                if is_screenshots_dir(&src_path)
                    && is_steam_context(&src_path)
                    && req
                        .exclusion_rules
                        .exceeds_steam_screenshot_cap(dir_metadata_size(&src_path))
                {
                    continue;
                }

                let rules = &req.exclusion_rules;
                let walk_root = to_windows_extended_if_drive_anchored(&src_path);
                let walk_root_for_filter = walk_root.clone();
                let logical_root_for_filter = src_path.clone();
                let skipped_nested = RefCell::new(Vec::<SkippedFile>::new());

                {
                    let walker = WalkDir::new(&walk_root).follow_links(false).into_iter();
                    let filtered = walker.filter_entry(|e| {
                        if e.depth() == 0 {
                            return true;
                        }
                        let logical_path = e
                            .path()
                            .strip_prefix(&walk_root_for_filter)
                            .map(|rel| logical_root_for_filter.join(rel))
                            .unwrap_or_else(|_| e.path().to_path_buf());
                        if e.file_type().is_symlink() {
                            skipped_nested.borrow_mut().push(SkippedFile {
                                path: logical_path.to_string_lossy().into_owned(),
                                reason: "symlink_skipped".to_string(),
                                locking_processes: Vec::new(),
                            });
                            return false;
                        }
                        if e.file_type().is_dir() {
                            if is_reparse_point_dir(e.path()) {
                                skipped_nested.borrow_mut().push(SkippedFile {
                                    path: logical_path.to_string_lossy().into_owned(),
                                    reason: "symlink_skipped".to_string(),
                                    locking_processes: Vec::new(),
                                });
                                return false;
                            }
                            if e.file_name()
                                .to_str()
                                .is_some_and(is_reclaim_staging_component)
                            {
                                return false;
                            }
                            let entry_norm = match e.path().strip_prefix(&walk_root_for_filter) {
                                Ok(rel) => extend_normalized_components(&norm_src, rel),
                                Err(_) => normalize_path_components_for_containment(&logical_path),
                            };
                            if should_skip_walk_dir_for_containment(
                                &entry_norm,
                                &norm_src,
                                &norm_dest_root,
                                &norm_staging_dir,
                                &norm_final_dir,
                                dest_is_root,
                            ) {
                                return false;
                            }
                            return !should_exclude_dir(
                                rules,
                                &logical_root_for_filter,
                                &logical_path,
                                item_patterns,
                                item.category,
                            );
                        }
                        true
                    });

                    for walk_res in filtered {
                        if cancel.load(Ordering::Relaxed) {
                            return Err(BackupError::Cancelled);
                        }

                        let dir_entry = match walk_res {
                            Ok(e) => e,
                            Err(err) => {
                                let err_path = err
                                    .path()
                                    .map(|p| {
                                        p.strip_prefix(&walk_root)
                                            .map(|rel| src_path.join(rel))
                                            .unwrap_or_else(|_| p.to_path_buf())
                                            .to_string_lossy()
                                            .into_owned()
                                    })
                                    .unwrap_or_else(|| raw_src.to_string());
                                skipped_files.push(SkippedFile {
                                    path: err_path,
                                    reason: err.to_string(),
                                    locking_processes: Vec::new(),
                                });
                                continue;
                            }
                        };

                        if !dir_entry.file_type().is_file() {
                            continue;
                        }

                        let entry_path = dir_entry.path();
                        let rel_sub = match entry_path.strip_prefix(&walk_root) {
                            Ok(r) => r,
                            Err(_) => continue,
                        };
                        let logical_entry_path = src_path.join(rel_sub);

                        if is_cloud_only(&logical_entry_path) {
                            skipped_files.push(SkippedFile {
                                path: logical_entry_path.to_string_lossy().into_owned(),
                                reason: "cloud_only_placeholder".to_string(),
                                locking_processes: Vec::new(),
                            });
                            continue;
                        }

                        let file_size = match dir_entry.metadata() {
                            Ok(m) => m.len(),
                            Err(err) => {
                                skipped_files.push(SkippedFile {
                                    path: logical_entry_path.to_string_lossy().into_owned(),
                                    reason: err.to_string(),
                                    locking_processes: Vec::new(),
                                });
                                continue;
                            }
                        };

                        if rules.should_exclude_in_context(
                            &src_path,
                            &logical_entry_path,
                            false,
                            file_size,
                            item_patterns,
                            item.category,
                        ) {
                            continue;
                        }

                        let rel_sub_posix = path_to_posix(rel_sub);
                        let candidate_payload = if multi_source {
                            format!("payload/{bucket}/{safe_item_id}/src_{src_idx}/{rel_sub_posix}")
                        } else {
                            format!("payload/{bucket}/{safe_item_id}/{rel_sub_posix}")
                        };
                        let rel_payload = allocate_unique_payload_path(
                            candidate_payload,
                            &mut used_payload_paths,
                        );
                        let entry_restore_target = join_restore_target(target_root, rel_sub);

                        process_source_file(
                            &staging_dir,
                            crypto.as_ref(),
                            item,
                            &logical_entry_path,
                            file_size,
                            rel_payload,
                            entry_restore_target,
                            &mut manifest_entries,
                            &mut skipped_files,
                            &mut checksum_entries,
                            &mut files_processed,
                            &mut bytes_processed,
                        )?;

                        on_progress(BackupProgress {
                            current_item: item.name.clone(),
                            current_path: logical_entry_path.to_string_lossy().into_owned(),
                            files_processed,
                            total_files_estimated,
                            bytes_processed,
                            total_bytes_estimated,
                        });
                    }
                }
                skipped_files.extend(skipped_nested.into_inner());
            }
        }
    }

    for artifact in &req.extra_artifacts {
        if cancel.load(Ordering::Relaxed) {
            return Err(BackupError::Cancelled);
        }

        let rel_payload = allocate_unique_payload_path(
            artifact.relative_payload_path.replace('\\', "/"),
            &mut used_payload_paths,
        );
        let sha256 = sha256_bytes(&artifact.bytes);
        let size_bytes = artifact.bytes.len() as u64;

        let vault_file_id = if let Some(vault_crypto) = crypto.as_ref() {
            let file_id = Uuid::new_v4().to_string();
            let vault_rel = format!("vault/{file_id}.enc");
            let encrypted = vault_crypto.encrypt_bytes(&artifact.bytes, &file_id)?;
            write_and_sync_bytes(&staging_dir.join(&vault_rel), &encrypted)?;
            checksum_entries.push(ChecksumEntry {
                sha256: sha256.clone(),
                relative_path: vault_rel,
            });
            Some(file_id)
        } else {
            write_and_sync_bytes(&staging_dir.join(&rel_payload), &artifact.bytes)?;
            checksum_entries.push(ChecksumEntry {
                sha256: sha256.clone(),
                relative_path: rel_payload.clone(),
            });
            None
        };

        manifest_entries.push(ManifestEntry {
            id: Uuid::new_v4().to_string(),
            item_id: artifact.item_id.clone(),
            item_name: artifact.item_name.clone(),
            category: artifact.category,
            relative_payload_path: rel_payload,
            vault_file_id,
            source_path: String::new(),
            restore_target: artifact.restore_target.clone(),
            size_bytes,
            sha256,
            os_compat: artifact.os_compat,
            sensitivity: artifact.sensitivity,
            requires_admin: artifact.requires_admin,
            restore_phase: artifact.restore_phase,
            process_names: Vec::new(),
            is_directory: false,
        });

        files_processed += 1;
        bytes_processed = bytes_processed.saturating_add(size_bytes);
    }

    if cancel.load(Ordering::Relaxed) {
        return Err(BackupError::Cancelled);
    }

    let manifest = Manifest {
        format_version: MANIFEST_FORMAT_VERSION,
        backup_id,
        created_at,
        source_os: req.source_os.clone(),
        encrypted: req.encrypt,
        user_note: req.user_note.clone(),
        entries: manifest_entries,
        packages: req.packages.clone(),
        hardware_drivers: req.hardware_drivers.clone(),
        skipped_files,
        manual_checklist: req.manual_checklist.clone(),
        total_bytes: bytes_processed,
        total_files: files_processed,
    };

    let vault_header = match crypto.as_ref() {
        Some(vault_crypto) => vault_crypto.build_vault_header_at(
            MANIFEST_FORMAT_VERSION,
            req.source_os.summary(),
            created_at,
        ),
        None => VaultHeader {
            format_version: MANIFEST_FORMAT_VERSION,
            encrypted: false,
            kdf: None,
            cipher: None,
            salt: None,
            key_check_tag: None,
            created_at,
            source_os_summary: req.source_os.summary(),
        },
    };

    let header_bytes = serde_json::to_vec_pretty(&vault_header)?;
    let header_path = staging_dir.join(VAULT_HEADER_FILENAME);
    write_and_sync_bytes(&header_path, &header_bytes)?;
    checksum_entries.push(ChecksumEntry {
        sha256: sha256_bytes(&header_bytes),
        relative_path: VAULT_HEADER_FILENAME.to_string(),
    });

    let manifest_bytes = Zeroizing::new(serde_json::to_vec_pretty(&manifest)?);
    let manifest_sha = sha256_bytes(&manifest_bytes);
    let guide_text = Zeroizing::new(generate_restore_guide(&manifest));
    let guide_bytes = guide_text.as_bytes();
    let guide_sha = sha256_bytes(guide_bytes);

    let checksums_filename = if let Some(vault_crypto) = crypto.as_ref() {
        let enc_manifest = vault_crypto.encrypt_bytes(&manifest_bytes, MANIFEST_FILENAME)?;
        write_and_sync_bytes(&staging_dir.join(MANIFEST_ENC_FILENAME), &enc_manifest)?;
        checksum_entries.push(ChecksumEntry {
            sha256: manifest_sha,
            relative_path: MANIFEST_ENC_FILENAME.to_string(),
        });

        let enc_guide = vault_crypto.encrypt_bytes(guide_bytes, RESTORE_GUIDE_FILENAME)?;
        write_and_sync_bytes(&staging_dir.join(RESTORE_GUIDE_ENC_FILENAME), &enc_guide)?;
        checksum_entries.push(ChecksumEntry {
            sha256: guide_sha,
            relative_path: RESTORE_GUIDE_ENC_FILENAME.to_string(),
        });

        let checksums_text = Zeroizing::new(format_checksums(&checksum_entries));
        let enc_checksums =
            vault_crypto.encrypt_bytes(checksums_text.as_bytes(), CHECKSUMS_FILENAME)?;
        write_and_sync_bytes(&staging_dir.join(CHECKSUMS_ENC_FILENAME), &enc_checksums)?;
        CHECKSUMS_ENC_FILENAME
    } else {
        write_and_sync_bytes(&staging_dir.join(MANIFEST_FILENAME), &manifest_bytes)?;
        checksum_entries.push(ChecksumEntry {
            sha256: manifest_sha,
            relative_path: MANIFEST_FILENAME.to_string(),
        });

        write_and_sync_bytes(&staging_dir.join(RESTORE_GUIDE_FILENAME), guide_bytes)?;
        checksum_entries.push(ChecksumEntry {
            sha256: guide_sha,
            relative_path: RESTORE_GUIDE_FILENAME.to_string(),
        });

        write_checksums(&staging_dir.join(CHECKSUMS_FILENAME), &checksum_entries)?;
        CHECKSUMS_FILENAME
    };

    let mut binary_checksum_entries: Vec<ChecksumEntry> = Vec::new();
    let mut seen_copied_binaries: HashSet<String> = HashSet::new();
    for binary in &req.copy_binaries {
        let long_bin = windows_long_path(binary);
        if long_bin.is_file() {
            if let Some(name) = binary.file_name().and_then(|n| n.to_str()) {
                if name.is_empty()
                    || name.contains('/')
                    || name.contains('\\')
                    || name.contains(':')
                    || is_windows_reserved_device_name(name)
                {
                    continue;
                }
                if !seen_copied_binaries.insert(name.to_lowercase()) {
                    continue;
                }
                let dst = staging_dir.join(name);
                let bin_hash = copy_and_sync_binary_file(binary, &dst)?;
                let _ = clear_readonly_attribute(&dst);
                binary_checksum_entries.push(ChecksumEntry {
                    sha256: bin_hash,
                    relative_path: name.to_string(),
                });
            }
        }
    }

    if !binary_checksum_entries.is_empty() {
        let binaries_text = format_checksums(&binary_checksum_entries);
        if let Some(vault_crypto) = crypto.as_ref() {
            let enc_binaries =
                vault_crypto.encrypt_bytes(binaries_text.as_bytes(), BINARIES_CHECKSUMS_FILE_ID)?;
            write_and_sync_bytes(
                &staging_dir.join(BINARIES_CHECKSUMS_ENC_FILENAME),
                &enc_binaries,
            )?;
        } else {
            write_and_sync_bytes(
                &staging_dir.join(BINARIES_CHECKSUMS_FILENAME),
                binaries_text.as_bytes(),
            )?;
        }
    }

    if cancel.load(Ordering::Relaxed) {
        return Err(BackupError::Cancelled);
    }

    rename_staging_with_retry(&staging_dir, &final_dir)?;
    staging_guard.disarm();

    let checksums_path = final_dir.join(checksums_filename);
    Ok(BackupResult {
        backup_dir: final_dir,
        vault_header,
        manifest,
        recovery_key,
        checksums_path,
    })
}

fn copy_and_sync_binary_file(src: &Path, dst: &Path) -> std::io::Result<String> {
    let long_src = windows_long_path(src);
    let long_dst = windows_long_path(dst);
    let src_file = File::open(&long_src)?;
    let dst_file = File::create(&long_dst)?;
    let mut reader = BufReader::with_capacity(CHUNK_SIZE, src_file);
    let mut writer = BufWriter::with_capacity(CHUNK_SIZE, dst_file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; CHUNK_SIZE];

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        writer.write_all(&buf[..n])?;
    }

    writer.flush()?;
    writer.get_ref().sync_all()?;
    Ok(hex::encode(hasher.finalize()))
}

fn read_contained_backup_file_bytes(
    backup_dir: &Path,
    filename: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, BackupError> {
    let canonical_root = fs::canonicalize(windows_long_path(backup_dir))?;
    let path = backup_dir.join(filename);
    let safe_path = match verify_existing_file_inside_root(backup_dir, &canonical_root, &path) {
        Ok(p) => p,
        Err(ContainedPathError::Missing) => {
            return Err(BackupError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("backup metadata file not found: {filename}"),
            )));
        }
        Err(ContainedPathError::Unsafe(msg)) => {
            return Err(BackupError::InvalidVaultHeader(format!(
                "unsafe metadata file '{filename}': {msg}"
            )));
        }
        Err(ContainedPathError::Io(err)) => return Err(BackupError::Io(err)),
    };
    Ok(read_bounded_bytes(&safe_path, max_bytes)?)
}

pub fn read_vault_header(backup_dir: &Path) -> Result<VaultHeader, BackupError> {
    let raw = read_contained_backup_file_bytes(
        backup_dir,
        VAULT_HEADER_FILENAME,
        MAX_VAULT_HEADER_BYTES,
    )?;
    let header: VaultHeader = serde_json::from_slice(&raw)?;
    validate_vault_header(&header)?;
    Ok(header)
}

pub fn unlock_vault_crypto(
    header: &VaultHeader,
    recovery_key: &RecoveryKey,
) -> Result<VaultCrypto, BackupError> {
    validate_vault_header(header)?;
    if !header.encrypted {
        return Err(BackupError::InvalidVaultHeader(
            "backup is not encrypted".to_string(),
        ));
    }
    let salt = header
        .salt
        .as_deref()
        .ok_or_else(|| BackupError::InvalidVaultHeader("missing salt".to_string()))?;
    let key_check_tag = header
        .key_check_tag
        .as_deref()
        .ok_or_else(|| BackupError::InvalidVaultHeader("missing key_check_tag".to_string()))?;

    let crypto = VaultCrypto::from_salt_hex(recovery_key, salt)?;
    if !crypto.verify_check_tag(key_check_tag) {
        return Err(BackupError::InvalidRecoveryKey);
    }
    Ok(crypto)
}

fn validate_vault_header(header: &VaultHeader) -> Result<(), BackupError> {
    if header.format_version != MANIFEST_FORMAT_VERSION {
        return Err(BackupError::InvalidVaultHeader(format!(
            "unsupported format_version {}",
            header.format_version
        )));
    }
    if header.encrypted {
        if header.kdf.as_deref() != Some(KDF_NAME) {
            return Err(BackupError::InvalidVaultHeader(format!(
                "unsupported kdf {:?}",
                header.kdf
            )));
        }
        if header.cipher.as_deref() != Some(CIPHER_NAME) {
            return Err(BackupError::InvalidVaultHeader(format!(
                "unsupported cipher {:?}",
                header.cipher
            )));
        }
        if header.salt.is_none() {
            return Err(BackupError::InvalidVaultHeader("missing salt".to_string()));
        }
        if header.key_check_tag.is_none() {
            return Err(BackupError::InvalidVaultHeader(
                "missing key_check_tag".to_string(),
            ));
        }
    }
    Ok(())
}

pub fn inspect_backup(
    backup_dir: &Path,
    recovery_key: Option<&RecoveryKey>,
) -> Result<BackupInspection, BackupError> {
    let vault_header = read_vault_header(backup_dir)?;

    if vault_header.encrypted {
        let key = recovery_key.ok_or(BackupError::KeyRequired)?;
        let crypto = unlock_vault_crypto(&vault_header, key)?;
        let enc_manifest = read_contained_backup_file_bytes(
            backup_dir,
            MANIFEST_ENC_FILENAME,
            MAX_MANIFEST_BYTES,
        )?;
        let manifest_bytes =
            Zeroizing::new(crypto.decrypt_bytes(&enc_manifest, MANIFEST_FILENAME)?);
        let manifest: Manifest = serde_json::from_slice(&manifest_bytes)?;
        if !manifest.encrypted {
            return Err(BackupError::InvalidVaultHeader(
                "manifest encrypted flag does not match vault_header".to_string(),
            ));
        }
        if manifest.format_version != MANIFEST_FORMAT_VERSION {
            return Err(BackupError::InvalidVaultHeader(format!(
                "unsupported manifest format_version {}",
                manifest.format_version
            )));
        }
        Ok(BackupInspection {
            backup_dir: backup_dir.to_path_buf(),
            vault_header,
            manifest,
            checksums_path: backup_dir.join(CHECKSUMS_ENC_FILENAME),
        })
    } else {
        if recovery_key.is_some() {
            return Err(BackupError::InvalidVaultHeader(
                "recovery key provided for backup reporting encrypted=false".to_string(),
            ));
        }
        let manifest_bytes = Zeroizing::new(read_contained_backup_file_bytes(
            backup_dir,
            MANIFEST_FILENAME,
            MAX_MANIFEST_BYTES,
        )?);
        let manifest: Manifest = serde_json::from_slice(&manifest_bytes)?;
        if manifest.encrypted {
            return Err(BackupError::InvalidVaultHeader(
                "manifest encrypted flag does not match vault_header".to_string(),
            ));
        }
        if manifest.format_version != MANIFEST_FORMAT_VERSION {
            return Err(BackupError::InvalidVaultHeader(format!(
                "unsupported manifest format_version {}",
                manifest.format_version
            )));
        }
        Ok(BackupInspection {
            backup_dir: backup_dir.to_path_buf(),
            vault_header,
            manifest,
            checksums_path: backup_dir.join(CHECKSUMS_FILENAME),
        })
    }
}

pub fn generate_restore_guide(manifest: &Manifest) -> String {
    let mut out = String::new();
    out.push_str("# Reclaim Restore Guide\n\n");
    out.push_str(&format!("- **Backup ID:** `{}`\n", manifest.backup_id));
    out.push_str(&format!(
        "- **Created At:** `{}`\n",
        manifest
            .created_at
            .with_timezone(&Local)
            .format("%Y-%m-%d %H:%M:%S %:z")
    ));
    out.push_str(&format!(
        "- **Source OS:** {}\n",
        manifest.source_os.summary()
    ));
    out.push_str(&format!(
        "- **Encrypted:** {}\n",
        if manifest.encrypted {
            "Yes (AES-256-GCM)"
        } else {
            "No"
        }
    ));
    out.push_str(&format!(
        "- **Files / Size:** {} files ({} bytes)\n",
        manifest.total_files, manifest.total_bytes
    ));
    if let Some(note) = &manifest.user_note {
        if !note.trim().is_empty() {
            out.push_str(&format!("- **Note:** {}\n", note.trim()));
        }
    }

    out.push_str("\n## Quick Restore (CLI / Agent)\n\n```powershell\n");
    if manifest.encrypted {
        out.push_str("$env:RECLAIM_KEY = \"XXXX-XXXX-...-XX\"\n");
        out.push_str(".\\reclaim-cli.exe verify . --key-env RECLAIM_KEY --json\n");
        out.push_str(
            ".\\reclaim-cli.exe restore . --phase all --dry-run --key-env RECLAIM_KEY --json\n",
        );
        out.push_str(".\\reclaim-cli.exe restore . --phase all --key-env RECLAIM_KEY --json\n");
    } else {
        out.push_str(".\\reclaim-cli.exe verify . --json\n");
        out.push_str(".\\reclaim-cli.exe restore . --phase all --dry-run --json\n");
        out.push_str(".\\reclaim-cli.exe restore . --phase all --json\n");
    }
    out.push_str("```\n");

    let mut phase_counts: BTreeMap<u8, (usize, u64)> = BTreeMap::new();
    for entry in &manifest.entries {
        let slot = phase_counts.entry(entry.restore_phase).or_insert((0, 0));
        slot.0 += 1;
        slot.1 = slot.1.saturating_add(entry.size_bytes);
    }

    if !phase_counts.is_empty() {
        out.push_str("\n## Restore Phases\n\n");
        for (phase, (count, bytes)) in phase_counts {
            out.push_str(&format!(
                "- Phase {phase}: {count} file(s), {bytes} bytes\n"
            ));
        }
    }

    if !manifest.packages.is_empty() {
        out.push_str(&format!(
            "\n## Packages Recorded\n\n- {} package entries recorded in manifest.\n",
            manifest.packages.len()
        ));
    }

    if !manifest.manual_checklist.is_empty() {
        out.push_str("\n## Manual Checklist\n\n");
        for item in &manifest.manual_checklist {
            out.push_str(&format!("- [ ] {item}\n"));
        }
    }

    if !manifest.skipped_files.is_empty() {
        out.push_str("\n## Skipped Files During Backup\n\n");
        for skipped in &manifest.skipped_files {
            out.push_str(&format!("- `{}` ({})\n", skipped.path, skipped.reason));
        }
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn process_source_file(
    staging_dir: &Path,
    crypto: Option<&VaultCrypto>,
    item: &DiscoveredItem,
    src_path: &Path,
    _file_size: u64,
    rel_payload: String,
    entry_restore_target: String,
    manifest_entries: &mut Vec<ManifestEntry>,
    skipped_files: &mut Vec<SkippedFile>,
    checksum_entries: &mut Vec<ChecksumEntry>,
    files_processed: &mut u64,
    bytes_processed: &mut u64,
) -> Result<(), BackupError> {
    let long_src = windows_long_path(src_path);
    let src_file = match File::open(&long_src) {
        Ok(f) => f,
        Err(err) => {
            skipped_files.push(SkippedFile {
                path: src_path.to_string_lossy().into_owned(),
                reason: classify_io_error(&err),
                locking_processes: Vec::new(),
            });
            return Ok(());
        }
    };

    let (sha256, actual_size, vault_file_id) = if let Some(vault_crypto) = crypto {
        let file_id = Uuid::new_v4().to_string();
        let vault_rel = format!("vault/{file_id}.enc");
        let dst = staging_dir.join(&vault_rel);
        let long_dst = windows_long_path(&dst);
        match encrypt_opened_file(vault_crypto, src_file, &dst, &file_id) {
            Ok((hash, copied)) => {
                checksum_entries.push(ChecksumEntry {
                    sha256: hash.clone(),
                    relative_path: vault_rel,
                });
                (hash, copied, Some(file_id))
            }
            Err(EncryptFileError::SourceIo(err)) => {
                let _ = fs::remove_file(&long_dst);
                skipped_files.push(SkippedFile {
                    path: src_path.to_string_lossy().into_owned(),
                    reason: classify_io_error(&err),
                    locking_processes: Vec::new(),
                });
                return Ok(());
            }
            Err(EncryptFileError::DestIo(err)) => {
                let _ = fs::remove_file(&long_dst);
                return Err(BackupError::Io(err));
            }
            Err(EncryptFileError::Crypto(err)) => {
                let _ = fs::remove_file(&long_dst);
                return Err(BackupError::Crypto(err));
            }
        }
    } else {
        let dst = staging_dir.join(&rel_payload);
        let long_dst = windows_long_path(&dst);
        match copy_and_hash_opened_file(src_file, &dst) {
            Ok((hash, copied)) => {
                checksum_entries.push(ChecksumEntry {
                    sha256: hash.clone(),
                    relative_path: rel_payload.clone(),
                });
                (hash, copied, None)
            }
            Err(CopyError::SourceIo(err)) => {
                let _ = fs::remove_file(&long_dst);
                skipped_files.push(SkippedFile {
                    path: src_path.to_string_lossy().into_owned(),
                    reason: classify_io_error(&err),
                    locking_processes: Vec::new(),
                });
                return Ok(());
            }
            Err(CopyError::DestIo(err)) => return Err(BackupError::Io(err)),
        }
    };

    manifest_entries.push(ManifestEntry {
        id: Uuid::new_v4().to_string(),
        item_id: item.id.clone(),
        item_name: item.name.clone(),
        category: item.category,
        relative_payload_path: rel_payload,
        vault_file_id,
        source_path: src_path.to_string_lossy().into_owned(),
        restore_target: entry_restore_target,
        size_bytes: actual_size,
        sha256,
        os_compat: item.os_compat,
        sensitivity: item.sensitivity,
        requires_admin: item.requires_admin,
        restore_phase: item.restore_phase,
        process_names: item.process_names.clone(),
        is_directory: false,
    });

    *files_processed += 1;
    *bytes_processed = bytes_processed.saturating_add(actual_size);
    Ok(())
}

fn rename_staging_with_retry(staging_dir: &Path, final_dir: &Path) -> std::io::Result<()> {
    let delays_ms = [100u64, 200, 300, 400, 500];
    let src = windows_long_path(staging_dir);
    let dst = windows_long_path(final_dir);
    let mut last_err = None;
    for attempt in 0..=delays_ms.len() {
        match fs::rename(&src, &dst) {
            Ok(()) => return Ok(()),
            Err(err) => {
                let transient = matches!(err.raw_os_error(), Some(5) | Some(32) | Some(33))
                    || err.kind() == std::io::ErrorKind::PermissionDenied;
                if !transient || attempt == delays_ms.len() {
                    return Err(err);
                }
                last_err = Some(err);
                std::thread::sleep(Duration::from_millis(delays_ms[attempt]));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("failed to rename staging directory")))
}

enum CopyError {
    SourceIo(std::io::Error),
    DestIo(std::io::Error),
}

enum EncryptFileError {
    SourceIo(std::io::Error),
    DestIo(std::io::Error),
    Crypto(CryptoError),
}

struct FlaggedReader<R> {
    inner: R,
    source_failed: bool,
    bytes_read: u64,
}

impl<R: Read> Read for FlaggedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.inner.read(buf) {
            Ok(n) => {
                self.bytes_read = self.bytes_read.saturating_add(n as u64);
                Ok(n)
            }
            Err(err) => {
                self.source_failed = true;
                Err(err)
            }
        }
    }
}

fn encrypt_opened_file(
    crypto: &VaultCrypto,
    src_file: File,
    dst: &Path,
    file_id: &str,
) -> Result<(String, u64), EncryptFileError> {
    let long_dst = windows_long_path(dst);
    if let Some(parent) = long_dst.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(EncryptFileError::DestIo)?;
        }
    }
    let dst_file = File::create(&long_dst).map_err(EncryptFileError::DestIo)?;
    let mut reader = FlaggedReader {
        inner: BufReader::with_capacity(CHUNK_SIZE, src_file),
        source_failed: false,
        bytes_read: 0,
    };
    let mut writer = BufWriter::with_capacity(CHUNK_SIZE, dst_file);

    let sha256 = match crypto.encrypt_stream(&mut reader, &mut writer, file_id) {
        Ok(hash) => hash,
        Err(CryptoError::Io(err)) if reader.source_failed => {
            return Err(EncryptFileError::SourceIo(err));
        }
        Err(CryptoError::Io(err)) => return Err(EncryptFileError::DestIo(err)),
        Err(err) => return Err(EncryptFileError::Crypto(err)),
    };

    writer.flush().map_err(EncryptFileError::DestIo)?;
    Ok((sha256, reader.bytes_read))
}

fn copy_and_hash_opened_file(src_file: File, dst: &Path) -> Result<(String, u64), CopyError> {
    let long_dst = windows_long_path(dst);
    if let Some(parent) = long_dst.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(CopyError::DestIo)?;
        }
    }
    let dst_file = File::create(&long_dst).map_err(CopyError::DestIo)?;
    let mut reader = BufReader::with_capacity(CHUNK_SIZE, src_file);
    let mut writer = BufWriter::with_capacity(CHUNK_SIZE, dst_file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; CHUNK_SIZE];
    let mut total_bytes: u64 = 0;

    loop {
        let n = reader.read(&mut buf).map_err(CopyError::SourceIo)?;
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(n as u64);
        hasher.update(&buf[..n]);
        writer.write_all(&buf[..n]).map_err(CopyError::DestIo)?;
    }

    writer.flush().map_err(CopyError::DestIo)?;
    Ok((hex::encode(hasher.finalize()), total_bytes))
}

fn payload_bucket(category: ItemCategory) -> &'static str {
    match category {
        ItemCategory::WindowsSettings => "01_system",
        ItemCategory::AppsToolchains => "02_apps",
        ItemCategory::AppSettingsMods => "03_appdata_roaming",
        ItemCategory::Browsers => "05_browsers",
        ItemCategory::DevAi => "06_dev_and_dotfiles",
        ItemCategory::NetworkVpn | ItemCategory::HardwareDrivers => "08_network_and_hardware",
        ItemCategory::GameSaves => "09_game_saves_and_configs",
        ItemCategory::PersonalCloud => "11_personal_local",
    }
}

fn sanitize_path_segment(input: &str) -> String {
    let sanitized: String = input
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let is_reserved =
        is_windows_reserved_device_name(input) || is_windows_reserved_device_name(&sanitized);
    let base = if sanitized.is_empty() || sanitized.bytes().all(|b| b == b'_') || is_reserved {
        "item".to_string()
    } else {
        sanitized
    };
    if base != input {
        let hash = sha256_bytes(input.as_bytes());
        format!("{base}_{}", &hash[..8])
    } else {
        base
    }
}

fn allocate_unique_item_dir(
    bucket: &str,
    item_id: &str,
    used: &mut HashSet<(String, String)>,
) -> String {
    let initial = sanitize_path_segment(item_id);
    if used.insert((bucket.to_string(), initial.to_lowercase())) {
        return initial;
    }

    let hash = sha256_bytes(item_id.as_bytes());
    let hashed = format!("{initial}_{}", &hash[..8]);
    if used.insert((bucket.to_string(), hashed.to_lowercase())) {
        return hashed;
    }

    let mut suffix = 2usize;
    loop {
        let candidate = format!("{initial}_{suffix}");
        if used.insert((bucket.to_string(), candidate.to_lowercase())) {
            return candidate;
        }
        suffix += 1;
    }
}

fn allocate_unique_payload_path(candidate: String, used: &mut HashSet<String>) -> String {
    if used.insert(candidate.to_lowercase()) {
        return candidate;
    }
    let (prefix, name) = match candidate.rsplit_once('/') {
        Some((p, n)) => (Some(p), n),
        None => (None, candidate.as_str()),
    };
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s, Some(e)),
        _ => (name, None),
    };
    let mut suffix = 2usize;
    loop {
        let numbered = match ext {
            Some(e) => format!("{stem}_{suffix}.{e}"),
            None => format!("{stem}_{suffix}"),
        };
        let next = match prefix {
            Some(p) => format!("{p}/{numbered}"),
            None => numbered,
        };
        if used.insert(next.to_lowercase()) {
            return next;
        }
        suffix += 1;
    }
}

fn path_to_posix(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "/")
        .trim_start_matches('/')
        .to_string()
}

fn join_restore_target(base: &str, rel: &Path) -> String {
    let rel_str = path_to_posix(rel);
    if rel_str.is_empty() {
        return base.to_string();
    }
    let uses_backslash = base.contains('\\') || !base.contains('/');
    let sep = if uses_backslash { '\\' } else { '/' };
    let trimmed = base.trim_end_matches(['\\', '/']);
    let formatted_rel = if uses_backslash {
        rel_str.replace('/', "\\")
    } else {
        rel_str
    };
    if trimmed.is_empty() {
        formatted_rel
    } else {
        format!("{trimmed}{sep}{formatted_rel}")
    }
}

fn should_exclude_dir(
    rules: &ExclusionRules,
    src_root: &Path,
    dir_path: &Path,
    item_patterns: &[String],
    category: ItemCategory,
) -> bool {
    let is_shots = is_screenshots_dir(dir_path);
    let dir_size = if is_shots {
        dir_metadata_size(dir_path)
    } else {
        0
    };
    if is_shots && is_steam_context(dir_path) && rules.exceeds_steam_screenshot_cap(dir_size) {
        return true;
    }
    rules.should_exclude_in_context(src_root, dir_path, true, dir_size, item_patterns, category)
}

fn is_steam_context(path: &Path) -> bool {
    path.to_string_lossy().split(['/', '\\']).any(|c| {
        c.eq_ignore_ascii_case("userdata")
            || c.eq_ignore_ascii_case("760")
            || c.eq_ignore_ascii_case("steam")
    })
}

fn is_screenshots_dir(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("screenshots"))
}

fn dir_metadata_size(dir: &Path) -> u64 {
    let mut total: u64 = 0;
    let walk_root = to_windows_extended_if_drive_anchored(dir);
    let walker = WalkDir::new(&walk_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if e.file_type().is_symlink() {
                return false;
            }
            if e.file_type().is_dir() && is_reparse_point_dir(e.path()) {
                return false;
            }
            true
        });
    for entry in walker.flatten() {
        if entry.file_type().is_file() {
            if let Ok(meta) = entry.metadata() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

fn classify_io_error(err: &std::io::Error) -> String {
    match err.raw_os_error() {
        Some(32) | Some(33) => "locked_by_process".to_string(),
        _ => match err.kind() {
            std::io::ErrorKind::PermissionDenied => "permission_denied".to_string(),
            std::io::ErrorKind::NotFound => "source_not_found".to_string(),
            _ => err.to_string(),
        },
    }
}

pub fn verify_backup_header_and_sha(
    backup_dir: &Path,
) -> Result<(VaultHeader, String), BackupError> {
    let header_path = backup_dir.join(VAULT_HEADER_FILENAME);
    let header = read_vault_header(backup_dir)?;
    let hash = sha256_file(&header_path)?;
    Ok((header, hash))
}

fn normalize_path_components_for_containment(path: &Path) -> Vec<String> {
    let resolved = fs::canonicalize(windows_long_path(path)).unwrap_or_else(|_| path.to_path_buf());
    let raw = resolved.to_string_lossy();
    let stripped = if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.into_owned()
    };

    let mut comps: Vec<String> = Vec::new();
    for comp in Path::new(&stripped).components() {
        match comp {
            std::path::Component::Prefix(p) => {
                let s = p.as_os_str().to_string_lossy();
                #[cfg(windows)]
                comps.push(s.to_ascii_lowercase());
                #[cfg(not(windows))]
                comps.push(s.into_owned());
            }
            std::path::Component::RootDir => comps.push("\\".to_string()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if comps.len() > 2 || (comps.len() == 1 && comps[0] != "\\") {
                    comps.pop();
                }
            }
            std::path::Component::Normal(part) => {
                let s = part.to_string_lossy();
                #[cfg(windows)]
                comps.push(s.trim_end_matches(['.', ' ']).to_ascii_lowercase());
                #[cfg(not(windows))]
                comps.push(s.into_owned());
            }
        }
    }
    comps
}

fn extend_normalized_components(base: &[String], rel: &Path) -> Vec<String> {
    let mut comps = base.to_vec();
    for comp in rel.components() {
        if let std::path::Component::Normal(part) = comp {
            let s = part.to_string_lossy();
            #[cfg(windows)]
            comps.push(s.trim_end_matches(['.', ' ']).to_ascii_lowercase());
            #[cfg(not(windows))]
            comps.push(s.into_owned());
        }
    }
    comps
}

fn is_path_equal_or_inside(candidate: &[String], ancestor: &[String]) -> bool {
    !ancestor.is_empty()
        && candidate.len() >= ancestor.len()
        && candidate[..ancestor.len()] == ancestor[..]
}

fn is_filesystem_root_components(comps: &[String]) -> bool {
    #[cfg(windows)]
    {
        comps.is_empty()
            || (comps.len() == 1 && comps[0] == "\\")
            || (comps.len() == 2 && comps[1] == "\\")
    }
    #[cfg(not(windows))]
    {
        comps.len() <= 1
    }
}

fn is_reclaim_staging_component(component: &str) -> bool {
    component
        .to_ascii_lowercase()
        .starts_with(".reclaim_staging_")
}

fn is_self_referential_source(
    norm_src: &[String],
    norm_dest_root: &[String],
    norm_staging_dir: &[String],
    norm_final_dir: &[String],
    dest_is_root: bool,
) -> bool {
    is_path_equal_or_inside(norm_src, norm_staging_dir)
        || is_path_equal_or_inside(norm_src, norm_final_dir)
        || norm_src.iter().any(|c| is_reclaim_staging_component(c))
        || (!dest_is_root && is_path_equal_or_inside(norm_src, norm_dest_root))
}

fn should_skip_walk_dir_for_containment(
    entry_norm: &[String],
    norm_src: &[String],
    norm_dest_root: &[String],
    norm_staging_dir: &[String],
    norm_final_dir: &[String],
    dest_is_root: bool,
) -> bool {
    is_path_equal_or_inside(entry_norm, norm_staging_dir)
        || is_path_equal_or_inside(entry_norm, norm_final_dir)
        || entry_norm.iter().any(|c| is_reclaim_staging_component(c))
        || (!dest_is_root
            && norm_dest_root.len() > norm_src.len()
            && is_path_equal_or_inside(entry_norm, norm_dest_root))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checksum::verify_checksums;
    use std::sync::atomic::AtomicUsize;
    use tempfile::tempdir;

    fn sample_os() -> OsInfo {
        OsInfo {
            product_name: "Windows 10 Pro".to_string(),
            display_version: "22H2".to_string(),
            build_number: 19045,
            major_version: 10,
            arch: "x86_64".to_string(),
            computer_name: "WORKSTATION-PRIVATE".to_string(),
            username: "secretuser".to_string(),
            license_status: Some("Licensed".to_string()),
        }
    }

    #[test]
    fn unencrypted_backup_applies_exclusions_skips_cloud_only_and_verifies() {
        let dir = tempdir().expect("tempdir");
        let src = dir.path().join("src");
        let dest = dir.path().join("dest");
        fs::create_dir_all(src.join("Cache")).expect("mkdir cache");
        fs::create_dir_all(src.join("models")).expect("mkdir models");
        fs::create_dir_all(src.join("nested")).expect("mkdir nested");

        let keep_file = src.join("nested/settings.json");
        let cloud_file = src.join("nested/onedrive_online.txt");
        let cache_file = src.join("Cache/data_0");
        let model_file = src.join("models/weights.safetensors");

        fs::write(&keep_file, b"{\"theme\":\"dark\"}").expect("write keep");
        fs::write(&cloud_file, b"placeholder").expect("write cloud");
        fs::write(&cache_file, b"junk cache").expect("write cache");
        fs::write(&model_file, b"huge weights").expect("write model");

        let req = BackupRequest {
            destination_root: dest.clone(),
            backup_folder_name: Some("TestBackup".to_string()),
            source_os: sample_os(),
            items: vec![DiscoveredItem {
                id: "vencord".to_string(),
                name: "Vencord".to_string(),
                category: ItemCategory::AppSettingsMods,
                source_paths: vec![src.to_string_lossy().into_owned()],
                restore_target: "{APPDATA}\\Vencord".to_string(),
                source_mappings: Vec::new(),
                size_bytes: 100,
                file_count: 1,
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                selected_by_default: true,
                process_names: vec!["Discord.exe".to_string()],
                registry_keys: Vec::new(),
                notes: None,
                restore_phase: 3,
            }],
            packages: Vec::new(),
            hardware_drivers: Vec::new(),
            extra_artifacts: Vec::new(),
            manual_checklist: vec!["Export Brave passwords".to_string()],
            user_note: Some("Pre-format note".to_string()),
            exclusion_rules: ExclusionRules::default(),
            item_exclude_patterns: BTreeMap::new(),
            encrypt: false,
            recovery_key: None,
            copy_binaries: Vec::new(),
        };

        let cancel = AtomicBool::new(false);
        let progress_calls = AtomicUsize::new(0);
        let cloud_target = cloud_file.clone();

        let result = execute_backup(&req, &cancel, &|p| p == cloud_target, &|_| {
            progress_calls.fetch_add(1, Ordering::Relaxed);
        })
        .expect("execute backup");

        assert!(progress_calls.load(Ordering::Relaxed) >= 1);
        assert_eq!(result.manifest.entries.len(), 1);
        assert_eq!(result.manifest.skipped_files.len(), 1);
        assert_eq!(
            result.manifest.skipped_files[0].reason,
            "cloud_only_placeholder"
        );
        assert!(result.backup_dir.join(RESTORE_GUIDE_FILENAME).is_file());

        let report =
            verify_checksums(&result.backup_dir, &result.checksums_path, None).expect("verify");
        assert!(report.ok);
        assert_eq!(report.total_files, 4);

        let inspected = inspect_backup(&result.backup_dir, None).expect("inspect");
        assert_eq!(inspected.manifest.backup_id, result.manifest.backup_id);
    }

    #[test]
    fn encrypted_backup_hides_pii_and_verifies_key_check_tag() {
        let dir = tempdir().expect("tempdir");
        let src = dir.path().join("secret.env");
        let dest = dir.path().join("dest");
        fs::write(&src, b"API_KEY=super-secret-value").expect("write secret");

        let key = RecoveryKey::generate();
        let wrong_key = RecoveryKey::generate();

        let req = BackupRequest {
            destination_root: dest,
            backup_folder_name: Some("EncryptedVault".to_string()),
            source_os: sample_os(),
            items: vec![DiscoveredItem {
                id: "dev_env".to_string(),
                name: "Dev Env".to_string(),
                category: ItemCategory::DevAi,
                source_paths: vec![src.to_string_lossy().into_owned()],
                restore_target: "{USERPROFILE}\\project\\.env".to_string(),
                source_mappings: Vec::new(),
                size_bytes: 26,
                file_count: 1,
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Sensitive,
                requires_admin: false,
                selected_by_default: true,
                process_names: Vec::new(),
                registry_keys: Vec::new(),
                notes: None,
                restore_phase: 3,
            }],
            packages: Vec::new(),
            hardware_drivers: Vec::new(),
            extra_artifacts: Vec::new(),
            manual_checklist: Vec::new(),
            user_note: None,
            exclusion_rules: ExclusionRules::default(),
            item_exclude_patterns: BTreeMap::new(),
            encrypt: true,
            recovery_key: Some(key.clone()),
            copy_binaries: Vec::new(),
        };

        let cancel = AtomicBool::new(false);
        let result = execute_backup(&req, &cancel, &|_| false, &|_| {}).expect("backup");

        let header_text =
            fs::read_to_string(result.backup_dir.join(VAULT_HEADER_FILENAME)).expect("read header");
        assert!(!header_text.contains("secretuser"));
        assert!(!header_text.contains("WORKSTATION-PRIVATE"));
        assert!(!header_text.contains("secret.env"));
        assert!(!result.backup_dir.join(MANIFEST_FILENAME).exists());
        assert!(result.backup_dir.join(MANIFEST_ENC_FILENAME).is_file());
        assert!(result.backup_dir.join(CHECKSUMS_ENC_FILENAME).is_file());
        assert!(result.backup_dir.join(RESTORE_GUIDE_ENC_FILENAME).is_file());

        assert!(matches!(
            inspect_backup(&result.backup_dir, None),
            Err(BackupError::KeyRequired)
        ));
        assert!(matches!(
            inspect_backup(&result.backup_dir, Some(&wrong_key)),
            Err(BackupError::InvalidRecoveryKey)
        ));

        let inspected = inspect_backup(&result.backup_dir, Some(&key)).expect("inspect");
        assert_eq!(inspected.manifest.entries.len(), 1);

        let crypto = unlock_vault_crypto(&inspected.vault_header, &key).expect("unlock");
        let verify = verify_checksums(&result.backup_dir, &result.checksums_path, Some(&crypto))
            .expect("verify");
        assert!(verify.ok);
        assert_eq!(verify.total_files, 4);
    }

    #[test]
    fn cancellation_cleans_up_partial_staging_directory() {
        let dir = tempdir().expect("tempdir");
        let src = dir.path().join("src");
        let dest = dir.path().join("dest");
        fs::create_dir_all(&src).expect("mkdir src");
        fs::write(src.join("a.txt"), b"alpha").expect("write a");
        fs::write(src.join("b.txt"), b"beta").expect("write b");

        let req = BackupRequest {
            destination_root: dest.clone(),
            backup_folder_name: Some("CancelledBackup".to_string()),
            source_os: sample_os(),
            items: vec![DiscoveredItem {
                id: "item1".to_string(),
                name: "Item 1".to_string(),
                category: ItemCategory::PersonalCloud,
                source_paths: vec![src.to_string_lossy().into_owned()],
                restore_target: "{USERPROFILE}\\Docs".to_string(),
                source_mappings: Vec::new(),
                size_bytes: 10,
                file_count: 2,
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                selected_by_default: true,
                process_names: Vec::new(),
                registry_keys: Vec::new(),
                notes: None,
                restore_phase: 6,
            }],
            packages: Vec::new(),
            hardware_drivers: Vec::new(),
            extra_artifacts: Vec::new(),
            manual_checklist: Vec::new(),
            user_note: None,
            exclusion_rules: ExclusionRules::default(),
            item_exclude_patterns: BTreeMap::new(),
            encrypt: false,
            recovery_key: None,
            copy_binaries: Vec::new(),
        };

        let cancel = AtomicBool::new(false);
        let res = execute_backup(&req, &cancel, &|_| false, &|_| {
            cancel.store(true, Ordering::Relaxed);
        });

        assert!(matches!(res, Err(BackupError::Cancelled)));
        assert!(!dest.join("CancelledBackup").exists());
        let remaining: Vec<_> = fs::read_dir(&dest)
            .expect("read dest")
            .filter_map(Result::ok)
            .collect();
        assert!(remaining.is_empty());
    }

    #[test]
    fn sanitize_item_id_prevents_dotdot_escape_and_steam_screenshot_cap_triggers() {
        let dir = tempdir().expect("tempdir");
        let src_file = dir.path().join("cfg.ini");
        fs::write(&src_file, b"ok=1").expect("write cfg");

        let steam_shots = dir
            .path()
            .join("Steam\\userdata\\12345\\760\\remote\\730\\screenshots");
        let steam_cfg = dir.path().join("Steam\\userdata\\12345\\730\\local\\cfg");
        fs::create_dir_all(&steam_shots).expect("mkdir shots");
        fs::create_dir_all(&steam_cfg).expect("mkdir cfg");
        fs::write(steam_shots.join("big.png"), vec![0xAAu8; 2 * 1024 * 1024])
            .expect("write big shot");
        fs::write(steam_cfg.join("config.cfg"), b"bind w +forward").expect("write steam cfg");

        let dest = dir.path().join("dest");
        let req = BackupRequest {
            destination_root: dest,
            backup_folder_name: Some("SanitizeAndCap".to_string()),
            source_os: sample_os(),
            items: vec![
                DiscoveredItem {
                    id: "..".to_string(),
                    name: "Traversal ID".to_string(),
                    category: ItemCategory::AppSettingsMods,
                    source_paths: vec![src_file.to_string_lossy().into_owned()],
                    restore_target: "{APPDATA}\\Safe\\cfg.ini".to_string(),
                    source_mappings: Vec::new(),
                    size_bytes: 4,
                    file_count: 1,
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: false,
                    selected_by_default: true,
                    process_names: Vec::new(),
                    registry_keys: Vec::new(),
                    notes: None,
                    restore_phase: 3,
                },
                DiscoveredItem {
                    id: "steam_userdata".to_string(),
                    name: "Steam Userdata".to_string(),
                    category: ItemCategory::GameSaves,
                    source_paths: vec![dir
                        .path()
                        .join("Steam\\userdata")
                        .to_string_lossy()
                        .into_owned()],
                    restore_target: "{STEAM_USERDATA}".to_string(),
                    source_mappings: Vec::new(),
                    size_bytes: 2 * 1024 * 1024,
                    file_count: 2,
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: false,
                    selected_by_default: true,
                    process_names: Vec::new(),
                    registry_keys: Vec::new(),
                    notes: None,
                    restore_phase: 4,
                },
                DiscoveredItem {
                    id: "steam_shots_root".to_string(),
                    name: "Steam Shots Direct Root".to_string(),
                    category: ItemCategory::GameSaves,
                    source_paths: vec![steam_shots.to_string_lossy().into_owned()],
                    restore_target: "{STEAM_USERDATA}\\12345\\760\\remote\\730\\screenshots"
                        .to_string(),
                    source_mappings: Vec::new(),
                    size_bytes: 2 * 1024 * 1024,
                    file_count: 1,
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: false,
                    selected_by_default: true,
                    process_names: Vec::new(),
                    registry_keys: Vec::new(),
                    notes: None,
                    restore_phase: 4,
                },
            ],
            packages: Vec::new(),
            hardware_drivers: Vec::new(),
            extra_artifacts: Vec::new(),
            manual_checklist: Vec::new(),
            user_note: None,
            exclusion_rules: ExclusionRules::with_screenshot_cap_mb(1),
            item_exclude_patterns: BTreeMap::new(),
            encrypt: false,
            recovery_key: None,
            copy_binaries: Vec::new(),
        };

        let cancel = AtomicBool::new(false);
        let res = execute_backup(&req, &cancel, &|_| false, &|_| {}).expect("backup");

        assert_eq!(res.manifest.entries.len(), 2);
        let dotdot_entry = res
            .manifest
            .entries
            .iter()
            .find(|e| e.item_id == "..")
            .expect("dotdot entry");
        assert!(!dotdot_entry.relative_payload_path.contains(".."));
        assert!(dotdot_entry
            .relative_payload_path
            .starts_with("payload/03_appdata_roaming/item_"));
        assert!(dotdot_entry.relative_payload_path.ends_with("/cfg.ini"));
        assert!(res
            .manifest
            .entries
            .iter()
            .all(|e| !e.relative_payload_path.contains("big.png")));
        assert!(res
            .manifest
            .entries
            .iter()
            .any(|e| e.relative_payload_path.ends_with("config.cfg")));

        let verify = verify_checksums(&res.backup_dir, &res.checksums_path, None).expect("verify");
        assert!(verify.ok);
    }

    #[test]
    fn multi_source_mappings_preserve_distinct_restore_targets_without_flattening() {
        use crate::models::SourceTargetMapping;

        let dir = tempdir().expect("tempdir");
        let src = dir.path().join("src");
        let default_bm = src.join("Brave\\Default\\Bookmarks");
        let profile1_bm = src.join("Brave\\Profile 1\\Bookmarks");
        let unreal_cfg = src.join("Unreal\\Saved\\Config");
        let unreal_saves = src.join("Unreal\\Saved\\SaveGames");
        fs::create_dir_all(default_bm.parent().unwrap()).expect("mkdir default");
        fs::create_dir_all(profile1_bm.parent().unwrap()).expect("mkdir profile 1");
        fs::create_dir_all(unreal_cfg.join("WindowsNoEditor")).expect("mkdir unreal cfg");
        fs::create_dir_all(&unreal_saves).expect("mkdir unreal saves");

        fs::write(&default_bm, b"{\"profile\":\"default\"}").expect("write default bm");
        fs::write(&profile1_bm, b"{\"profile\":\"p1\"}").expect("write p1 bm");
        fs::write(
            unreal_cfg.join("WindowsNoEditor\\GameUserSettings.ini"),
            b"[Scalability]",
        )
        .expect("write ini");
        fs::write(unreal_saves.join("save.bin"), b"small-save-bytes").expect("write save.bin");

        let dest = dir.path().join("dest");
        let req = BackupRequest {
            destination_root: dest,
            backup_folder_name: None,
            source_os: sample_os(),
            items: vec![
                DiscoveredItem {
                    id: "brave".to_string(),
                    name: "Brave".to_string(),
                    category: ItemCategory::Browsers,
                    source_paths: vec![
                        default_bm.to_string_lossy().into_owned(),
                        profile1_bm.to_string_lossy().into_owned(),
                    ],
                    restore_target: "{LOCALAPPDATA}\\Brave\\User Data".to_string(),
                    source_mappings: vec![
                        SourceTargetMapping {
                            source_path: default_bm.to_string_lossy().into_owned(),
                            restore_target: "{LOCALAPPDATA}\\Brave\\User Data\\Default\\Bookmarks"
                                .to_string(),
                        },
                        SourceTargetMapping {
                            source_path: profile1_bm.to_string_lossy().into_owned(),
                            restore_target:
                                "{LOCALAPPDATA}\\Brave\\User Data\\Profile 1\\Bookmarks".to_string(),
                        },
                    ],
                    size_bytes: 40,
                    file_count: 2,
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: false,
                    selected_by_default: true,
                    process_names: Vec::new(),
                    registry_keys: Vec::new(),
                    notes: None,
                    restore_phase: 5,
                },
                DiscoveredItem {
                    id: "unreal_game".to_string(),
                    name: "Unreal Game".to_string(),
                    category: ItemCategory::GameSaves,
                    source_paths: vec![
                        unreal_cfg.to_string_lossy().into_owned(),
                        unreal_saves.to_string_lossy().into_owned(),
                    ],
                    restore_target: "{LOCALAPPDATA}\\Unreal\\Saved".to_string(),
                    source_mappings: vec![
                        SourceTargetMapping {
                            source_path: unreal_cfg.to_string_lossy().into_owned(),
                            restore_target: "{LOCALAPPDATA}\\Unreal\\Saved\\Config".to_string(),
                        },
                        SourceTargetMapping {
                            source_path: unreal_saves.to_string_lossy().into_owned(),
                            restore_target: "{LOCALAPPDATA}\\Unreal\\Saved\\SaveGames".to_string(),
                        },
                    ],
                    size_bytes: 30,
                    file_count: 2,
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: false,
                    selected_by_default: true,
                    process_names: Vec::new(),
                    registry_keys: Vec::new(),
                    notes: None,
                    restore_phase: 4,
                },
            ],
            packages: Vec::new(),
            hardware_drivers: Vec::new(),
            extra_artifacts: Vec::new(),
            manual_checklist: Vec::new(),
            user_note: None,
            exclusion_rules: ExclusionRules::default(),
            item_exclude_patterns: BTreeMap::new(),
            encrypt: true,
            recovery_key: None,
            copy_binaries: Vec::new(),
        };

        let cancel = AtomicBool::new(false);
        let res = execute_backup(&req, &cancel, &|_| false, &|_| {}).expect("backup");
        assert_eq!(res.vault_header.created_at, res.manifest.created_at);

        let folder_name = res
            .backup_dir
            .file_name()
            .and_then(|n| n.to_str())
            .expect("folder name");
        assert_eq!(folder_name.len(), "ReclaimBackup_2026-12-20_123456".len());

        let targets: Vec<&str> = res
            .manifest
            .entries
            .iter()
            .map(|e| e.restore_target.as_str())
            .collect();
        assert!(targets.contains(&"{LOCALAPPDATA}\\Brave\\User Data\\Default\\Bookmarks"));
        assert!(targets.contains(&"{LOCALAPPDATA}\\Brave\\User Data\\Profile 1\\Bookmarks"));
        assert!(targets.contains(
            &"{LOCALAPPDATA}\\Unreal\\Saved\\Config\\WindowsNoEditor\\GameUserSettings.ini"
        ));
        assert!(targets.contains(&"{LOCALAPPDATA}\\Unreal\\Saved\\SaveGames\\save.bin"));
    }

    #[test]
    fn non_ascii_item_ids_do_not_collide_and_custom_build_root_is_not_excluded() {
        let dir = tempdir().expect("tempdir");
        let build_root = dir.path().join("build");
        fs::create_dir_all(build_root.join("node_modules")).expect("mkdir nm");
        fs::write(build_root.join("keep.txt"), b"keep").expect("write keep");
        fs::write(build_root.join("node_modules\\skip.js"), b"skip").expect("write skip");

        let tr1 = dir.path().join("f1.txt");
        let tr2 = dir.path().join("f2.txt");
        fs::write(&tr1, b"one").expect("write f1");
        fs::write(&tr2, b"two").expect("write f2");

        let seg1 = sanitize_path_segment("Ödevler");
        let seg2 = sanitize_path_segment("Çalışma");
        let seg3 = sanitize_path_segment("öç");
        let seg4 = sanitize_path_segment("ğş");
        assert_ne!(seg1, seg2);
        assert_ne!(seg3, seg4);

        let dest = dir.path().join("dest");
        let req = BackupRequest {
            destination_root: dest,
            backup_folder_name: Some("UnicodeAndBuildRoot".to_string()),
            source_os: sample_os(),
            items: vec![
                DiscoveredItem {
                    id: "custom_build".to_string(),
                    name: "Build Folder".to_string(),
                    category: ItemCategory::PersonalCloud,
                    source_paths: vec![build_root.to_string_lossy().into_owned()],
                    restore_target: "{USERPROFILE}\\build".to_string(),
                    source_mappings: Vec::new(),
                    size_bytes: 4,
                    file_count: 1,
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: false,
                    selected_by_default: true,
                    process_names: Vec::new(),
                    registry_keys: Vec::new(),
                    notes: None,
                    restore_phase: 6,
                },
                DiscoveredItem {
                    id: "öç".to_string(),
                    name: "Turkish 1".to_string(),
                    category: ItemCategory::PersonalCloud,
                    source_paths: vec![tr1.to_string_lossy().into_owned()],
                    restore_target: "{USERPROFILE}\\tr1.txt".to_string(),
                    source_mappings: Vec::new(),
                    size_bytes: 3,
                    file_count: 1,
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: false,
                    selected_by_default: true,
                    process_names: Vec::new(),
                    registry_keys: Vec::new(),
                    notes: None,
                    restore_phase: 6,
                },
                DiscoveredItem {
                    id: "ğş".to_string(),
                    name: "Turkish 2".to_string(),
                    category: ItemCategory::PersonalCloud,
                    source_paths: vec![tr2.to_string_lossy().into_owned()],
                    restore_target: "{USERPROFILE}\\tr2.txt".to_string(),
                    source_mappings: Vec::new(),
                    size_bytes: 3,
                    file_count: 1,
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: false,
                    selected_by_default: true,
                    process_names: Vec::new(),
                    registry_keys: Vec::new(),
                    notes: None,
                    restore_phase: 6,
                },
            ],
            packages: Vec::new(),
            hardware_drivers: Vec::new(),
            extra_artifacts: Vec::new(),
            manual_checklist: Vec::new(),
            user_note: None,
            exclusion_rules: ExclusionRules::default(),
            item_exclude_patterns: BTreeMap::new(),
            encrypt: false,
            recovery_key: None,
            copy_binaries: Vec::new(),
        };

        let cancel = AtomicBool::new(false);
        let res = execute_backup(&req, &cancel, &|_| false, &|_| {}).expect("backup");
        assert_eq!(res.manifest.entries.len(), 3);
        assert!(res
            .manifest
            .entries
            .iter()
            .any(|e| e.restore_target == "{USERPROFILE}\\build\\keep.txt"));
        assert!(res
            .manifest
            .entries
            .iter()
            .all(|e| !e.restore_target.contains("skip.js")));
    }

    #[test]
    fn inspect_backup_blocks_encryption_downgrade_and_header_mismatch() {
        let dir = tempdir().expect("tempdir");
        let src = dir.path().join("a.txt");
        fs::write(&src, b"hello").expect("write");

        let dest = dir.path().join("dest");
        let req = BackupRequest {
            destination_root: dest,
            backup_folder_name: Some("PlainBackup".to_string()),
            source_os: sample_os(),
            items: vec![DiscoveredItem {
                id: "plain".to_string(),
                name: "Plain".to_string(),
                category: ItemCategory::PersonalCloud,
                source_paths: vec![src.to_string_lossy().into_owned()],
                restore_target: "{USERPROFILE}\\a.txt".to_string(),
                source_mappings: Vec::new(),
                size_bytes: 5,
                file_count: 1,
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                selected_by_default: true,
                process_names: Vec::new(),
                registry_keys: Vec::new(),
                notes: None,
                restore_phase: 6,
            }],
            packages: Vec::new(),
            hardware_drivers: Vec::new(),
            extra_artifacts: Vec::new(),
            manual_checklist: Vec::new(),
            user_note: None,
            exclusion_rules: ExclusionRules::default(),
            item_exclude_patterns: BTreeMap::new(),
            encrypt: false,
            recovery_key: None,
            copy_binaries: Vec::new(),
        };

        let cancel = AtomicBool::new(false);
        let res = execute_backup(&req, &cancel, &|_| false, &|_| {}).expect("backup");
        let key = RecoveryKey::generate();

        assert!(matches!(
            inspect_backup(&res.backup_dir, Some(&key)),
            Err(BackupError::InvalidVaultHeader(_))
        ));

        let mut bad_manifest = res.manifest.clone();
        bad_manifest.encrypted = true;
        fs::write(
            res.backup_dir.join(MANIFEST_FILENAME),
            serde_json::to_vec_pretty(&bad_manifest).unwrap(),
        )
        .expect("write mismatched manifest");
        assert!(matches!(
            inspect_backup(&res.backup_dir, None),
            Err(BackupError::InvalidVaultHeader(_))
        ));

        let mut bad_header = res.vault_header.clone();
        bad_header.format_version = 99;
        fs::write(
            res.backup_dir.join(VAULT_HEADER_FILENAME),
            serde_json::to_vec_pretty(&bad_header).unwrap(),
        )
        .expect("write bad version header");
        assert!(matches!(
            inspect_backup(&res.backup_dir, None),
            Err(BackupError::InvalidVaultHeader(_))
        ));
    }

    #[cfg(windows)]
    #[test]
    fn backup_skips_ntfs_directory_junctions_without_traversing() {
        let dir = tempdir().expect("tempdir");
        let src = dir.path().join("src");
        let outside = dir.path().join("outside");
        fs::create_dir_all(&src).expect("mkdir src");
        fs::create_dir_all(&outside).expect("mkdir outside");
        fs::write(src.join("inside.txt"), b"inside").expect("write inside");
        fs::write(outside.join("secret.txt"), b"outside-secret").expect("write outside");

        let junc = src.join("junc_link");
        let ok = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junc.to_string_lossy(),
                &outside.to_string_lossy(),
            ])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        assert!(ok, "create junction");

        let dest = dir.path().join("dest");
        let req = BackupRequest {
            destination_root: dest,
            backup_folder_name: Some("JunctionTest".to_string()),
            source_os: sample_os(),
            items: vec![DiscoveredItem {
                id: "junc_item".to_string(),
                name: "Junction Item".to_string(),
                category: ItemCategory::PersonalCloud,
                source_paths: vec![src.to_string_lossy().into_owned()],
                restore_target: "{USERPROFILE}\\Docs".to_string(),
                source_mappings: Vec::new(),
                size_bytes: 6,
                file_count: 1,
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                selected_by_default: true,
                process_names: Vec::new(),
                registry_keys: Vec::new(),
                notes: None,
                restore_phase: 6,
            }],
            packages: Vec::new(),
            hardware_drivers: Vec::new(),
            extra_artifacts: Vec::new(),
            manual_checklist: Vec::new(),
            user_note: None,
            exclusion_rules: ExclusionRules::default(),
            item_exclude_patterns: BTreeMap::new(),
            encrypt: false,
            recovery_key: None,
            copy_binaries: Vec::new(),
        };

        let cancel = AtomicBool::new(false);
        let res = execute_backup(&req, &cancel, &|_| false, &|_| {}).expect("backup");
        assert_eq!(res.manifest.entries.len(), 1);
        assert!(res.manifest.entries[0]
            .restore_target
            .ends_with("inside.txt"));
        assert!(res
            .manifest
            .skipped_files
            .iter()
            .any(|s| s.reason == "symlink_skipped" && s.path.ends_with("junc_link")));
    }

    #[cfg(windows)]
    #[test]
    fn backup_and_restore_handle_windows_paths_exceeding_max_path() {
        use crate::pending::PendingQueue;
        use crate::restore::{execute_restore, MapPathResolver, RestoreSelection};
        use crate::rollback::RollbackJournal;

        let dir = tempdir().expect("tempdir");
        let src_root = dir.path().join("deep_src");
        let mut deep_dir = src_root.clone();
        for i in 0..8 {
            deep_dir.push(format!("nested_long_folder_segment_{i}_0123456789abcdef"));
        }
        let deep_file = deep_dir.join("deep_settings.json");
        assert!(deep_file.to_string_lossy().len() > 260);

        fs::create_dir_all(windows_long_path(&deep_dir)).expect("mkdir deep");
        fs::write(windows_long_path(&deep_file), b"{\"deep\":true}").expect("write deep");

        let dest = dir.path().join("dest");
        let req = BackupRequest {
            destination_root: dest,
            backup_folder_name: Some("LongPathBackup".to_string()),
            source_os: sample_os(),
            items: vec![DiscoveredItem {
                id: "long_path_item".to_string(),
                name: "Long Path Item".to_string(),
                category: ItemCategory::AppSettingsMods,
                source_paths: vec![src_root.to_string_lossy().into_owned()],
                restore_target: "{APPDATA}\\DeepApp".to_string(),
                source_mappings: Vec::new(),
                size_bytes: 13,
                file_count: 1,
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                selected_by_default: true,
                process_names: Vec::new(),
                registry_keys: Vec::new(),
                notes: None,
                restore_phase: 3,
            }],
            packages: Vec::new(),
            hardware_drivers: Vec::new(),
            extra_artifacts: Vec::new(),
            manual_checklist: Vec::new(),
            user_note: None,
            exclusion_rules: ExclusionRules::default(),
            item_exclude_patterns: BTreeMap::new(),
            encrypt: false,
            recovery_key: None,
            copy_binaries: Vec::new(),
        };

        let cancel = AtomicBool::new(false);
        let backup = execute_backup(&req, &cancel, &|_| false, &|_| {}).expect("backup long path");
        assert_eq!(backup.manifest.entries.len(), 1);
        assert_eq!(backup.manifest.entries[0].size_bytes, 13);
        let verify =
            verify_checksums(&backup.backup_dir, &backup.checksums_path, None).expect("verify");
        assert!(verify.ok);

        let target_appdata = dir.path().join("target_appdata");
        fs::create_dir_all(&target_appdata).expect("mkdir target");
        let resolver = MapPathResolver::new().with_token("APPDATA", &target_appdata);
        let mut pending = PendingQueue::load(&dir.path().join("pending.json")).expect("pending");
        let journal = RollbackJournal::new(dir.path().join("Rollbacks"));

        let restored = execute_restore(
            &backup.backup_dir,
            &backup.manifest,
            &sample_os(),
            None,
            &RestoreSelection::default(),
            false,
            &resolver,
            &mut pending,
            &journal,
            &cancel,
            &|_| {},
        )
        .expect("restore long path");
        assert_eq!(restored.created_files, 1);

        let mut expected_restored = target_appdata.join("DeepApp");
        for i in 0..8 {
            expected_restored.push(format!("nested_long_folder_segment_{i}_0123456789abcdef"));
        }
        expected_restored.push("deep_settings.json");
        assert!(expected_restored.to_string_lossy().len() > 260);
        assert_eq!(
            fs::read_to_string(windows_long_path(&expected_restored)).expect("read deep restored"),
            "{\"deep\":true}"
        );
    }

    #[test]
    fn cloud_only_flag_on_root_directory_does_not_skip_local_files() {
        let dir = tempdir().expect("tempdir");
        let src_dir = dir.path().join("OneDriveDocs");
        fs::create_dir_all(&src_dir).expect("mkdir src");
        let local_file = src_dir.join("local.txt");
        let cloud_file = src_dir.join("online_only.txt");
        fs::write(&local_file, b"local-data").expect("write local");
        fs::write(&cloud_file, b"placeholder").expect("write cloud");

        let dest = dir.path().join("dest");
        let req = BackupRequest {
            destination_root: dest,
            backup_folder_name: Some("CloudDirBackup".to_string()),
            source_os: sample_os(),
            items: vec![DiscoveredItem {
                id: "onedrive_docs".to_string(),
                name: "OneDrive Docs".to_string(),
                category: ItemCategory::PersonalCloud,
                source_paths: vec![src_dir.to_string_lossy().into_owned()],
                restore_target: "{DOCUMENTS}".to_string(),
                source_mappings: Vec::new(),
                size_bytes: 10,
                file_count: 1,
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                selected_by_default: true,
                process_names: Vec::new(),
                registry_keys: Vec::new(),
                notes: None,
                restore_phase: 6,
            }],
            packages: Vec::new(),
            hardware_drivers: Vec::new(),
            extra_artifacts: Vec::new(),
            manual_checklist: Vec::new(),
            user_note: None,
            exclusion_rules: ExclusionRules::default(),
            item_exclude_patterns: BTreeMap::new(),
            encrypt: false,
            recovery_key: None,
            copy_binaries: Vec::new(),
        };

        let cancel = AtomicBool::new(false);
        let root_copy = src_dir.clone();
        let cloud_copy = cloud_file.clone();
        let res = execute_backup(
            &req,
            &cancel,
            &|p| p == root_copy || p == cloud_copy,
            &|_| {},
        )
        .expect("backup should walk directory even if dir reports cloud attribute");

        assert_eq!(res.manifest.entries.len(), 1);
        assert!(res.manifest.entries[0]
            .restore_target
            .ends_with("local.txt"));
        assert_eq!(res.manifest.skipped_files.len(), 1);
        assert_eq!(
            res.manifest.skipped_files[0].reason,
            "cloud_only_placeholder"
        );
        assert!(res.manifest.skipped_files[0]
            .path
            .ends_with("online_only.txt"));
    }

    #[test]
    fn ascii_item_id_sanitization_collisions_keep_distinct_payloads_and_verify() {
        let dir = tempdir().expect("tempdir");
        let f1 = dir.path().join("a.txt");
        let f2 = dir.path().join("b.txt");
        let f3 = dir.path().join("c.txt");
        fs::write(&f1, b"first-item-content").expect("write f1");
        fs::write(&f2, b"second-item-content").expect("write f2");
        fs::write(&f3, b"third-item-content").expect("write f3");

        let make_item = |id: &str, src: &Path, dst: &str| DiscoveredItem {
            id: id.to_string(),
            name: id.to_string(),
            category: ItemCategory::PersonalCloud,
            source_paths: vec![src.to_string_lossy().into_owned()],
            restore_target: dst.to_string(),
            source_mappings: Vec::new(),
            size_bytes: 18,
            file_count: 1,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            selected_by_default: true,
            process_names: Vec::new(),
            registry_keys: Vec::new(),
            notes: None,
            restore_phase: 6,
        };

        let req = BackupRequest {
            destination_root: dir.path().join("dest"),
            backup_folder_name: Some("CollisionFree".to_string()),
            source_os: sample_os(),
            items: vec![
                make_item("portable_service_app.1", &f1, "{USERPROFILE}\\one.txt"),
                make_item("portable_service_app_1", &f2, "{USERPROFILE}\\two.txt"),
                make_item("PORTABLE_SERVICE_APP_1", &f3, "{USERPROFILE}\\three.txt"),
            ],
            packages: Vec::new(),
            hardware_drivers: Vec::new(),
            extra_artifacts: Vec::new(),
            manual_checklist: Vec::new(),
            user_note: None,
            exclusion_rules: ExclusionRules::default(),
            item_exclude_patterns: BTreeMap::new(),
            encrypt: false,
            recovery_key: None,
            copy_binaries: Vec::new(),
        };

        let cancel = AtomicBool::new(false);
        let res = execute_backup(&req, &cancel, &|_| false, &|_| {}).expect("backup");
        assert_eq!(res.manifest.entries.len(), 3);
        let paths: HashSet<String> = res
            .manifest
            .entries
            .iter()
            .map(|e| e.relative_payload_path.to_lowercase())
            .collect();
        assert_eq!(paths.len(), 3);

        let report = verify_checksums(&res.backup_dir, &res.checksums_path, None).expect("verify");
        assert!(report.ok);
        assert_eq!(report.failures.len(), 0);
    }

    #[test]
    fn backup_keeps_trados_target_and_game_checkpoint_while_excluding_rust_target() {
        let dir = tempdir().expect("tempdir");
        let docs = dir.path().join("Documents");
        let trados_file = docs.join("Studio 2024\\Projects\\P1\\Target\\doc.docx");
        let rust_target_file = docs.join("my_crate\\target\\debug\\app.exe");
        let cargo_toml = docs.join("my_crate\\Cargo.toml");
        fs::create_dir_all(trados_file.parent().unwrap()).expect("mkdir trados");
        fs::create_dir_all(rust_target_file.parent().unwrap()).expect("mkdir rust target");
        fs::write(&trados_file, b"trados-data").expect("write trados");
        fs::write(&cargo_toml, b"[package]\nname = \"demo\"\n").expect("write cargo");
        fs::write(&rust_target_file, b"compiled-bin").expect("write rust bin");

        let game = dir.path().join("MyGame");
        let checkpoint_save = game.join("checkpoints\\autosave.bin");
        fs::create_dir_all(checkpoint_save.parent().unwrap()).expect("mkdir game");
        fs::write(&checkpoint_save, b"save-bytes").expect("write game save");

        let req = BackupRequest {
            destination_root: dir.path().join("dest"),
            backup_folder_name: Some("ContextExclusions".to_string()),
            source_os: sample_os(),
            items: vec![
                DiscoveredItem {
                    id: "docs".to_string(),
                    name: "Documents".to_string(),
                    category: ItemCategory::PersonalCloud,
                    source_paths: vec![docs.to_string_lossy().into_owned()],
                    restore_target: "{DOCUMENTS}".to_string(),
                    source_mappings: Vec::new(),
                    size_bytes: 100,
                    file_count: 3,
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: false,
                    selected_by_default: true,
                    process_names: Vec::new(),
                    registry_keys: Vec::new(),
                    notes: None,
                    restore_phase: 6,
                },
                DiscoveredItem {
                    id: "my_game".to_string(),
                    name: "My Game".to_string(),
                    category: ItemCategory::GameSaves,
                    source_paths: vec![game.to_string_lossy().into_owned()],
                    restore_target: "{SAVED_GAMES}\\MyGame".to_string(),
                    source_mappings: Vec::new(),
                    size_bytes: 10,
                    file_count: 1,
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: false,
                    selected_by_default: true,
                    process_names: Vec::new(),
                    registry_keys: Vec::new(),
                    notes: None,
                    restore_phase: 5,
                },
            ],
            packages: Vec::new(),
            hardware_drivers: Vec::new(),
            extra_artifacts: Vec::new(),
            manual_checklist: Vec::new(),
            user_note: None,
            exclusion_rules: ExclusionRules::default(),
            item_exclude_patterns: BTreeMap::new(),
            encrypt: false,
            recovery_key: None,
            copy_binaries: Vec::new(),
        };

        let cancel = AtomicBool::new(false);
        let res = execute_backup(&req, &cancel, &|_| false, &|_| {}).expect("backup");
        let targets: Vec<&str> = res
            .manifest
            .entries
            .iter()
            .map(|e| e.restore_target.as_str())
            .collect();
        assert!(targets.iter().any(|t| t.ends_with("Target\\doc.docx")));
        assert!(targets.iter().any(|t| t.ends_with("Cargo.toml")));
        assert!(targets
            .iter()
            .any(|t| t.ends_with("checkpoints\\autosave.bin")));
        assert!(!targets.iter().any(|t| t.ends_with("app.exe")));
    }

    #[test]
    fn restore_guide_uses_powershell_local_exe_prefix() {
        let mut manifest = Manifest {
            format_version: MANIFEST_FORMAT_VERSION,
            backup_id: "guide-id".to_string(),
            created_at: Utc::now(),
            source_os: sample_os(),
            encrypted: false,
            user_note: None,
            entries: Vec::new(),
            packages: Vec::new(),
            hardware_drivers: Vec::new(),
            skipped_files: Vec::new(),
            manual_checklist: Vec::new(),
            total_bytes: 0,
            total_files: 0,
        };
        let plain_guide = generate_restore_guide(&manifest);
        assert!(plain_guide.contains(".\\reclaim-cli.exe verify . --json"));
        assert!(plain_guide.contains(".\\reclaim-cli.exe restore . --phase all --dry-run --json"));
        assert!(plain_guide.contains(".\\reclaim-cli.exe restore . --phase all --json"));

        manifest.encrypted = true;
        let enc_guide = generate_restore_guide(&manifest);
        assert!(enc_guide.contains(".\\reclaim-cli.exe verify . --key-env RECLAIM_KEY --json"));
        assert!(enc_guide.contains(
            ".\\reclaim-cli.exe restore . --phase all --dry-run --key-env RECLAIM_KEY --json"
        ));
        assert!(enc_guide
            .contains(".\\reclaim-cli.exe restore . --phase all --key-env RECLAIM_KEY --json"));
    }

    #[test]
    fn backup_skips_destination_and_staging_when_inside_source_and_rejects_source_inside_dest() {
        let dir = tempdir().expect("tempdir");
        let src_root = dir.path().join("workspace");
        let dest_root = src_root.join("Backups");
        fs::create_dir_all(&src_root).expect("mkdir src");
        fs::write(src_root.join("notes.txt"), b"hello world").expect("write notes");
        fs::create_dir_all(&dest_root).expect("mkdir dest");
        fs::write(dest_root.join("old.txt"), b"preexisting").expect("write old");

        let req = BackupRequest {
            destination_root: dest_root.clone(),
            backup_folder_name: Some("SelfRefTest".to_string()),
            source_os: sample_os(),
            items: vec![DiscoveredItem {
                id: "workspace_item".to_string(),
                name: "Workspace".to_string(),
                category: ItemCategory::PersonalCloud,
                source_paths: vec![src_root.to_string_lossy().into_owned()],
                restore_target: r"C:\Restored\Workspace".to_string(),
                source_mappings: Vec::new(),
                size_bytes: 11,
                file_count: 1,
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                selected_by_default: true,
                process_names: Vec::new(),
                registry_keys: Vec::new(),
                notes: None,
                restore_phase: 6,
            }],
            packages: Vec::new(),
            hardware_drivers: Vec::new(),
            extra_artifacts: Vec::new(),
            manual_checklist: Vec::new(),
            user_note: None,
            exclusion_rules: ExclusionRules::default(),
            item_exclude_patterns: BTreeMap::new(),
            encrypt: false,
            recovery_key: None,
            copy_binaries: Vec::new(),
        };

        let cancel = AtomicBool::new(false);
        let res = execute_backup(&req, &cancel, &|_| false, &|_| {}).expect("backup");
        assert_eq!(res.manifest.entries.len(), 1);
        assert!(res.manifest.entries[0]
            .restore_target
            .ends_with("notes.txt"));
        assert!(!res
            .manifest
            .entries
            .iter()
            .any(|e| e.relative_payload_path.contains(".reclaim_staging_")));

        let nested_src = dest_root.join("nested_source");
        fs::create_dir_all(&nested_src).expect("mkdir nested");
        fs::write(nested_src.join("a.txt"), b"x").expect("write a");
        let bad_req = BackupRequest {
            backup_folder_name: Some("SelfRefReject".to_string()),
            items: vec![DiscoveredItem {
                id: "inside_dest".to_string(),
                name: "Inside Dest".to_string(),
                category: ItemCategory::PersonalCloud,
                source_paths: vec![nested_src.to_string_lossy().into_owned()],
                restore_target: r"C:\Restored\Inside".to_string(),
                source_mappings: Vec::new(),
                size_bytes: 1,
                file_count: 1,
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                selected_by_default: true,
                process_names: Vec::new(),
                registry_keys: Vec::new(),
                notes: None,
                restore_phase: 6,
            }],
            ..req
        };
        let bad_res = execute_backup(&bad_req, &cancel, &|_| false, &|_| {});
        assert!(bad_res.is_err());
    }

    #[test]
    fn drive_root_destination_allows_same_drive_sources_and_skips_staging_dirs() {
        let drive_root = normalize_path_components_for_containment(Path::new(r"D:\"));
        let staging = extend_normalized_components(&drive_root, Path::new(".reclaim_staging_abc"));
        let final_dir =
            extend_normalized_components(&drive_root, Path::new("ReclaimBackup_2026-01-01_120000"));
        assert!(is_filesystem_root_components(&drive_root));

        let same_drive_src = normalize_path_components_for_containment(Path::new(r"D:\Games\Save"));
        assert!(!is_self_referential_source(
            &same_drive_src,
            &drive_root,
            &staging,
            &final_dir,
            true,
        ));
        assert!(!should_skip_walk_dir_for_containment(
            &extend_normalized_components(&same_drive_src, Path::new("Profile")),
            &same_drive_src,
            &drive_root,
            &staging,
            &final_dir,
            true,
        ));
        assert!(is_self_referential_source(
            &staging,
            &drive_root,
            &staging,
            &final_dir,
            true,
        ));
        assert!(is_self_referential_source(
            &final_dir,
            &drive_root,
            &staging,
            &final_dir,
            true,
        ));
        assert!(should_skip_walk_dir_for_containment(
            &staging,
            &drive_root,
            &drive_root,
            &staging,
            &final_dir,
            true,
        ));
        assert!(should_skip_walk_dir_for_containment(
            &final_dir,
            &drive_root,
            &drive_root,
            &staging,
            &final_dir,
            true,
        ));
        assert!(should_skip_walk_dir_for_containment(
            &extend_normalized_components(&same_drive_src, Path::new(".reclaim_staging_old")),
            &same_drive_src,
            &drive_root,
            &staging,
            &final_dir,
            true,
        ));

        let dir = tempdir().expect("tempdir");
        let parent_root = dir.path().join("drive_parent");
        let src_dir = parent_root.join("source");
        let stale_staging = src_dir.join(".reclaim_staging_stale");
        let sibling_dest = parent_root.join("backup_out");
        fs::create_dir_all(&stale_staging).expect("mkdir stale");
        fs::write(src_dir.join("save.dat"), b"game-data").expect("write save");
        fs::write(stale_staging.join("ignored.bin"), b"stale").expect("write stale");

        let req = BackupRequest {
            destination_root: sibling_dest,
            backup_folder_name: Some("SameParentBackup".to_string()),
            source_os: sample_os(),
            items: vec![DiscoveredItem {
                id: "same_parent_item".to_string(),
                name: "Same Parent".to_string(),
                category: ItemCategory::GameSaves,
                source_paths: vec![src_dir.to_string_lossy().into_owned()],
                restore_target: r"C:\Restored\SameParent".to_string(),
                source_mappings: Vec::new(),
                size_bytes: 9,
                file_count: 1,
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                selected_by_default: true,
                process_names: Vec::new(),
                registry_keys: Vec::new(),
                notes: None,
                restore_phase: 4,
            }],
            packages: Vec::new(),
            hardware_drivers: Vec::new(),
            extra_artifacts: Vec::new(),
            manual_checklist: Vec::new(),
            user_note: None,
            exclusion_rules: ExclusionRules::default(),
            item_exclude_patterns: BTreeMap::new(),
            encrypt: false,
            recovery_key: None,
            copy_binaries: Vec::new(),
        };

        let cancel = AtomicBool::new(false);
        let res = execute_backup(&req, &cancel, &|_| false, &|_| {}).expect("backup");
        assert_eq!(res.manifest.entries.len(), 1);
        assert!(res.manifest.entries[0].restore_target.ends_with("save.dat"));
        assert!(!res
            .manifest
            .entries
            .iter()
            .any(|e| e.relative_payload_path.contains(".reclaim_staging_")));

        let nested_dest = src_dir.join("nested_backup_dest");
        let nested_req = BackupRequest {
            destination_root: nested_dest,
            backup_folder_name: Some("NestedDestBackup".to_string()),
            ..req
        };
        let nested_res = execute_backup(&nested_req, &cancel, &|_| false, &|_| {}).expect("nested");
        assert_eq!(nested_res.manifest.entries.len(), 1);
        assert!(nested_res.manifest.entries[0]
            .restore_target
            .ends_with("save.dat"));
    }

    #[test]
    fn backup_rejects_invalid_folder_names_strips_readonly_on_copied_binaries_and_cleans_readonly_staging(
    ) {
        let dir = tempdir().expect("tempdir");
        let src = dir.path().join("a.txt");
        fs::write(&src, b"hello").expect("write a");

        for bad_folder in [
            "",
            "   ",
            ".",
            "..",
            "../escape",
            r"sub\nested",
            "sub/nested",
            "C:colon",
            "CON",
            "COM\u{00b9}",
            "bad\0name",
            "trailing.",
        ] {
            let req = BackupRequest {
                destination_root: dir.path().join("dest_bad"),
                backup_folder_name: Some(bad_folder.to_string()),
                source_os: sample_os(),
                items: Vec::new(),
                packages: Vec::new(),
                hardware_drivers: Vec::new(),
                extra_artifacts: Vec::new(),
                manual_checklist: Vec::new(),
                user_note: None,
                exclusion_rules: ExclusionRules::default(),
                item_exclude_patterns: BTreeMap::new(),
                encrypt: false,
                recovery_key: None,
                copy_binaries: Vec::new(),
            };
            let cancel = AtomicBool::new(false);
            let res = execute_backup(&req, &cancel, &|_| false, &|_| {});
            assert!(
                res.is_err(),
                "expected invalid backup_folder_name rejection for '{bad_folder}'"
            );
        }

        // Reserved item_id must never produce a reserved directory segment
        let reserved_seg = sanitize_path_segment("CON");
        assert!(!crate::path_safety::is_windows_reserved_device_name(
            &reserved_seg
        ));

        // Readonly copied binary must have READONLY cleared in backup root and StagingGuard must delete readonly staging files
        let ro_bin = dir.path().join("reclaim-cli.exe");
        fs::write(&ro_bin, b"MZ-readonly-cli").expect("write ro_bin");
        let mut perms = fs::metadata(&ro_bin).expect("meta").permissions();
        perms.set_readonly(true);
        fs::set_permissions(&ro_bin, perms).expect("set readonly on source bin");

        let key = RecoveryKey::generate();
        let ok_req = BackupRequest {
            destination_root: dir.path().join("dest_ok"),
            backup_folder_name: Some("WithReadonlyBin".to_string()),
            source_os: sample_os(),
            items: vec![DiscoveredItem {
                id: "CON".to_string(),
                name: "Reserved Item ID".to_string(),
                category: ItemCategory::PersonalCloud,
                source_paths: vec![src.to_string_lossy().into_owned()],
                restore_target: r"{DOCUMENTS}\a.txt".to_string(),
                source_mappings: Vec::new(),
                size_bytes: 5,
                file_count: 1,
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                selected_by_default: true,
                process_names: Vec::new(),
                registry_keys: Vec::new(),
                notes: None,
                restore_phase: 6,
            }],
            packages: Vec::new(),
            hardware_drivers: Vec::new(),
            extra_artifacts: Vec::new(),
            manual_checklist: Vec::new(),
            user_note: None,
            exclusion_rules: ExclusionRules::default(),
            item_exclude_patterns: BTreeMap::new(),
            encrypt: true,
            recovery_key: Some(key.clone()),
            copy_binaries: vec![ro_bin.clone()],
        };
        let cancel = AtomicBool::new(false);
        let backup_res = execute_backup(&ok_req, &cancel, &|_| false, &|_| {}).expect("backup ok");
        let copied_bin = backup_res.backup_dir.join("reclaim-cli.exe");
        assert!(copied_bin.is_file());
        assert!(
            !fs::metadata(&copied_bin)
                .expect("meta copied")
                .permissions()
                .readonly(),
            "copied binary in backup root must have READONLY stripped"
        );
        assert!(backup_res
            .backup_dir
            .join(crate::checksum::BINARIES_CHECKSUMS_ENC_FILENAME)
            .is_file());

        let staging_test = dir.path().join("staging_ro_cleanup");
        fs::create_dir_all(&staging_test).expect("mkdir staging_test");
        let ro_inside = staging_test.join("readonly.exe");
        fs::write(&ro_inside, b"MZ").expect("write ro_inside");
        let mut p2 = fs::metadata(&ro_inside).expect("meta").permissions();
        p2.set_readonly(true);
        fs::set_permissions(&ro_inside, p2).expect("set readonly");
        {
            let _guard = StagingGuard::new(staging_test.clone());
        }
        assert!(
            !staging_test.exists(),
            "StagingGuard::drop must clean up readonly files inside staging dir"
        );

        let _ = crate::path_safety::clear_readonly_attribute(&ro_bin);

        // Oversized vault_header.json (> MAX_VAULT_HEADER_BYTES) must be rejected by read_vault_header
        let oversized_dir = dir.path().join("oversized_header_backup");
        fs::create_dir_all(&oversized_dir).expect("mkdir oversized");
        fs::write(
            oversized_dir.join(VAULT_HEADER_FILENAME),
            vec![b' '; (MAX_VAULT_HEADER_BYTES as usize) + 128],
        )
        .expect("write oversized header");
        let ov_err = read_vault_header(&oversized_dir).expect_err("must reject oversized header");
        assert!(matches!(ov_err, BackupError::Io(_)));

        // BackupArtifact can be constructed, cloned, backed up, and dropped cleanly (zeroizing bytes)
        let artifact = BackupArtifact {
            item_id: "wifi_secret".to_string(),
            item_name: "Wi-Fi Secret".to_string(),
            category: ItemCategory::NetworkVpn,
            relative_payload_path: "payload/08_network_and_hardware/wifi/profile.xml".to_string(),
            restore_target: r"{PROGRAMDATA}\Reclaim\wifi.xml".to_string(),
            bytes: b"<WLANProfile><keyMaterial>supersecret</keyMaterial></WLANProfile>".to_vec(),
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Sensitive,
            requires_admin: true,
            restore_phase: 1,
        };
        drop(artifact);
    }
}
