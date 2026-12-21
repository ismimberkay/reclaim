use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::crypto::VaultCrypto;
use crate::models::{Manifest, OsCompat, OsInfo, PendingEntry, RollbackSession};
use crate::path_safety::{
    atomic_write_bytes, is_windows_reserved_device_name, read_bounded_string,
    validate_absolute_target_path, validate_safe_restore_target, windows_long_path,
    MAX_METADATA_ARTIFACT_BYTES,
};
use crate::restore::{
    normalize_target_dedup_key, restore_single_entry, PathTokenResolver, RestoreError,
};
use crate::rollback::RollbackJournal;

#[derive(Debug, Error)]
pub enum PendingError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("pending entry not found: {0}")]
    NotFound(String),
    #[error("restore error: {0}")]
    Restore(#[from] RestoreError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApplyFailure {
    pub pending_id: String,
    pub item_id: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PendingApplyResult {
    pub applied_ids: Vec<String>,
    pub skipped_not_ready: usize,
    pub failed: Vec<PendingApplyFailure>,
}

#[derive(Debug, Clone, Default)]
pub struct PendingApplyOptions<'a> {
    pub current_os: Option<&'a OsInfo>,
    pub allow_os_mismatch: bool,
    pub is_elevated: bool,
    pub only_ids: Option<&'a [String]>,
}

#[derive(Debug, Clone)]
pub struct PendingQueue {
    path: PathBuf,
    entries: Vec<PendingEntry>,
}

impl PendingQueue {
    pub fn load(path: &Path) -> Result<Self, PendingError> {
        if !windows_long_path(path).is_file() {
            return Ok(Self {
                path: path.to_path_buf(),
                entries: Vec::new(),
            });
        }
        let raw = read_bounded_string(path, MAX_METADATA_ARTIFACT_BYTES)?;
        let entries: Vec<PendingEntry> = serde_json::from_str(&raw)?;
        Ok(Self {
            path: path.to_path_buf(),
            entries,
        })
    }

    pub fn save(&self) -> Result<(), PendingError> {
        let bytes = serde_json::to_vec_pretty(&self.entries)?;
        atomic_write_bytes(&self.path, &bytes)?;
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn entries(&self) -> &[PendingEntry] {
        &self.entries
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn enqueue(&mut self, entry: PendingEntry) {
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|e| e.backup_id == entry.backup_id && e.entry_id == entry.entry_id)
        {
            *existing = entry;
            return;
        }
        self.entries.push(entry);
    }

    pub fn rescan(&mut self, resolver: &dyn PathTokenResolver) -> usize {
        let mut ready_count = 0usize;
        for entry in &mut self.entries {
            if let Some(remapped) = &entry.remapped_target {
                let is_ready =
                    validate_remapped_target_for_token(remapped, &entry.original_target_token)
                        .map(|p| {
                            is_remapped_target_ready_for_entry(
                                &p,
                                remapped,
                                &entry.original_target_token,
                            )
                        })
                        .unwrap_or(false);
                entry.resolved_target = Some(remapped.clone());
                entry.ready = is_ready;
                if is_ready {
                    ready_count += 1;
                }
                continue;
            }
            match resolver.resolve_target(&entry.original_target_token) {
                Ok(Some(resolved)) if validate_safe_restore_target(&resolved).is_ok() => {
                    entry.resolved_target = Some(resolved.to_string_lossy().into_owned());
                    entry.ready = true;
                    ready_count += 1;
                }
                Ok(_) | Err(_) => {
                    entry.resolved_target = None;
                    entry.ready = false;
                }
            }
        }
        ready_count
    }

    pub fn remap_entry(
        &mut self,
        id: &str,
        new_target_path: impl Into<String>,
    ) -> Result<&PendingEntry, PendingError> {
        self.remap(id, new_target_path)
    }

    pub fn remap(
        &mut self,
        id: &str,
        new_target_path: impl Into<String>,
    ) -> Result<&PendingEntry, PendingError> {
        let target = new_target_path.into();
        let validated = validate_absolute_target_path(&target)
            .map_err(|_| PendingError::Restore(RestoreError::UnsafePayloadPath(target.clone())))?;
        validate_safe_restore_target(&validated)
            .map_err(|_| PendingError::Restore(RestoreError::UnsafePayloadPath(target.clone())))?;

        let Some(pos) = self.entries.iter().position(|e| e.id == id) else {
            return Err(PendingError::NotFound(id.to_string()));
        };

        validate_remapped_target_for_token(&target, &self.entries[pos].original_target_token)
            .map_err(|_| PendingError::Restore(RestoreError::UnsafePayloadPath(target.clone())))?;

        let entry = &mut self.entries[pos];
        entry.remapped_target = Some(target.clone());
        entry.resolved_target = Some(target.clone());
        entry.ready =
            is_remapped_target_ready_for_entry(&validated, &target, &entry.original_target_token);
        Ok(entry)
    }

    pub fn apply_ready(
        &mut self,
        backup_dir: &Path,
        manifest: &Manifest,
        crypto_opt: Option<&VaultCrypto>,
        rollback_journal: Option<&RollbackJournal>,
        rollback_session: Option<&mut RollbackSession>,
    ) -> Result<PendingApplyResult, PendingError> {
        self.apply_ready_with_options(
            backup_dir,
            manifest,
            crypto_opt,
            rollback_journal,
            rollback_session,
            &PendingApplyOptions::default(),
        )
    }

    pub fn apply_ready_with_options(
        &mut self,
        backup_dir: &Path,
        manifest: &Manifest,
        crypto_opt: Option<&VaultCrypto>,
        rollback_journal: Option<&RollbackJournal>,
        mut rollback_session: Option<&mut RollbackSession>,
        options: &PendingApplyOptions<'_>,
    ) -> Result<PendingApplyResult, PendingError> {
        let mut result = PendingApplyResult::default();
        let mut remaining = Vec::with_capacity(self.entries.len());
        let mut seen_targets: HashSet<String> = HashSet::new();
        let mut drain_iter = std::mem::take(&mut self.entries).into_iter();

        while let Some(mut entry) = drain_iter.next() {
            if let Some(only_ids) = options.only_ids {
                if !only_ids.iter().any(|id| id == &entry.id) {
                    remaining.push(entry);
                    continue;
                }
            }

            if !entry.ready || entry.backup_id != manifest.backup_id {
                if entry.backup_id == manifest.backup_id && !entry.ready {
                    result.skipped_not_ready += 1;
                }
                remaining.push(entry);
                continue;
            }

            let Some(manifest_entry) = manifest.entries.iter().find(|e| e.id == entry.entry_id)
            else {
                result.failed.push(PendingApplyFailure {
                    pending_id: entry.id.clone(),
                    item_id: entry.item_id.clone(),
                    message: format!("manifest entry '{}' not found", entry.entry_id),
                });
                remaining.push(entry);
                continue;
            };

            if manifest_entry.os_compat != OsCompat::Common && !options.allow_os_mismatch {
                let compatible = options
                    .current_os
                    .is_some_and(|os| manifest_entry.os_compat.is_compatible_with(os));
                if !compatible {
                    result.failed.push(PendingApplyFailure {
                        pending_id: entry.id.clone(),
                        item_id: entry.item_id.clone(),
                        message: format!(
                            "os_compat_mismatch: entry requires {:?}",
                            manifest_entry.os_compat
                        ),
                    });
                    remaining.push(entry);
                    continue;
                }
            }

            if manifest_entry.requires_admin && !options.is_elevated {
                result.failed.push(PendingApplyFailure {
                    pending_id: entry.id.clone(),
                    item_id: entry.item_id.clone(),
                    message: "elevation_required: entry requires administrator privileges"
                        .to_string(),
                });
                remaining.push(entry);
                continue;
            }

            let is_remapped = entry.remapped_target.is_some();
            let Some(raw_target) = entry
                .remapped_target
                .as_deref()
                .or(entry.resolved_target.as_deref())
            else {
                result.skipped_not_ready += 1;
                remaining.push(entry);
                continue;
            };

            let mut target_path = match validate_absolute_target_path(raw_target) {
                Ok(p) => p,
                Err(msg) => {
                    result.failed.push(PendingApplyFailure {
                        pending_id: entry.id.clone(),
                        item_id: entry.item_id.clone(),
                        message: format!("unsafe target path '{raw_target}': {msg}"),
                    });
                    remaining.push(entry);
                    continue;
                }
            };

            if let Err(msg) = validate_safe_restore_target(&target_path) {
                result.failed.push(PendingApplyFailure {
                    pending_id: entry.id.clone(),
                    item_id: entry.item_id.clone(),
                    message: format!("unsafe target path '{raw_target}': {msg}"),
                });
                remaining.push(entry);
                continue;
            }

            if is_remapped {
                if !is_remapped_target_ready_for_entry(
                    &target_path,
                    raw_target,
                    &manifest_entry.restore_target,
                ) {
                    entry.ready = false;
                    result.skipped_not_ready += 1;
                    remaining.push(entry);
                    continue;
                }
            } else if !is_unremapped_existing_root_present(
                &entry.original_target_token,
                &target_path,
            ) {
                entry.ready = false;
                entry.resolved_target = None;
                result.skipped_not_ready += 1;
                remaining.push(entry);
                continue;
            }

            if !manifest_entry.is_directory && is_remapped {
                let Some(expected_name) = extract_target_filename(&manifest_entry.restore_target)
                else {
                    result.failed.push(PendingApplyFailure {
                        pending_id: entry.id.clone(),
                        item_id: entry.item_id.clone(),
                        message: format!(
                            "unsafe filename in restore_target '{}'",
                            manifest_entry.restore_target
                        ),
                    });
                    remaining.push(entry);
                    continue;
                };

                if !target_looks_like_explicit_file(&target_path, raw_target, expected_name) {
                    let Some(rel_segments) =
                        extract_remapped_relative_segments(&manifest_entry.restore_target)
                    else {
                        result.failed.push(PendingApplyFailure {
                            pending_id: entry.id.clone(),
                            item_id: entry.item_id.clone(),
                            message: format!(
                                "unsafe relative path in restore_target '{}'",
                                manifest_entry.restore_target
                            ),
                        });
                        remaining.push(entry);
                        continue;
                    };
                    for seg in rel_segments {
                        target_path.push(seg);
                    }
                }
            }

            if let Err(msg) = validate_safe_restore_target(&target_path) {
                result.failed.push(PendingApplyFailure {
                    pending_id: entry.id.clone(),
                    item_id: entry.item_id.clone(),
                    message: format!("unsafe target path '{}': {msg}", target_path.display()),
                });
                remaining.push(entry);
                continue;
            }

            let dedup_key = normalize_target_dedup_key(&target_path);
            if !seen_targets.insert(dedup_key) {
                result.failed.push(PendingApplyFailure {
                    pending_id: entry.id.clone(),
                    item_id: entry.item_id.clone(),
                    message: format!(
                        "duplicate target path in pending apply batch: '{}'",
                        target_path.display()
                    ),
                });
                remaining.push(entry);
                continue;
            }

            let session_ref = rollback_session.as_deref_mut();
            match restore_single_entry(
                backup_dir,
                manifest.encrypted,
                manifest_entry,
                &target_path,
                crypto_opt,
                rollback_journal,
                session_ref,
            ) {
                Ok(_) => {
                    result.applied_ids.push(entry.id);
                }
                Err(RestoreError::Rollback(rb_err)) => {
                    remaining.push(entry);
                    remaining.extend(drain_iter);
                    self.entries = remaining;
                    if !result.applied_ids.is_empty() {
                        let _ = self.save();
                    }
                    return Err(PendingError::Restore(RestoreError::Rollback(rb_err)));
                }
                Err(err) => {
                    result.failed.push(PendingApplyFailure {
                        pending_id: entry.id.clone(),
                        item_id: entry.item_id.clone(),
                        message: err.to_string(),
                    });
                    remaining.push(entry);
                }
            }
        }

        self.entries = remaining;
        if !result.applied_ids.is_empty() {
            if let (Some(journal), Some(session)) = (rollback_journal, rollback_session.as_deref())
            {
                journal
                    .save_session(session)
                    .map_err(|err| PendingError::Restore(RestoreError::Rollback(err)))?;
            }
            self.save()?;
        }

        Ok(result)
    }
}

fn validate_remapped_target_for_token(
    raw_target: &str,
    original_target_token: &str,
) -> Result<PathBuf, String> {
    let validated = validate_absolute_target_path(raw_target)?;
    validate_safe_restore_target(&validated)?;

    if let Some(expected_name) = extract_target_filename(original_target_token) {
        if !target_looks_like_explicit_file(&validated, raw_target, expected_name) {
            if let Some(rel_segments) = extract_remapped_relative_segments(original_target_token) {
                let mut effective = validated.clone();
                for seg in rel_segments {
                    effective.push(seg);
                }
                validate_safe_restore_target(&effective)?;
            }
        }
    }

    Ok(validated)
}

fn target_looks_like_explicit_file(
    target_path: &Path,
    raw_target: &str,
    expected_name: &str,
) -> bool {
    let long_target = windows_long_path(target_path);
    if long_target.is_dir() || raw_target.ends_with('\\') || raw_target.ends_with('/') {
        return false;
    }
    if long_target.is_file() {
        return true;
    }
    let Some(target_name) = target_path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if target_name.eq_ignore_ascii_case(expected_name) {
        return true;
    }
    let expected_ext = Path::new(expected_name)
        .extension()
        .and_then(|e| e.to_str());
    let target_ext = target_path.extension().and_then(|e| e.to_str());
    matches!((expected_ext, target_ext), (Some(e), Some(t)) if e.eq_ignore_ascii_case(t))
}

fn is_remapped_target_ready_for_entry(
    path: &Path,
    raw_target: &str,
    original_target_token: &str,
) -> bool {
    let long_path = windows_long_path(path);
    if long_path.is_dir() || long_path.is_file() {
        return true;
    }
    if raw_target.ends_with('\\') || raw_target.ends_with('/') {
        return false;
    }
    let Some(expected_name) = extract_target_filename(original_target_token) else {
        return false;
    };
    if target_looks_like_explicit_file(path, raw_target, expected_name) {
        return path.parent().is_some_and(|p| windows_long_path(p).is_dir());
    }
    false
}

fn parse_leading_token_and_rest(template: &str) -> Option<(&str, &str)> {
    let trimmed = template.trim();
    let after_open = trimmed.strip_prefix('{')?;
    let close_idx = after_open.find('}')?;
    let token_inner = &after_open[..close_idx];
    if token_inner.is_empty() {
        return None;
    }
    let valid_token = match token_inner.split_once(':') {
        Some((prefix, arg)) => {
            !prefix.is_empty()
                && !arg.is_empty()
                && prefix
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        }
        None => token_inner
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'),
    };
    if !valid_token {
        return None;
    }
    Some((token_inner, &after_open[close_idx + 1..]))
}

fn is_existing_only_token(token_inner: &str) -> bool {
    let prefix = token_inner
        .split_once(':')
        .map(|(p, _)| p)
        .unwrap_or(token_inner);
    matches!(prefix, "STEAM_LIBRARY" | "DEV_REPO" | "EXISTING_DIR")
}

fn extract_remapped_relative_segments(restore_target: &str) -> Option<Vec<&str>> {
    if let Some((_, rest)) = parse_leading_token_and_rest(restore_target) {
        let mut segments = Vec::new();
        for segment in rest.split(['\\', '/']) {
            if segment.is_empty() || segment == "." {
                continue;
            }
            if segment == ".."
                || segment.contains(':')
                || segment.contains('\0')
                || is_windows_reserved_device_name(segment)
            {
                return None;
            }
            segments.push(segment);
        }
        if !segments.is_empty() {
            return Some(segments);
        }
    }
    extract_target_filename(restore_target).map(|name| vec![name])
}

fn is_unremapped_existing_root_present(
    original_target_token: &str,
    resolved_target: &Path,
) -> bool {
    let Some((token_inner, _)) = parse_leading_token_and_rest(original_target_token) else {
        return true;
    };
    if !is_existing_only_token(token_inner) {
        return true;
    }
    let Some(rel_segments) = extract_remapped_relative_segments(original_target_token) else {
        return false;
    };
    let mut root = resolved_target;
    for _ in 0..rel_segments.len() {
        let Some(parent) = root.parent() else {
            return false;
        };
        root = parent;
    }
    windows_long_path(root).is_dir()
}

fn extract_target_filename(restore_target: &str) -> Option<&str> {
    let segment = restore_target
        .rsplit(['\\', '/'])
        .find(|segment| !segment.is_empty())?;
    if segment == "."
        || segment == ".."
        || segment.contains(':')
        || segment.contains('\0')
        || is_windows_reserved_device_name(segment)
    {
        return None;
    }
    Some(segment)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn extract_target_filename_rejects_traversal_and_ads() {
        assert_eq!(
            extract_target_filename("{APPDATA}\\Vencord\\settings.json"),
            Some("settings.json")
        );
        assert_eq!(extract_target_filename("{APPDATA}\\.."), None);
        assert_eq!(extract_target_filename("{APPDATA}\\."), None);
        assert_eq!(extract_target_filename("{APPDATA}\\file.txt:ads"), None);
        assert_eq!(extract_target_filename("D:"), None);
        assert_eq!(extract_target_filename(""), None);
        assert_eq!(extract_target_filename("{APPDATA}\\CON.txt"), None);
    }

    #[test]
    fn pending_remap_validation_rescan_existence_os_compat_admin_and_dir_target() {
        use crate::checksum::sha256_bytes;
        use crate::models::{ItemCategory, ManifestEntry, Sensitivity};
        use crate::restore::MapPathResolver;
        use chrono::Utc;
        use tempfile::tempdir;

        let dir = tempdir().expect("tempdir");
        let backup_dir = dir.path().join("backup");
        fs::create_dir_all(backup_dir.join("payload")).expect("mkdir payload");
        fs::write(backup_dir.join("payload\\a.cfg"), b"cfg-v1").expect("write a");
        fs::write(backup_dir.join("payload\\admin.ini"), b"adm-v1").expect("write admin");
        fs::write(backup_dir.join("payload\\win10.ini"), b"w10-v1").expect("write win10");

        let queue_path = dir.path().join("pending_restores.json");
        let mut queue = PendingQueue::load(&queue_path).expect("load queue");

        let make_pending = |id: &str, entry_id: &str, token: &str| PendingEntry {
            id: id.to_string(),
            backup_id: "bkp-1".to_string(),
            backup_dir: backup_dir.to_string_lossy().into_owned(),
            entry_id: entry_id.to_string(),
            item_id: format!("item_{entry_id}"),
            item_name: format!("Item {entry_id}"),
            original_target_token: token.to_string(),
            resolved_target: None,
            remapped_target: None,
            reason: "target_not_ready".to_string(),
            ready: false,
            created_at: Utc::now(),
            encrypted: None,
        };

        queue.enqueue(make_pending("p1", "e1", "{STEAM_LIBRARY:730}\\cfg\\a.cfg"));
        queue.enqueue(make_pending("p2", "e2", "{PROGRAMDATA}\\App\\admin.ini"));
        queue.enqueue(make_pending("p3", "e3", "{APPDATA}\\TaskbarX\\win10.ini"));

        for bad in [
            "\\\\attacker\\share\\a.cfg",
            "relative\\a.cfg",
            "C:drive_rel.cfg",
            "C:\\dir\\..\\evil.cfg",
            "C:\\dir\\a.cfg:ads",
            "C:\\dir\\NUL.cfg",
        ] {
            assert!(
                queue.remap("p1", bad).is_err(),
                "remap should reject unsafe path '{bad}'"
            );
        }

        let new_dir = dir.path().join("missing_parent\\NewGameDir");
        let remapped_entry = queue
            .remap("p1", new_dir.to_string_lossy().into_owned())
            .expect("remap p1");
        assert!(!remapped_entry.ready);
        let resolver = MapPathResolver::new();
        assert_eq!(queue.rescan(&resolver), 0);
        assert!(!queue.entries()[0].ready);

        fs::create_dir_all(&new_dir).expect("create remapped dir");
        assert_eq!(queue.rescan(&resolver), 1);
        assert!(queue.entries()[0].ready);

        let trailing_dir = format!("{}\\", dir.path().join("MissingTrailingDir").display());
        let trailing_entry = queue.remap("p1", trailing_dir).expect("remap trailing dir");
        assert!(!trailing_entry.ready);
        assert_eq!(queue.rescan(&resolver), 0);

        let remapped_dir = dir.path().join("UncreatedFolder");
        let not_ready_dir = queue
            .remap("p1", remapped_dir.to_string_lossy().into_owned())
            .expect("remap p1 to uncreated dir");
        assert!(!not_ready_dir.ready);
        fs::create_dir_all(&remapped_dir).expect("create remapped dir");
        assert_eq!(queue.rescan(&resolver), 1);
        assert!(queue.entries()[0].ready);
        fs::create_dir_all(dir.path().join("admin_out")).expect("mkdir admin_out");
        let admin_target = dir.path().join("admin_out\\admin.ini");
        queue
            .remap("p2", admin_target.to_string_lossy().into_owned())
            .expect("remap p2");
        fs::create_dir_all(dir.path().join("w10_out")).expect("mkdir w10_out");
        let win10_target = dir.path().join("w10_out\\win10.ini");
        queue
            .remap("p3", win10_target.to_string_lossy().into_owned())
            .expect("remap p3");

        let win11 = OsInfo {
            product_name: "Windows 11 Pro".to_string(),
            display_version: "24H2".to_string(),
            build_number: 26100,
            major_version: 10,
            arch: "x86_64".to_string(),
            computer_name: "PC".to_string(),
            username: "tester".to_string(),
            license_status: None,
        };

        let manifest = Manifest {
            format_version: 1,
            backup_id: "bkp-1".to_string(),
            created_at: Utc::now(),
            source_os: win11.clone(),
            encrypted: false,
            user_note: None,
            entries: vec![
                ManifestEntry {
                    id: "e1".to_string(),
                    item_id: "item_e1".to_string(),
                    item_name: "Item e1".to_string(),
                    category: ItemCategory::GameSaves,
                    relative_payload_path: "payload/a.cfg".to_string(),
                    vault_file_id: None,
                    source_path: String::new(),
                    restore_target: "{STEAM_LIBRARY:730}\\cfg\\a.cfg".to_string(),
                    size_bytes: 6,
                    sha256: sha256_bytes(b"cfg-v1"),
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: false,
                    restore_phase: 4,
                    process_names: Vec::new(),
                    is_directory: false,
                },
                ManifestEntry {
                    id: "e2".to_string(),
                    item_id: "item_e2".to_string(),
                    item_name: "Item e2".to_string(),
                    category: ItemCategory::AppSettingsMods,
                    relative_payload_path: "payload/admin.ini".to_string(),
                    vault_file_id: None,
                    source_path: String::new(),
                    restore_target: "{PROGRAMDATA}\\App\\admin.ini".to_string(),
                    size_bytes: 6,
                    sha256: sha256_bytes(b"adm-v1"),
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: true,
                    restore_phase: 3,
                    process_names: Vec::new(),
                    is_directory: false,
                },
                ManifestEntry {
                    id: "e3".to_string(),
                    item_id: "item_e3".to_string(),
                    item_name: "Item e3".to_string(),
                    category: ItemCategory::WindowsSettings,
                    relative_payload_path: "payload/win10.ini".to_string(),
                    vault_file_id: None,
                    source_path: String::new(),
                    restore_target: "{APPDATA}\\TaskbarX\\win10.ini".to_string(),
                    size_bytes: 6,
                    sha256: sha256_bytes(b"w10-v1"),
                    os_compat: OsCompat::Win10Only,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: false,
                    restore_phase: 3,
                    process_names: Vec::new(),
                    is_directory: false,
                },
            ],
            packages: Vec::new(),
            hardware_drivers: Vec::new(),
            skipped_files: Vec::new(),
            manual_checklist: Vec::new(),
            total_bytes: 18,
            total_files: 3,
        };

        let res = queue
            .apply_ready_with_options(
                &backup_dir,
                &manifest,
                None,
                None,
                None,
                &PendingApplyOptions {
                    current_os: Some(&win11),
                    allow_os_mismatch: false,
                    is_elevated: false,
                    only_ids: None,
                },
            )
            .expect("apply ready");

        assert_eq!(res.applied_ids, vec!["p1"]);
        assert_eq!(res.failed.len(), 2);
        assert!(remapped_dir.is_dir());
        assert_eq!(
            fs::read_to_string(remapped_dir.join("cfg\\a.cfg")).expect("read a.cfg"),
            "cfg-v1"
        );
        assert!(!admin_target.exists());
        assert!(!win10_target.exists());

        let only_p2 = vec!["p2".to_string()];
        let res2 = queue
            .apply_ready_with_options(
                &backup_dir,
                &manifest,
                None,
                None,
                None,
                &PendingApplyOptions {
                    current_os: Some(&win11),
                    allow_os_mismatch: false,
                    is_elevated: true,
                    only_ids: Some(&only_p2),
                },
            )
            .expect("apply p2 elevated");
        assert_eq!(res2.applied_ids, vec!["p2"]);
        assert_eq!(
            fs::read_to_string(&admin_target).expect("read admin"),
            "adm-v1"
        );
        assert_eq!(queue.len(), 1);
    }

    #[test]
    fn remap_nonexistent_file_in_existing_parent_stays_ready_across_rescan_and_applies() {
        use crate::checksum::sha256_bytes;
        use crate::models::{ItemCategory, ManifestEntry, Sensitivity};
        use crate::restore::MapPathResolver;
        use chrono::Utc;
        use tempfile::tempdir;

        let dir = tempdir().expect("tempdir");
        let backup_dir = dir.path().join("backup");
        let existing_parent = dir.path().join("InstalledApp\\config");
        fs::create_dir_all(backup_dir.join("payload")).expect("mkdir payload");
        fs::create_dir_all(&existing_parent).expect("mkdir existing parent");
        fs::write(backup_dir.join("payload\\settings.json"), b"{\"ok\":true}")
            .expect("write payload");

        let target_file = existing_parent.join("settings.json");
        assert!(!target_file.exists());

        let queue_path = dir.path().join("pending_restores.json");
        let mut queue = PendingQueue::load(&queue_path).expect("load queue");
        queue.enqueue(PendingEntry {
            id: "p-file".to_string(),
            backup_id: "bkp-file".to_string(),
            backup_dir: backup_dir.to_string_lossy().into_owned(),
            entry_id: "e-file".to_string(),
            item_id: "qa_pending".to_string(),
            item_name: "QA Pending".to_string(),
            original_target_token: "{EXISTING_DIR:C:\\Missing}\\settings.json".to_string(),
            resolved_target: None,
            remapped_target: None,
            reason: "target_not_ready".to_string(),
            ready: false,
            created_at: Utc::now(),
            encrypted: None,
        });

        let remapped = queue
            .remap("p-file", target_file.to_string_lossy().into_owned())
            .expect("remap to file in existing parent");
        assert!(remapped.ready);

        let resolver = MapPathResolver::new();
        assert_eq!(queue.rescan(&resolver), 1);
        assert!(queue.entries()[0].ready);

        let win11 = OsInfo {
            product_name: "Windows 11 Pro".to_string(),
            display_version: "24H2".to_string(),
            build_number: 26100,
            major_version: 10,
            arch: "x86_64".to_string(),
            computer_name: "PC".to_string(),
            username: "tester".to_string(),
            license_status: None,
        };
        let manifest = Manifest {
            format_version: 1,
            backup_id: "bkp-file".to_string(),
            created_at: Utc::now(),
            source_os: win11.clone(),
            encrypted: false,
            user_note: None,
            entries: vec![ManifestEntry {
                id: "e-file".to_string(),
                item_id: "qa_pending".to_string(),
                item_name: "QA Pending".to_string(),
                category: ItemCategory::AppSettingsMods,
                relative_payload_path: "payload/settings.json".to_string(),
                vault_file_id: None,
                source_path: String::new(),
                restore_target: "{EXISTING_DIR:C:\\Missing}\\settings.json".to_string(),
                size_bytes: 11,
                sha256: sha256_bytes(b"{\"ok\":true}"),
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                restore_phase: 3,
                process_names: Vec::new(),
                is_directory: false,
            }],
            packages: Vec::new(),
            hardware_drivers: Vec::new(),
            skipped_files: Vec::new(),
            manual_checklist: Vec::new(),
            total_bytes: 11,
            total_files: 1,
        };

        let apply_res = queue
            .apply_ready_with_options(
                &backup_dir,
                &manifest,
                None,
                None,
                None,
                &PendingApplyOptions {
                    current_os: Some(&win11),
                    allow_os_mismatch: false,
                    is_elevated: false,
                    only_ids: None,
                },
            )
            .expect("apply ready");

        assert_eq!(apply_res.applied_ids, vec!["p-file"]);
        assert!(apply_res.failed.is_empty());
        assert!(queue.is_empty());
        assert_eq!(
            fs::read_to_string(&target_file).expect("read restored file"),
            "{\"ok\":true}"
        );
    }

    #[test]
    fn remap_preserves_subdirectories_handles_extensionless_and_dotted_dirs_without_ghost_dirs() {
        use crate::checksum::sha256_bytes;
        use crate::models::{ItemCategory, ManifestEntry, Sensitivity};
        use crate::restore::MapPathResolver;
        use chrono::Utc;
        use tempfile::tempdir;

        let dir = tempdir().expect("tempdir");
        let backup_dir = dir.path().join("backup");
        fs::create_dir_all(backup_dir.join("payload")).expect("mkdir payload");
        fs::write(backup_dir.join("payload\\env"), b"SECRET=1").expect("write env");
        fs::write(backup_dir.join("payload\\settings.json"), b"{\"a\":1}").expect("write json");
        fs::write(backup_dir.join("payload\\sub1_cfg"), b"sub1").expect("write sub1");
        fs::write(backup_dir.join("payload\\sub2_cfg"), b"sub2").expect("write sub2");
        fs::write(backup_dir.join("payload\\ghost_env"), b"GHOST=1").expect("write ghost");

        let queue_path = dir.path().join("pending_restores.json");
        let mut queue = PendingQueue::load(&queue_path).expect("load queue");

        let mk_pending = |id: &str, entry_id: &str, token: &str| PendingEntry {
            id: id.to_string(),
            backup_id: "bkp-remap".to_string(),
            backup_dir: backup_dir.to_string_lossy().into_owned(),
            entry_id: entry_id.to_string(),
            item_id: format!("item_{entry_id}"),
            item_name: format!("Item {entry_id}"),
            original_target_token: token.to_string(),
            resolved_target: None,
            remapped_target: None,
            reason: "target_not_ready".to_string(),
            ready: false,
            created_at: Utc::now(),
            encrypted: None,
        };

        queue.enqueue(mk_pending("p_env", "e_env", "{DEV_REPO:app}\\.env"));
        queue.enqueue(mk_pending(
            "p_dot",
            "e_dot",
            "{EXISTING_DIR:C:\\Missing}\\settings.json",
        ));
        queue.enqueue(mk_pending(
            "p_s1",
            "e_s1",
            "{STEAM_LIBRARY:730}\\sub1\\config.cfg",
        ));
        queue.enqueue(mk_pending(
            "p_s2",
            "e_s2",
            "{STEAM_LIBRARY:730}\\sub2\\config.cfg",
        ));
        queue.enqueue(mk_pending("p_ghost", "e_ghost", "{DEV_REPO:ghost}\\.env"));

        let uncreated_repo = dir.path().join("NewRepo");
        let env_remapped = queue
            .remap("p_env", uncreated_repo.to_string_lossy().into_owned())
            .expect("remap env");
        assert!(!env_remapped.ready);

        let uncreated_dotted = dir.path().join("Cyberpunk.2077");
        let dot_remapped = queue
            .remap("p_dot", uncreated_dotted.to_string_lossy().into_owned())
            .expect("remap dotted");
        assert!(!dot_remapped.ready);

        let multi_root = dir.path().join("MultiTarget");
        fs::create_dir_all(&multi_root).expect("mkdir multi");
        assert!(
            queue
                .remap("p_s1", multi_root.to_string_lossy().into_owned())
                .expect("remap s1")
                .ready
        );
        assert!(
            queue
                .remap("p_s2", multi_root.to_string_lossy().into_owned())
                .expect("remap s2")
                .ready
        );

        let ghost_repo = dir.path().join("ghost_repo");
        fs::create_dir_all(&ghost_repo).expect("mkdir ghost");
        let resolver =
            MapPathResolver::new().with_existing_only_token("DEV_REPO:ghost", &ghost_repo);
        assert_eq!(queue.rescan(&resolver), 3);
        fs::remove_dir_all(&ghost_repo).expect("delete ghost before apply");

        fs::create_dir_all(&uncreated_repo).expect("mkdir NewRepo");
        fs::create_dir_all(&uncreated_dotted).expect("mkdir Cyberpunk.2077");
        assert_eq!(queue.rescan(&resolver), 4);

        let ghost_entry = queue
            .entries
            .iter_mut()
            .find(|e| e.id == "p_ghost")
            .expect("ghost entry");
        ghost_entry.ready = true;
        ghost_entry.resolved_target = Some(ghost_repo.join(".env").to_string_lossy().into_owned());

        let win11 = OsInfo {
            product_name: "Windows 11 Pro".to_string(),
            display_version: "24H2".to_string(),
            build_number: 26100,
            major_version: 10,
            arch: "x86_64".to_string(),
            computer_name: "PC".to_string(),
            username: "tester".to_string(),
            license_status: None,
        };
        let mk_entry = |id: &str, payload: &str, target: &str, bytes: &[u8]| ManifestEntry {
            id: id.to_string(),
            item_id: format!("item_{id}"),
            item_name: format!("Item {id}"),
            category: ItemCategory::DevAi,
            relative_payload_path: payload.to_string(),
            vault_file_id: None,
            source_path: String::new(),
            restore_target: target.to_string(),
            size_bytes: bytes.len() as u64,
            sha256: sha256_bytes(bytes),
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            restore_phase: 3,
            process_names: Vec::new(),
            is_directory: false,
        };
        let manifest = Manifest {
            format_version: 1,
            backup_id: "bkp-remap".to_string(),
            created_at: Utc::now(),
            source_os: win11.clone(),
            encrypted: false,
            user_note: None,
            entries: vec![
                mk_entry("e_env", "payload/env", "{DEV_REPO:app}\\.env", b"SECRET=1"),
                mk_entry(
                    "e_dot",
                    "payload/settings.json",
                    "{EXISTING_DIR:C:\\Missing}\\settings.json",
                    b"{\"a\":1}",
                ),
                mk_entry(
                    "e_s1",
                    "payload/sub1_cfg",
                    "{STEAM_LIBRARY:730}\\sub1\\config.cfg",
                    b"sub1",
                ),
                mk_entry(
                    "e_s2",
                    "payload/sub2_cfg",
                    "{STEAM_LIBRARY:730}\\sub2\\config.cfg",
                    b"sub2",
                ),
                mk_entry(
                    "e_ghost",
                    "payload/ghost_env",
                    "{DEV_REPO:ghost}\\.env",
                    b"GHOST=1",
                ),
            ],
            packages: Vec::new(),
            hardware_drivers: Vec::new(),
            skipped_files: Vec::new(),
            manual_checklist: Vec::new(),
            total_bytes: 31,
            total_files: 5,
        };

        let apply_res = queue
            .apply_ready_with_options(
                &backup_dir,
                &manifest,
                None,
                None,
                None,
                &PendingApplyOptions {
                    current_os: Some(&win11),
                    allow_os_mismatch: false,
                    is_elevated: false,
                    only_ids: None,
                },
            )
            .expect("apply ready");

        assert_eq!(apply_res.applied_ids.len(), 4);
        assert_eq!(apply_res.skipped_not_ready, 1);
        assert!(apply_res.failed.is_empty());
        assert_eq!(
            fs::read_to_string(uncreated_repo.join(".env")).expect("read .env"),
            "SECRET=1"
        );
        assert_eq!(
            fs::read_to_string(uncreated_dotted.join("settings.json")).expect("read dotted"),
            "{\"a\":1}"
        );
        assert_eq!(
            fs::read_to_string(multi_root.join("sub1\\config.cfg")).expect("read sub1"),
            "sub1"
        );
        assert_eq!(
            fs::read_to_string(multi_root.join("sub2\\config.cfg")).expect("read sub2"),
            "sub2"
        );
        assert!(!ghost_repo.exists());
        assert_eq!(queue.len(), 1);
        assert!(!queue.entries()[0].ready);
    }

    #[test]
    fn pending_remap_and_apply_reject_system32_and_startup_and_propagate_rollback_save_errors() {
        use crate::checksum::sha256_bytes;
        use crate::models::{ItemCategory, ManifestEntry, Sensitivity};
        use chrono::Utc;
        use tempfile::tempdir;

        let dir = tempdir().expect("tempdir");
        let backup_dir = dir.path().join("backup");
        let safe_out = dir.path().join("safe_out");
        fs::create_dir_all(backup_dir.join("payload")).expect("mkdir payload");
        fs::create_dir_all(&safe_out).expect("mkdir safe_out");
        fs::write(backup_dir.join(r"payload\app.cfg"), b"cfg-ok").expect("write payload");

        let queue_path = dir.path().join("pending_restores.json");
        let mut queue = PendingQueue::load(&queue_path).expect("load queue");
        queue.enqueue(PendingEntry {
            id: "p1".to_string(),
            backup_id: "bkp-sec".to_string(),
            backup_dir: backup_dir.to_string_lossy().into_owned(),
            entry_id: "e1".to_string(),
            item_id: "mod1".to_string(),
            item_name: "Mod 1".to_string(),
            original_target_token: r"{STEAM_LIBRARY:730}\Startup\evil.cfg".to_string(),
            resolved_target: None,
            remapped_target: None,
            reason: "target_not_ready".to_string(),
            ready: false,
            created_at: Utc::now(),
            encrypted: Some(false),
        });

        for forbidden in [
            r"C:\Windows\System32\evil.dll",
            r"C:\Windows\System32",
            r"C:\Users\Alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\evil.lnk",
            r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
            // Directory remap whose joined suffix lands inside Start Menu\Programs\Startup!
            r"C:\Users\Alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs",
        ] {
            assert!(
                queue.remap("p1", forbidden).is_err(),
                "expected remap rejection for forbidden target: {forbidden}"
            );
        }

        // Now remap to a safe target and verify rollback save_session runs & propagates errors before removing from pending_restores.json
        let safe_file = safe_out.join("evil.cfg");
        queue
            .remap("p1", safe_file.to_string_lossy().into_owned())
            .expect("safe remap");
        queue.save().expect("save queue");

        let win11 = OsInfo {
            product_name: "Windows 11 Pro".to_string(),
            display_version: "24H2".to_string(),
            build_number: 26100,
            major_version: 10,
            arch: "x86_64".to_string(),
            computer_name: "PC".to_string(),
            username: "tester".to_string(),
            license_status: None,
        };
        let manifest = Manifest {
            format_version: 1,
            backup_id: "bkp-sec".to_string(),
            created_at: Utc::now(),
            source_os: win11,
            encrypted: false,
            user_note: None,
            entries: vec![ManifestEntry {
                id: "e1".to_string(),
                item_id: "mod1".to_string(),
                item_name: "Mod 1".to_string(),
                category: ItemCategory::GameSaves,
                relative_payload_path: "payload/app.cfg".to_string(),
                vault_file_id: None,
                source_path: String::new(),
                restore_target: r"{STEAM_LIBRARY:730}\Startup\evil.cfg".to_string(),
                size_bytes: 6,
                sha256: sha256_bytes(b"cfg-ok"),
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                restore_phase: 4,
                process_names: Vec::new(),
                is_directory: false,
            }],
            packages: Vec::new(),
            hardware_drivers: Vec::new(),
            skipped_files: Vec::new(),
            manual_checklist: Vec::new(),
            total_bytes: 6,
            total_files: 1,
        };

        let journal = RollbackJournal::new(dir.path().join("Rollbacks"));
        let mut bad_session = journal
            .create_session("bkp-sec", &backup_dir)
            .expect("create session");
        bad_session.session_id = "bad/invalid_session".to_string();

        let err_res = queue.apply_ready(
            &backup_dir,
            &manifest,
            None,
            Some(&journal),
            Some(&mut bad_session),
        );
        assert!(
            err_res.is_err(),
            "apply_ready must propagate rollback save_session error instead of swallowing it"
        );
        let reloaded_on_disk = PendingQueue::load(&queue_path).expect("reload pending on disk");
        assert_eq!(
            reloaded_on_disk.len(),
            1,
            "pending_restores.json must retain entry when rollback save_session fails"
        );
    }
}
