use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::checksum::ChecksumError;
use crate::crypto::{
    replace_file_atomically, temp_sibling_path, CryptoError, DecryptToNewFileError, VaultCrypto,
    CHUNK_SIZE,
};
use crate::models::{
    DryRunAction, DryRunItem, DryRunReport, Manifest, ManifestEntry, OsInfo, PendingEntry,
    RollbackOperation, RollbackSession,
};
use crate::path_safety::{
    is_windows_reserved_device_name, parse_safe_relative_components, strip_windows_extended_prefix,
    validate_absolute_target_path, validate_safe_restore_target, verify_contained_path,
    verify_target_ancestors_safe, windows_long_path, ContainedPathError,
};
use crate::pending::{PendingError, PendingQueue};
use crate::rollback::{normalize_rollback_attr_key, RollbackError, RollbackJournal};

#[derive(Debug, Error)]
pub enum RestoreError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("backup source i/o error: {0}")]
    SourceIo(std::io::Error),
    #[error("target i/o error: {0}")]
    TargetIo(std::io::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("checksum error: {0}")]
    Checksum(#[from] ChecksumError),
    #[error("rollback error: {0}")]
    Rollback(#[from] RollbackError),
    #[error("pending queue error: {0}")]
    Pending(String),
    #[error("restore cancelled")]
    Cancelled,
    #[error("recovery key required to restore encrypted backup")]
    KeyRequired,
    #[error("missing vault_file_id for encrypted entry '{0}'")]
    MissingVaultFileId(String),
    #[error("unsafe payload path '{0}'")]
    UnsafePayloadPath(String),
    #[error("checksum mismatch for '{path}': expected {expected}, got {actual}")]
    ChecksumMismatch {
        path: String,
        expected: String,
        actual: String,
    },
}

impl From<PendingError> for RestoreError {
    fn from(err: PendingError) -> Self {
        Self::Pending(err.to_string())
    }
}

pub trait PathTokenResolver: Sync {
    fn resolve_token(&self, token: &str) -> Option<PathBuf>;

    fn resolve_target(&self, target_template: &str) -> Result<Option<PathBuf>, RestoreError> {
        resolve_template_with(target_template, |tok| self.resolve_token(tok))
    }
}

#[derive(Debug, Clone, Default)]
pub struct MapPathResolver {
    tokens: BTreeMap<String, PathBuf>,
    require_existing: BTreeSet<String>,
}

impl MapPathResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_token(mut self, token: impl Into<String>, path: impl Into<PathBuf>) -> Self {
        self.insert(token, path);
        self
    }

    pub fn with_existing_only_token(
        mut self,
        token: impl Into<String>,
        path: impl Into<PathBuf>,
    ) -> Self {
        let key = normalize_token_key(&token.into());
        self.tokens.insert(key.clone(), path.into());
        self.require_existing.insert(key);
        self
    }

    pub fn insert(&mut self, token: impl Into<String>, path: impl Into<PathBuf>) {
        let key = normalize_token_key(&token.into());
        self.tokens.insert(key, path.into());
    }

    pub fn remove(&mut self, token: &str) {
        let key = normalize_token_key(token);
        self.tokens.remove(&key);
        self.require_existing.remove(&key);
    }
}

impl PathTokenResolver for MapPathResolver {
    fn resolve_token(&self, token: &str) -> Option<PathBuf> {
        let key = normalize_token_key(token);
        let path = self.tokens.get(&key)?;
        if self.require_existing.contains(&key) && !windows_long_path(path).exists() {
            return None;
        }
        Some(path.clone())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RestoreSelection {
    #[serde(default)]
    pub phases: Vec<u8>,
    #[serde(default)]
    pub item_ids: Vec<String>,
    #[serde(default)]
    pub entry_ids: Vec<String>,
    #[serde(default)]
    pub skip_admin: bool,
    #[serde(default)]
    pub running_processes: Vec<String>,
}

impl RestoreSelection {
    pub fn matches_entry(&self, entry: &ManifestEntry) -> bool {
        if !self.phases.is_empty() && !self.phases.contains(&entry.restore_phase) {
            return false;
        }
        if !self.item_ids.is_empty() && !self.item_ids.iter().any(|id| id == &entry.item_id) {
            return false;
        }
        if !self.entry_ids.is_empty() && !self.entry_ids.iter().any(|id| id == &entry.id) {
            return false;
        }
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreProgress {
    pub current_item: String,
    pub current_target: String,
    pub phase: u8,
    pub files_processed: u64,
    pub total_files: u64,
    pub bytes_processed: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreResult {
    pub session_id: String,
    pub created_files: usize,
    pub overwritten_files: usize,
    pub enqueued_pending: usize,
    pub skipped_os_mismatch: usize,
    pub skipped_admin: usize,
    pub bytes_restored: u64,
}

struct CompiledSelection<'a> {
    phases: HashSet<u8>,
    item_ids: HashSet<&'a str>,
    entry_ids: HashSet<&'a str>,
    running_processes_lower: HashSet<String>,
}

impl<'a> CompiledSelection<'a> {
    fn from_selection(selection: &'a RestoreSelection) -> Self {
        Self {
            phases: selection.phases.iter().copied().collect(),
            item_ids: selection.item_ids.iter().map(String::as_str).collect(),
            entry_ids: selection.entry_ids.iter().map(String::as_str).collect(),
            running_processes_lower: selection
                .running_processes
                .iter()
                .map(|p| p.to_lowercase())
                .collect(),
        }
    }

    fn matches_entry(&self, entry: &ManifestEntry) -> bool {
        if !self.phases.is_empty() && !self.phases.contains(&entry.restore_phase) {
            return false;
        }
        if !self.item_ids.is_empty() && !self.item_ids.contains(entry.item_id.as_str()) {
            return false;
        }
        if !self.entry_ids.is_empty() && !self.entry_ids.contains(entry.id.as_str()) {
            return false;
        }
        true
    }

    fn is_process_running(&self, proc_name: &str) -> bool {
        !self.running_processes_lower.is_empty()
            && self
                .running_processes_lower
                .contains(&proc_name.to_lowercase())
    }
}

pub fn compute_dry_run(
    manifest: &Manifest,
    current_os: &OsInfo,
    selection: &RestoreSelection,
    allow_os_mismatch: bool,
    resolver: &dyn PathTokenResolver,
) -> DryRunReport {
    let mut report = DryRunReport::default();
    let mut conflicts: BTreeSet<String> = BTreeSet::new();
    let mut seen_targets: HashSet<String> = HashSet::new();
    let compiled = CompiledSelection::from_selection(selection);

    let mut selected: Vec<&ManifestEntry> = manifest
        .entries
        .iter()
        .filter(|e| compiled.matches_entry(e))
        .collect();
    selected.sort_by_key(|e| e.restore_phase);

    for entry in selected {
        if !entry.os_compat.is_compatible_with(current_os) && !allow_os_mismatch {
            report.os_mismatch_count += 1;
            report.items.push(DryRunItem {
                entry_id: entry.id.clone(),
                item_id: entry.item_id.clone(),
                item_name: entry.item_name.clone(),
                category: entry.category,
                restore_phase: entry.restore_phase,
                resolved_target: entry.restore_target.clone(),
                action: DryRunAction::SkipOsMismatch,
                requires_admin: entry.requires_admin,
                os_compat: entry.os_compat,
                size_bytes: entry.size_bytes,
                reason: Some(format!(
                    "incompatible os_compat ({:?}) for {}",
                    entry.os_compat,
                    current_os.summary()
                )),
            });
            continue;
        }

        if entry.requires_admin && selection.skip_admin {
            report.items.push(DryRunItem {
                entry_id: entry.id.clone(),
                item_id: entry.item_id.clone(),
                item_name: entry.item_name.clone(),
                category: entry.category,
                restore_phase: entry.restore_phase,
                resolved_target: entry.restore_target.clone(),
                action: DryRunAction::SkipAdminRequired,
                requires_admin: true,
                os_compat: entry.os_compat,
                size_bytes: entry.size_bytes,
                reason: Some("requires_admin_skipped".to_string()),
            });
            continue;
        }

        match resolver.resolve_target(&entry.restore_target) {
            Err(err) => {
                report.items.push(DryRunItem {
                    entry_id: entry.id.clone(),
                    item_id: entry.item_id.clone(),
                    item_name: entry.item_name.clone(),
                    category: entry.category,
                    restore_phase: entry.restore_phase,
                    resolved_target: entry.restore_target.clone(),
                    action: DryRunAction::SkipUnsafeTarget,
                    requires_admin: entry.requires_admin,
                    os_compat: entry.os_compat,
                    size_bytes: entry.size_bytes,
                    reason: Some(err.to_string()),
                });
            }
            Ok(None) => {
                report.pending_count += 1;
                report.items.push(DryRunItem {
                    entry_id: entry.id.clone(),
                    item_id: entry.item_id.clone(),
                    item_name: entry.item_name.clone(),
                    category: entry.category,
                    restore_phase: entry.restore_phase,
                    resolved_target: entry.restore_target.clone(),
                    action: DryRunAction::Pending,
                    requires_admin: entry.requires_admin,
                    os_compat: entry.os_compat,
                    size_bytes: entry.size_bytes,
                    reason: Some("target_not_ready".to_string()),
                });
            }
            Ok(Some(target_path)) => {
                if let Err(msg) = validate_safe_restore_target(&target_path) {
                    report.items.push(DryRunItem {
                        entry_id: entry.id.clone(),
                        item_id: entry.item_id.clone(),
                        item_name: entry.item_name.clone(),
                        category: entry.category,
                        restore_phase: entry.restore_phase,
                        resolved_target: target_path.to_string_lossy().into_owned(),
                        action: DryRunAction::SkipUnsafeTarget,
                        requires_admin: entry.requires_admin,
                        os_compat: entry.os_compat,
                        size_bytes: entry.size_bytes,
                        reason: Some(msg),
                    });
                    continue;
                }

                let dedup_key = normalize_target_dedup_key(&target_path);
                if !seen_targets.insert(dedup_key) {
                    report.items.push(DryRunItem {
                        entry_id: entry.id.clone(),
                        item_id: entry.item_id.clone(),
                        item_name: entry.item_name.clone(),
                        category: entry.category,
                        restore_phase: entry.restore_phase,
                        resolved_target: target_path.to_string_lossy().into_owned(),
                        action: DryRunAction::SkipUnsafeTarget,
                        requires_admin: entry.requires_admin,
                        os_compat: entry.os_compat,
                        size_bytes: entry.size_bytes,
                        reason: Some("duplicate_restore_target".to_string()),
                    });
                    continue;
                }

                if entry.requires_admin {
                    report.admin_required_count += 1;
                }
                let action = if windows_long_path(&target_path).exists() {
                    report.overwrite_count += 1;
                    DryRunAction::Overwrite
                } else {
                    report.create_count += 1;
                    DryRunAction::Create
                };
                report.total_bytes = report.total_bytes.saturating_add(entry.size_bytes);

                for proc_name in &entry.process_names {
                    if compiled.is_process_running(proc_name) {
                        conflicts.insert(proc_name.clone());
                    }
                }

                report.items.push(DryRunItem {
                    entry_id: entry.id.clone(),
                    item_id: entry.item_id.clone(),
                    item_name: entry.item_name.clone(),
                    category: entry.category,
                    restore_phase: entry.restore_phase,
                    resolved_target: target_path.to_string_lossy().into_owned(),
                    action,
                    requires_admin: entry.requires_admin,
                    os_compat: entry.os_compat,
                    size_bytes: entry.size_bytes,
                    reason: None,
                });
            }
        }
    }

    report.conflicting_processes = conflicts.into_iter().collect();
    report
}

#[allow(clippy::too_many_arguments)]
pub fn execute_restore(
    backup_dir: &Path,
    manifest: &Manifest,
    current_os: &OsInfo,
    crypto_opt: Option<&VaultCrypto>,
    selection: &RestoreSelection,
    allow_os_mismatch: bool,
    resolver: &dyn PathTokenResolver,
    pending_queue: &mut PendingQueue,
    rollback_journal: &RollbackJournal,
    cancel: &AtomicBool,
    on_progress: &(dyn Fn(RestoreProgress) + Sync),
) -> Result<RestoreResult, RestoreError> {
    if manifest.encrypted && crypto_opt.is_none() {
        return Err(RestoreError::KeyRequired);
    }

    let canonical_backup_dir =
        fs::canonicalize(windows_long_path(backup_dir)).map_err(RestoreError::SourceIo)?;
    let compiled = CompiledSelection::from_selection(selection);

    let mut selected: Vec<&ManifestEntry> = manifest
        .entries
        .iter()
        .filter(|e| compiled.matches_entry(e))
        .collect();
    selected.sort_by_key(|e| e.restore_phase);

    let total_files = selected.len() as u64;
    let mut session = rollback_journal.create_session(&manifest.backup_id, backup_dir)?;

    let mut created_files = 0usize;
    let mut overwritten_files = 0usize;
    let mut enqueued_pending = 0usize;
    let mut skipped_os_mismatch = 0usize;
    let mut skipped_admin = 0usize;
    let mut bytes_restored = 0u64;
    let mut files_processed = 0u64;
    let mut seen_targets: HashSet<String> = HashSet::new();

    for entry in selected {
        if cancel.load(Ordering::Relaxed) {
            persist_partial_state(rollback_journal, &session, pending_queue, enqueued_pending);
            return Err(RestoreError::Cancelled);
        }

        if !entry.os_compat.is_compatible_with(current_os) && !allow_os_mismatch {
            skipped_os_mismatch += 1;
            files_processed += 1;
            continue;
        }

        if entry.requires_admin && selection.skip_admin {
            skipped_admin += 1;
            files_processed += 1;
            continue;
        }

        let target_opt = match resolver.resolve_target(&entry.restore_target) {
            Ok(opt) => opt,
            Err(err) => {
                persist_partial_state(rollback_journal, &session, pending_queue, enqueued_pending);
                return Err(err);
            }
        };

        let Some(target_path) = target_opt else {
            pending_queue.enqueue(PendingEntry {
                id: Uuid::new_v4().to_string(),
                backup_id: manifest.backup_id.clone(),
                backup_dir: backup_dir.to_string_lossy().into_owned(),
                entry_id: entry.id.clone(),
                item_id: entry.item_id.clone(),
                item_name: entry.item_name.clone(),
                original_target_token: entry.restore_target.clone(),
                resolved_target: None,
                remapped_target: None,
                reason: "target_not_ready".to_string(),
                ready: false,
                created_at: Utc::now(),
                encrypted: Some(manifest.encrypted || crypto_opt.is_some()),
            });
            enqueued_pending += 1;
            files_processed += 1;
            continue;
        };

        if let Err(msg) = validate_safe_restore_target(&target_path) {
            persist_partial_state(rollback_journal, &session, pending_queue, enqueued_pending);
            return Err(RestoreError::UnsafePayloadPath(msg));
        }

        let dedup_key = normalize_target_dedup_key(&target_path);
        if !seen_targets.insert(dedup_key) {
            files_processed += 1;
            continue;
        }

        let outcome = match restore_single_entry_with_canonical(
            backup_dir,
            &canonical_backup_dir,
            manifest.encrypted,
            entry,
            &target_path,
            crypto_opt,
            Some(rollback_journal),
            Some(&mut session),
        ) {
            Ok(outcome) => outcome,
            Err(RestoreError::TargetIo(err)) => {
                pending_queue.enqueue(PendingEntry {
                    id: Uuid::new_v4().to_string(),
                    backup_id: manifest.backup_id.clone(),
                    backup_dir: backup_dir.to_string_lossy().into_owned(),
                    entry_id: entry.id.clone(),
                    item_id: entry.item_id.clone(),
                    item_name: entry.item_name.clone(),
                    original_target_token: entry.restore_target.clone(),
                    resolved_target: Some(target_path.to_string_lossy().into_owned()),
                    remapped_target: None,
                    reason: format!("restore_io_error: {err}"),
                    ready: false,
                    created_at: Utc::now(),
                    encrypted: Some(manifest.encrypted || crypto_opt.is_some()),
                });
                enqueued_pending += 1;
                files_processed += 1;
                continue;
            }
            Err(err) => {
                persist_partial_state(rollback_journal, &session, pending_queue, enqueued_pending);
                return Err(err);
            }
        };

        match outcome {
            SingleRestoreOutcome::Created => created_files += 1,
            SingleRestoreOutcome::Overwritten => overwritten_files += 1,
        }

        bytes_restored = bytes_restored.saturating_add(entry.size_bytes);
        files_processed += 1;

        on_progress(RestoreProgress {
            current_item: entry.item_name.clone(),
            current_target: target_path.to_string_lossy().into_owned(),
            phase: entry.restore_phase,
            files_processed,
            total_files,
            bytes_processed: bytes_restored,
        });
    }

    if enqueued_pending > 0 {
        pending_queue.save()?;
    }

    Ok(RestoreResult {
        session_id: session.session_id,
        created_files,
        overwritten_files,
        enqueued_pending,
        skipped_os_mismatch,
        skipped_admin,
        bytes_restored,
    })
}

fn persist_partial_state(
    rollback_journal: &RollbackJournal,
    session: &RollbackSession,
    pending_queue: &PendingQueue,
    enqueued_pending: usize,
) {
    if !session.modules.is_empty() {
        let _ = rollback_journal.save_session(session);
    }
    if enqueued_pending > 0 {
        let _ = pending_queue.save();
    }
}

pub(crate) enum SingleRestoreOutcome {
    Created,
    Overwritten,
}

pub(crate) fn restore_single_entry(
    backup_dir: &Path,
    encrypted: bool,
    entry: &ManifestEntry,
    target_path: &Path,
    crypto_opt: Option<&VaultCrypto>,
    rollback_journal: Option<&RollbackJournal>,
    rollback_session: Option<&mut RollbackSession>,
) -> Result<SingleRestoreOutcome, RestoreError> {
    let canonical_backup_dir =
        fs::canonicalize(windows_long_path(backup_dir)).map_err(RestoreError::SourceIo)?;
    restore_single_entry_with_canonical(
        backup_dir,
        &canonical_backup_dir,
        encrypted,
        entry,
        target_path,
        crypto_opt,
        rollback_journal,
        rollback_session,
    )
}

#[allow(clippy::too_many_arguments)]
fn restore_single_entry_with_canonical(
    backup_dir: &Path,
    canonical_backup_dir: &Path,
    encrypted: bool,
    entry: &ManifestEntry,
    target_path: &Path,
    crypto_opt: Option<&VaultCrypto>,
    rollback_journal: Option<&RollbackJournal>,
    mut rollback_session: Option<&mut RollbackSession>,
) -> Result<SingleRestoreOutcome, RestoreError> {
    validate_safe_restore_target(target_path).map_err(RestoreError::UnsafePayloadPath)?;
    verify_target_ancestors_safe(target_path).map_err(RestoreError::UnsafePayloadPath)?;

    let long_target = windows_long_path(target_path);
    let existed = match fs::symlink_metadata(&long_target) {
        Ok(meta) => {
            if meta.is_dir() && !entry.is_directory {
                return Err(RestoreError::UnsafePayloadPath(format!(
                    "target path is an existing directory: {}",
                    target_path.display()
                )));
            }
            true
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(RestoreError::TargetIo(err)),
    };

    let created_dirs = if existed {
        Vec::new()
    } else {
        create_missing_parent_dirs(target_path).map_err(RestoreError::TargetIo)?
    };

    let tmp_path = temp_sibling_path(target_path);
    let long_tmp = windows_long_path(&tmp_path);

    let stage_result: Result<String, RestoreError> = if encrypted {
        let crypto = crypto_opt.ok_or(RestoreError::KeyRequired)?;
        let file_id = entry
            .vault_file_id
            .as_deref()
            .ok_or_else(|| RestoreError::MissingVaultFileId(entry.id.clone()))?;
        let src = safe_join_vault_file(backup_dir, canonical_backup_dir, file_id)?;
        crypto
            .decrypt_to_new_file_and_sha256(&src, &tmp_path, file_id)
            .map_err(|err| match err {
                DecryptToNewFileError::SourceIo(e) => RestoreError::SourceIo(e),
                DecryptToNewFileError::DestIo(e) => RestoreError::TargetIo(e),
                DecryptToNewFileError::Crypto(e) => RestoreError::Crypto(e),
            })
    } else {
        let src = safe_join_payload(
            backup_dir,
            canonical_backup_dir,
            &entry.relative_payload_path,
        )?;
        copy_to_file_and_sha256(&src, &tmp_path).map_err(|err| match err {
            CopyStageError::SourceIo(e) => RestoreError::SourceIo(e),
            CopyStageError::TargetIo(e) => RestoreError::TargetIo(e),
        })
    };

    let actual_hash = match stage_result {
        Ok(hash) => hash,
        Err(err) => {
            let _ = fs::remove_file(&long_tmp);
            cleanup_created_dirs(&created_dirs);
            return Err(err);
        }
    };

    if !actual_hash.eq_ignore_ascii_case(&entry.sha256) {
        let _ = fs::remove_file(&long_tmp);
        cleanup_created_dirs(&created_dirs);
        return Err(RestoreError::ChecksumMismatch {
            path: entry.relative_payload_path.clone(),
            expected: entry.sha256.clone(),
            actual: actual_hash,
        });
    }

    if existed {
        // Verify target file can be opened for reading before touching rollback journal so locked targets classify as TargetIo
        if let Err(err) = File::open(&long_target) {
            let _ = fs::remove_file(&long_tmp);
            return Err(RestoreError::TargetIo(err));
        }

        let mut recorded_backup_copy: Option<PathBuf> = None;
        if let (Some(journal), Some(session)) = (rollback_journal, rollback_session.as_deref_mut())
        {
            match journal.backup_before_overwrite(
                session,
                &entry.item_id,
                &entry.item_name,
                entry.restore_phase,
                entry.requires_admin,
                target_path,
            ) {
                Ok(copy_path) => {
                    if let Err(save_err) = journal.save_session(session) {
                        let _ = fs::remove_file(&long_tmp);
                        let _ = fs::remove_file(windows_long_path(&copy_path));
                        remove_last_overwrite_op(session, &entry.item_id, &copy_path);
                        return Err(RestoreError::Rollback(save_err));
                    }
                    recorded_backup_copy = Some(copy_path);
                }
                Err(err) => {
                    let _ = fs::remove_file(&long_tmp);
                    return Err(RestoreError::Rollback(err));
                }
            }
        }
        if let Err(err) = replace_file_atomically(&tmp_path, target_path) {
            let _ = fs::remove_file(&long_tmp);
            if let Some(copy_path) = recorded_backup_copy {
                let _ = fs::remove_file(windows_long_path(&copy_path));
                if let Some(session) = rollback_session {
                    remove_last_overwrite_op(session, &entry.item_id, &copy_path);
                    if let Some(journal) = rollback_journal {
                        let _ = journal.save_session(session);
                    }
                }
            }
            return Err(RestoreError::TargetIo(err));
        }
        Ok(SingleRestoreOutcome::Overwritten)
    } else {
        let mut recorded_create = false;
        if let (Some(journal), Some(session)) = (rollback_journal, rollback_session.as_deref_mut())
        {
            for dir in &created_dirs {
                journal.record_created_dir(
                    session,
                    &entry.item_id,
                    &entry.item_name,
                    entry.restore_phase,
                    entry.requires_admin,
                    dir,
                );
            }
            journal.record_created_file(
                session,
                &entry.item_id,
                &entry.item_name,
                entry.restore_phase,
                entry.requires_admin,
                target_path,
            );
            if let Err(save_err) = journal.save_session(session) {
                let _ = fs::remove_file(&long_tmp);
                cleanup_created_dirs(&created_dirs);
                remove_last_create_ops(session, &entry.item_id, 1 + created_dirs.len());
                return Err(RestoreError::Rollback(save_err));
            }
            recorded_create = true;
        }
        if let Err(err) = replace_file_atomically(&tmp_path, target_path) {
            let _ = fs::remove_file(&long_tmp);
            cleanup_created_dirs(&created_dirs);
            if recorded_create {
                if let Some(session) = rollback_session {
                    remove_last_create_ops(session, &entry.item_id, 1 + created_dirs.len());
                    if let Some(journal) = rollback_journal {
                        let _ = journal.save_session(session);
                    }
                }
            }
            return Err(RestoreError::TargetIo(err));
        }
        Ok(SingleRestoreOutcome::Created)
    }
}

fn remove_last_overwrite_op(session: &mut RollbackSession, module_id: &str, copy_path: &Path) {
    let copy_str = copy_path.to_string_lossy();
    session
        .original_file_attributes
        .remove(&normalize_rollback_attr_key(copy_path));
    if let Some(module) = session
        .modules
        .iter_mut()
        .find(|m| m.module_id == module_id)
    {
        if let Some(pos) = module.operations.iter().rposition(|op| {
            matches!(
                op,
                RollbackOperation::RestoreOverwrittenFile {
                    backup_copy_path,
                    ..
                } if backup_copy_path == copy_str.as_ref()
            )
        }) {
            module.operations.remove(pos);
        }
        if module.operations.is_empty() {
            session.modules.retain(|m| m.module_id != module_id);
        }
    }
}

fn remove_last_create_ops(session: &mut RollbackSession, module_id: &str, count: usize) {
    if let Some(module) = session
        .modules
        .iter_mut()
        .find(|m| m.module_id == module_id)
    {
        let new_len = module.operations.len().saturating_sub(count);
        module.operations.truncate(new_len);
        if module.operations.is_empty() {
            session.modules.retain(|m| m.module_id != module_id);
        }
    }
}

enum CopyStageError {
    SourceIo(std::io::Error),
    TargetIo(std::io::Error),
}

fn copy_to_file_and_sha256(src: &Path, dst: &Path) -> Result<String, CopyStageError> {
    let long_src = windows_long_path(src);
    let long_dst = windows_long_path(dst);
    if let Some(parent) = long_dst.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(CopyStageError::TargetIo)?;
        }
    }
    let src_file = File::open(&long_src).map_err(CopyStageError::SourceIo)?;
    let dst_file = File::create(&long_dst).map_err(CopyStageError::TargetIo)?;
    let mut reader = BufReader::with_capacity(CHUNK_SIZE, src_file);
    let mut writer = BufWriter::with_capacity(CHUNK_SIZE, dst_file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; CHUNK_SIZE];

    loop {
        let n = reader.read(&mut buf).map_err(CopyStageError::SourceIo)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        writer
            .write_all(&buf[..n])
            .map_err(CopyStageError::TargetIo)?;
    }

    writer.flush().map_err(CopyStageError::TargetIo)?;
    writer
        .get_ref()
        .sync_all()
        .map_err(CopyStageError::TargetIo)?;
    Ok(hex::encode(hasher.finalize()))
}

fn cleanup_created_dirs(dirs: &[PathBuf]) {
    for dir in dirs.iter().rev() {
        let _ = fs::remove_dir(windows_long_path(dir));
    }
}

fn create_missing_parent_dirs(target_path: &Path) -> Result<Vec<PathBuf>, std::io::Error> {
    let Some(parent) = target_path.parent() else {
        return Ok(Vec::new());
    };
    let long_parent = windows_long_path(parent);
    if parent.as_os_str().is_empty() || long_parent.exists() {
        return Ok(Vec::new());
    }

    let mut missing = Vec::new();
    let mut cursor = parent;
    while !windows_long_path(cursor).exists() {
        missing.push(cursor.to_path_buf());
        match cursor.parent() {
            Some(p) if !p.as_os_str().is_empty() => cursor = p,
            _ => break,
        }
    }
    missing.reverse();
    fs::create_dir_all(&long_parent)?;
    Ok(missing)
}

pub(crate) fn normalize_target_dedup_key(path: &Path) -> String {
    let stripped = strip_windows_extended_prefix(path);
    let mut parts = Vec::new();
    for comp in stripped.components() {
        match comp {
            Component::Prefix(p) => {
                parts.push(p.as_os_str().to_string_lossy().to_lowercase());
            }
            Component::RootDir => {
                parts.push("\\".to_string());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                parts.push("..".to_string());
            }
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                #[cfg(windows)]
                parts.push(s.trim_end_matches(['.', ' ']).to_lowercase());
                #[cfg(not(windows))]
                parts.push(s.into_owned());
            }
        }
    }
    parts.join("\\")
}

fn normalize_existing_dir_arg(arg: &str) -> String {
    let replaced = arg.trim().replace('/', "\\");
    let without_trailing = replaced.trim_end_matches('\\');
    let bytes = without_trailing.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && replaced.len() > 2
    {
        format!("{}\\", without_trailing.to_ascii_lowercase())
    } else {
        without_trailing.to_lowercase().replace('\u{0307}', "")
    }
}

fn normalize_token_key(token: &str) -> String {
    let trimmed = token.trim().trim_start_matches('{').trim_end_matches('}');
    match trimmed.split_once(':') {
        Some((prefix, arg)) => {
            let upper_prefix = prefix.trim().to_ascii_uppercase();
            if upper_prefix == "EXISTING_DIR" {
                format!("{upper_prefix}:{}", normalize_existing_dir_arg(arg))
            } else {
                format!("{upper_prefix}:{arg}")
            }
        }
        None => trimmed.to_ascii_uppercase(),
    }
}

fn is_logical_token(inner: &str) -> bool {
    if inner.is_empty() {
        return false;
    }
    match inner.split_once(':') {
        Some((prefix, arg)) => {
            !prefix.is_empty()
                && !arg.is_empty()
                && prefix
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        }
        None => inner
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'),
    }
}

fn contains_embedded_logical_token(s: &str) -> bool {
    let mut cursor = s;
    while let Some(open_idx) = cursor.find('{') {
        let after_open = &cursor[open_idx + 1..];
        let Some(close_idx) = after_open.find('}') else {
            return false;
        };
        if is_logical_token(&after_open[..close_idx]) {
            return true;
        }
        cursor = &after_open[close_idx + 1..];
    }
    false
}

fn resolve_template_with<F>(template: &str, resolver: F) -> Result<Option<PathBuf>, RestoreError>
where
    F: Fn(&str) -> Option<PathBuf>,
{
    let trimmed = template.trim();
    if trimmed.is_empty() {
        return Err(RestoreError::UnsafePayloadPath(template.to_string()));
    }
    if trimmed.contains('\0') {
        return Err(RestoreError::UnsafePayloadPath(template.to_string()));
    }

    if let Some(after_open) = trimmed.strip_prefix('{') {
        if let Some(close_idx) = after_open.find('}') {
            let token_inner = &after_open[..close_idx];
            if is_logical_token(token_inner) {
                let rest = &after_open[close_idx + 1..];
                if rest.contains(':') || contains_embedded_logical_token(rest) {
                    return Err(RestoreError::UnsafePayloadPath(template.to_string()));
                }

                let mut safe_segments = Vec::new();
                for segment in rest.split(['\\', '/']) {
                    if segment.is_empty() || segment == "." {
                        continue;
                    }
                    if segment == ".."
                        || segment.contains(':')
                        || is_windows_reserved_device_name(segment)
                    {
                        return Err(RestoreError::UnsafePayloadPath(template.to_string()));
                    }
                    let mut comps = Path::new(segment).components();
                    match (comps.next(), comps.next()) {
                        (Some(Component::Normal(_)), None) => safe_segments.push(segment),
                        _ => return Err(RestoreError::UnsafePayloadPath(template.to_string())),
                    }
                }

                let Some(base) = resolver(token_inner) else {
                    return Ok(None);
                };
                let base_str = base.to_string_lossy();
                validate_absolute_target_path(&base_str)
                    .map_err(|_| RestoreError::UnsafePayloadPath(template.to_string()))?;

                let mut resolved = base.clone();
                for segment in safe_segments {
                    resolved.push(segment);
                }
                if !resolved.starts_with(&base) {
                    return Err(RestoreError::UnsafePayloadPath(template.to_string()));
                }
                validate_safe_restore_target(&resolved).map_err(RestoreError::UnsafePayloadPath)?;
                return Ok(Some(resolved));
            }
        }
    }

    if contains_embedded_logical_token(trimmed) {
        return Err(RestoreError::UnsafePayloadPath(template.to_string()));
    }

    let path = validate_absolute_target_path(trimmed)
        .map_err(|_| RestoreError::UnsafePayloadPath(template.to_string()))?;
    validate_safe_restore_target(&path).map_err(RestoreError::UnsafePayloadPath)?;

    Ok(Some(path))
}

fn validate_vault_file_id(file_id: &str) -> Result<(), RestoreError> {
    if file_id.is_empty()
        || file_id.contains('/')
        || file_id.contains('\\')
        || file_id.contains(':')
        || file_id.contains('\0')
        || file_id == "."
        || file_id == ".."
        || file_id.contains("..")
        || is_windows_reserved_device_name(file_id)
    {
        return Err(RestoreError::UnsafePayloadPath(file_id.to_string()));
    }
    Ok(())
}

fn safe_join_vault_file(
    backup_dir: &Path,
    canonical_backup_dir: &Path,
    file_id: &str,
) -> Result<PathBuf, RestoreError> {
    validate_vault_file_id(file_id)?;
    let enc_name = format!("{file_id}.enc");
    verify_backup_source_safety(
        backup_dir,
        canonical_backup_dir,
        &["vault".to_string(), enc_name],
    )
}

fn safe_join_payload(
    backup_dir: &Path,
    canonical_backup_dir: &Path,
    relative_path: &str,
) -> Result<PathBuf, RestoreError> {
    let Some(normal_components) = parse_safe_relative_components(relative_path) else {
        return Err(RestoreError::UnsafePayloadPath(relative_path.to_string()));
    };
    verify_backup_source_safety(backup_dir, canonical_backup_dir, &normal_components)
}

fn verify_backup_source_safety(
    backup_dir: &Path,
    canonical_backup_dir: &Path,
    relative_components: &[String],
) -> Result<PathBuf, RestoreError> {
    match verify_contained_path(backup_dir, canonical_backup_dir, relative_components) {
        Ok(path) => Ok(path),
        Err(ContainedPathError::Missing) => Err(RestoreError::SourceIo(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "backup source file not found",
        ))),
        Err(ContainedPathError::Unsafe(msg)) => Err(RestoreError::UnsafePayloadPath(msg)),
        Err(ContainedPathError::Io(err)) => Err(RestoreError::SourceIo(err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checksum::sha256_bytes;
    use crate::crypto::RecoveryKey;
    use crate::models::{ItemCategory, OsCompat, Sensitivity};
    use tempfile::tempdir;

    fn sample_os() -> OsInfo {
        OsInfo {
            product_name: "Windows 11 Pro".to_string(),
            display_version: "24H2".to_string(),
            build_number: 26100,
            major_version: 10,
            arch: "x86_64".to_string(),
            computer_name: "PC".to_string(),
            username: "user".to_string(),
            license_status: None,
        }
    }

    #[test]
    fn resolve_target_rejects_drive_resets_parent_traversal_ads_and_embedded_tokens() {
        let dir = tempdir().expect("tempdir");
        let appdata = dir.path().join("AppData");
        let resolver = MapPathResolver::new().with_token("APPDATA", &appdata);

        let unsafe_templates = [
            "{APPDATA}\\D:\\evil.dll",
            ".\\{APPDATA}\\..\\..\\..\\Windows\\evil.dll",
            "{APPDATA}\\..\\..\\Windows\\evil.dll",
            "{APPDATA}\\sub\\file.txt:ads",
            "{STEAM_LIBRARY:730}\\..\\..\\evil.dll",
            "C:\\prefix\\{APPDATA}\\evil.dll",
            "C:\\Users\\user\\..\\Windows\\evil.dll",
            "C:\\Users\\user\\file.txt:hidden",
            "",
        ];

        for tmpl in unsafe_templates {
            let res = resolver.resolve_target(tmpl);
            assert!(
                matches!(res, Err(RestoreError::UnsafePayloadPath(_))),
                "expected UnsafePayloadPath for '{tmpl}', got {res:?}"
            );
        }

        let valid = resolver
            .resolve_target("{APPDATA}\\Microsoft\\{4D36E968-E325-11CE-BFC1-08002BE10318}\\a.json")
            .expect("valid template");
        assert_eq!(
            valid,
            Some(
                appdata
                    .join("Microsoft")
                    .join("{4D36E968-E325-11CE-BFC1-08002BE10318}")
                    .join("a.json")
            )
        );

        let pending = resolver
            .resolve_target("{STEAM_LIBRARY:730}\\game\\csgo\\cfg\\autoexec.cfg")
            .expect("unresolved token should return Ok(None)");
        assert_eq!(pending, None);
    }

    #[test]
    fn encrypted_restore_verifies_sha256_before_overwriting_existing_target() {
        let dir = tempdir().expect("tempdir");
        let backup_dir = dir.path().join("backup");
        let target_root = dir.path().join("target");
        fs::create_dir_all(backup_dir.join("vault")).expect("mkdir vault");
        fs::create_dir_all(&target_root).expect("mkdir target");

        let existing_file = target_root.join("settings.json");
        fs::write(&existing_file, b"original-preserved-data").expect("write existing");

        let key = RecoveryKey::generate();
        let crypto = VaultCrypto::new(&key, VaultCrypto::generate_salt());
        let enc_bytes = crypto
            .encrypt_bytes(b"decrypted-wrong-content", "file-1")
            .expect("encrypt");
        fs::write(backup_dir.join("vault\\file-1.enc"), enc_bytes).expect("write enc");

        let entry = ManifestEntry {
            id: "e1".to_string(),
            item_id: "vencord".to_string(),
            item_name: "Vencord".to_string(),
            category: ItemCategory::AppSettingsMods,
            relative_payload_path: "payload/03_appdata_roaming/vencord/settings.json".to_string(),
            vault_file_id: Some("file-1".to_string()),
            source_path: String::new(),
            restore_target: "{APPDATA}\\settings.json".to_string(),
            size_bytes: 23,
            sha256: sha256_bytes(b"different-expected-plaintext"),
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            restore_phase: 3,
            process_names: Vec::new(),
            is_directory: false,
        };

        let journal = RollbackJournal::new(dir.path().join("Rollbacks"));
        let mut session = journal
            .create_session("bkp-1", &backup_dir)
            .expect("create session");

        let err = restore_single_entry(
            &backup_dir,
            true,
            &entry,
            &existing_file,
            Some(&crypto),
            Some(&journal),
            Some(&mut session),
        );
        assert!(matches!(err, Err(RestoreError::ChecksumMismatch { .. })));
        assert_eq!(
            fs::read_to_string(&existing_file).expect("read existing"),
            "original-preserved-data"
        );
        assert!(session.modules.is_empty());

        let leftovers: Vec<_> = fs::read_dir(&target_root)
            .expect("read target dir")
            .filter_map(Result::ok)
            .collect();
        assert_eq!(leftovers.len(), 1);
    }

    #[test]
    fn mid_restore_error_persists_rollback_journal_for_earlier_entries() {
        let dir = tempdir().expect("tempdir");
        let backup_dir = dir.path().join("backup");
        let target_root = dir.path().join("target");
        fs::create_dir_all(backup_dir.join("payload")).expect("mkdir payload");
        fs::create_dir_all(&target_root).expect("mkdir target");

        let good_payload = backup_dir.join("payload\\good.txt");
        let bad_payload = backup_dir.join("payload\\bad.txt");
        fs::write(&good_payload, b"good-v2").expect("write good");
        fs::write(&bad_payload, b"corrupted-bytes").expect("write bad");

        let existing_good = target_root.join("good.txt");
        fs::write(&existing_good, b"good-v1").expect("write existing good");

        let manifest = Manifest {
            format_version: 1,
            backup_id: "bkp-mid-fail".to_string(),
            created_at: Utc::now(),
            source_os: sample_os(),
            encrypted: false,
            user_note: None,
            entries: vec![
                ManifestEntry {
                    id: "e1".to_string(),
                    item_id: "mod_a".to_string(),
                    item_name: "Mod A".to_string(),
                    category: ItemCategory::AppSettingsMods,
                    relative_payload_path: "payload/good.txt".to_string(),
                    vault_file_id: None,
                    source_path: String::new(),
                    restore_target: "{APPDATA}\\good.txt".to_string(),
                    size_bytes: 7,
                    sha256: sha256_bytes(b"good-v2"),
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: false,
                    restore_phase: 3,
                    process_names: Vec::new(),
                    is_directory: false,
                },
                ManifestEntry {
                    id: "e2".to_string(),
                    item_id: "mod_b".to_string(),
                    item_name: "Mod B".to_string(),
                    category: ItemCategory::AppSettingsMods,
                    relative_payload_path: "payload/bad.txt".to_string(),
                    vault_file_id: None,
                    source_path: String::new(),
                    restore_target: "{APPDATA}\\bad.txt".to_string(),
                    size_bytes: 10,
                    sha256: sha256_bytes(b"expected-different"),
                    os_compat: OsCompat::Common,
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
            total_bytes: 17,
            total_files: 2,
        };

        let resolver = MapPathResolver::new().with_token("APPDATA", &target_root);
        let mut pending = PendingQueue::load(&dir.path().join("pending.json")).expect("pending");
        let journal = RollbackJournal::new(dir.path().join("Rollbacks"));
        let cancel = AtomicBool::new(false);

        let res = execute_restore(
            &backup_dir,
            &manifest,
            &sample_os(),
            None,
            &RestoreSelection::default(),
            false,
            &resolver,
            &mut pending,
            &journal,
            &cancel,
            &|_| {},
        );
        assert!(matches!(res, Err(RestoreError::ChecksumMismatch { .. })));

        let sessions = journal.load_sessions().expect("load sessions");
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].modules.len(), 1);
        assert_eq!(sessions[0].modules[0].module_id, "mod_a");

        journal
            .undo_module(&sessions[0].session_id, "mod_a")
            .expect("undo mod_a");
        assert_eq!(
            fs::read_to_string(&existing_good).expect("read reverted"),
            "good-v1"
        );
    }

    #[test]
    fn backup_symlinks_and_junctions_in_payload_and_vault_are_rejected() {
        let dir = tempdir().expect("tempdir");
        let backup_dir = dir.path().join("backup");
        let outside_dir = dir.path().join("outside");
        fs::create_dir_all(backup_dir.join("payload")).expect("mkdir payload");
        fs::create_dir_all(&outside_dir).expect("mkdir outside");
        let secret = outside_dir.join("secret.txt");
        fs::write(&secret, b"outside-secret").expect("write secret");
        let secret_enc = outside_dir.join("leak.enc");
        fs::write(&secret_enc, b"outside-enc").expect("write secret enc");

        let payload_link = backup_dir.join("payload\\linked_dir");
        let vault_link = backup_dir.join("vault");

        #[cfg(windows)]
        let linked = {
            let s1 = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &payload_link.to_string_lossy(),
                    &outside_dir.to_string_lossy(),
                ])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            let s2 = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &vault_link.to_string_lossy(),
                    &outside_dir.to_string_lossy(),
                ])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            s1 && s2
        };

        #[cfg(not(windows))]
        let linked = std::os::unix::fs::symlink(&outside_dir, &payload_link).is_ok()
            && std::os::unix::fs::symlink(&outside_dir, &vault_link).is_ok();

        assert!(linked, "failed to create test link");

        let canonical_backup = fs::canonicalize(&backup_dir).expect("canonicalize backup");
        let payload_res = safe_join_payload(
            &backup_dir,
            &canonical_backup,
            "payload/linked_dir/secret.txt",
        );
        assert!(
            matches!(payload_res, Err(RestoreError::UnsafePayloadPath(_))),
            "expected UnsafePayloadPath for linked payload dir, got {payload_res:?}"
        );

        let vault_res = safe_join_vault_file(&backup_dir, &canonical_backup, "leak");
        assert!(
            matches!(vault_res, Err(RestoreError::UnsafePayloadPath(_))),
            "expected UnsafePayloadPath for linked vault dir, got {vault_res:?}"
        );
    }

    #[test]
    fn resolve_target_rejects_unc_device_relative_drive_relative_and_reserved_names() {
        let dir = tempdir().expect("tempdir");
        let appdata = dir.path().join("AppData");
        let resolver = MapPathResolver::new().with_token("APPDATA", &appdata);

        let rejected = [
            "\\\\attacker\\share\\evil.txt",
            "//attacker/share/evil.txt",
            "\\\\.\\PhysicalDrive0",
            "\\\\?\\C:\\Windows\\win.ini",
            "packages.json",
            "sub\\relative.txt",
            "C:drive_relative.txt",
            "C:\\dir\\CON",
            "C:\\dir\\NUL.txt",
            "C:\\dir\\COM1.ini",
            "C:\\dir\\LPT9",
            "{APPDATA}\\PRN.json",
            "{APPDATA}\\AUX",
            "{APPDATA}\\sub\\com3.cfg",
            "{APPDATA}\\sub\\con.",
        ];

        for tmpl in rejected {
            let res = resolver.resolve_target(tmpl);
            assert!(
                matches!(res, Err(RestoreError::UnsafePayloadPath(_))),
                "expected UnsafePayloadPath for '{tmpl}', got {res:?}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn restore_rejects_junction_in_target_ancestors_and_unencrypted_restore_is_atomic() {
        let dir = tempdir().expect("tempdir");
        let backup_dir = dir.path().join("backup");
        let outside_dir = dir.path().join("outside");
        let target_root = dir.path().join("target_root");
        fs::create_dir_all(backup_dir.join("payload")).expect("mkdir payload");
        fs::create_dir_all(&outside_dir).expect("mkdir outside");
        fs::create_dir_all(&target_root).expect("mkdir target_root");

        fs::write(backup_dir.join("payload\\ok.txt"), b"new-good-bytes").expect("write payload");
        let junc_dir = target_root.join("linked_sub");
        let ok = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junc_dir.to_string_lossy(),
                &outside_dir.to_string_lossy(),
            ])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        assert!(ok, "create target junction");

        let entry = ManifestEntry {
            id: "e1".to_string(),
            item_id: "mod".to_string(),
            item_name: "Mod".to_string(),
            category: ItemCategory::AppSettingsMods,
            relative_payload_path: "payload/ok.txt".to_string(),
            vault_file_id: None,
            source_path: String::new(),
            restore_target: "{APPDATA}\\linked_sub\\out.txt".to_string(),
            size_bytes: 14,
            sha256: sha256_bytes(b"new-good-bytes"),
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            restore_phase: 3,
            process_names: Vec::new(),
            is_directory: false,
        };

        let junc_target = junc_dir.join("out.txt");
        let res = restore_single_entry(&backup_dir, false, &entry, &junc_target, None, None, None);
        assert!(matches!(res, Err(RestoreError::UnsafePayloadPath(_))));
        assert!(!outside_dir.join("out.txt").exists());

        let normal_target = target_root.join("existing.txt");
        fs::write(&normal_target, b"original-data").expect("write original");
        let mut bad_entry = entry.clone();
        bad_entry.sha256 = sha256_bytes(b"different-hash");
        let bad_res = restore_single_entry(
            &backup_dir,
            false,
            &bad_entry,
            &normal_target,
            None,
            None,
            None,
        );
        assert!(matches!(
            bad_res,
            Err(RestoreError::ChecksumMismatch { .. })
        ));
        assert_eq!(
            fs::read_to_string(&normal_target).expect("read original"),
            "original-data"
        );

        let good_res =
            restore_single_entry(&backup_dir, false, &entry, &normal_target, None, None, None);
        assert!(good_res.is_ok());
        assert_eq!(
            fs::read_to_string(&normal_target).expect("read updated"),
            "new-good-bytes"
        );
    }

    #[cfg(windows)]
    #[test]
    fn restore_overwrites_readonly_target_and_continues_past_single_file_io_error() {
        use std::os::windows::fs::OpenOptionsExt;

        let dir = tempdir().expect("tempdir");
        let backup_dir = dir.path().join("backup");
        let target_root = dir.path().join("target");
        fs::create_dir_all(backup_dir.join("payload")).expect("mkdir payload");
        fs::create_dir_all(&target_root).expect("mkdir target");

        fs::write(backup_dir.join("payload\\ro.txt"), b"updated-ro").expect("write ro payload");
        fs::write(backup_dir.join("payload\\locked.txt"), b"updated-locked")
            .expect("write locked payload");
        fs::write(backup_dir.join("payload\\after.txt"), b"restored-after")
            .expect("write after payload");

        let ro_target = target_root.join("ro.txt");
        fs::write(&ro_target, b"original-ro").expect("write original ro");
        let mut perms = fs::metadata(&ro_target).expect("meta ro").permissions();
        perms.set_readonly(true);
        fs::set_permissions(&ro_target, perms).expect("set readonly");

        let locked_target = target_root.join("locked.txt");
        fs::write(&locked_target, b"original-locked").expect("write original locked");
        let _lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&locked_target)
            .expect("lock target exclusively");

        let manifest = Manifest {
            format_version: 1,
            backup_id: "bkp-ro-io".to_string(),
            created_at: Utc::now(),
            source_os: sample_os(),
            encrypted: false,
            user_note: None,
            entries: vec![
                ManifestEntry {
                    id: "e-ro".to_string(),
                    item_id: "mod_ro".to_string(),
                    item_name: "Mod RO".to_string(),
                    category: ItemCategory::AppSettingsMods,
                    relative_payload_path: "payload/ro.txt".to_string(),
                    vault_file_id: None,
                    source_path: String::new(),
                    restore_target: "{APPDATA}\\ro.txt".to_string(),
                    size_bytes: 10,
                    sha256: sha256_bytes(b"updated-ro"),
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: false,
                    restore_phase: 3,
                    process_names: Vec::new(),
                    is_directory: false,
                },
                ManifestEntry {
                    id: "e-locked".to_string(),
                    item_id: "mod_locked".to_string(),
                    item_name: "Mod Locked".to_string(),
                    category: ItemCategory::AppSettingsMods,
                    relative_payload_path: "payload/locked.txt".to_string(),
                    vault_file_id: None,
                    source_path: String::new(),
                    restore_target: "{APPDATA}\\locked.txt".to_string(),
                    size_bytes: 14,
                    sha256: sha256_bytes(b"updated-locked"),
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: false,
                    restore_phase: 3,
                    process_names: Vec::new(),
                    is_directory: false,
                },
                ManifestEntry {
                    id: "e-after".to_string(),
                    item_id: "mod_after".to_string(),
                    item_name: "Mod After".to_string(),
                    category: ItemCategory::AppSettingsMods,
                    relative_payload_path: "payload/after.txt".to_string(),
                    vault_file_id: None,
                    source_path: String::new(),
                    restore_target: "{APPDATA}\\after.txt".to_string(),
                    size_bytes: 14,
                    sha256: sha256_bytes(b"restored-after"),
                    os_compat: OsCompat::Common,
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
            total_bytes: 38,
            total_files: 3,
        };

        let resolver = MapPathResolver::new().with_token("APPDATA", &target_root);
        let mut pending = PendingQueue::load(&dir.path().join("pending.json")).expect("pending");
        let journal = RollbackJournal::new(dir.path().join("Rollbacks"));
        let cancel = AtomicBool::new(false);

        let res = execute_restore(
            &backup_dir,
            &manifest,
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
        .expect("restore should continue past locked file");

        assert_eq!(res.overwritten_files, 1);
        assert_eq!(res.created_files, 1);
        assert_eq!(res.enqueued_pending, 1);
        assert_eq!(
            fs::read_to_string(&ro_target).expect("read ro"),
            "updated-ro"
        );
        assert_eq!(
            fs::read_to_string(target_root.join("after.txt")).expect("read after"),
            "restored-after"
        );
        assert_eq!(pending.len(), 1);
        assert_eq!(pending.entries()[0].entry_id, "e-locked");
        assert!(pending.entries()[0].reason.starts_with("restore_io_error:"));
        assert!(!pending.entries()[0].ready);

        let session = journal
            .load_session(&res.session_id)
            .expect("load rollback session");
        assert!(session.modules.iter().all(|m| m.module_id != "mod_locked"));
    }

    #[test]
    fn missing_backup_source_fails_fast_and_never_enqueues_pending() {
        let dir = tempdir().expect("tempdir");
        let backup_dir = dir.path().join("backup");
        let target_root = dir.path().join("target");
        fs::create_dir_all(backup_dir.join("payload")).expect("mkdir payload");
        fs::create_dir_all(backup_dir.join("vault")).expect("mkdir vault");
        fs::create_dir_all(&target_root).expect("mkdir target");

        fs::write(backup_dir.join("payload\\present.txt"), b"present").expect("write present");

        let manifest = Manifest {
            format_version: 1,
            backup_id: "bkp-missing-src".to_string(),
            created_at: Utc::now(),
            source_os: sample_os(),
            encrypted: false,
            user_note: None,
            entries: vec![
                ManifestEntry {
                    id: "e1".to_string(),
                    item_id: "mod_ok".to_string(),
                    item_name: "Mod Ok".to_string(),
                    category: ItemCategory::AppSettingsMods,
                    relative_payload_path: "payload/present.txt".to_string(),
                    vault_file_id: None,
                    source_path: String::new(),
                    restore_target: "{APPDATA}\\present.txt".to_string(),
                    size_bytes: 7,
                    sha256: sha256_bytes(b"present"),
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: false,
                    restore_phase: 3,
                    process_names: Vec::new(),
                    is_directory: false,
                },
                ManifestEntry {
                    id: "e2".to_string(),
                    item_id: "mod_missing".to_string(),
                    item_name: "Mod Missing".to_string(),
                    category: ItemCategory::AppSettingsMods,
                    relative_payload_path: "payload/gone.txt".to_string(),
                    vault_file_id: None,
                    source_path: String::new(),
                    restore_target: "{APPDATA}\\gone.txt".to_string(),
                    size_bytes: 4,
                    sha256: sha256_bytes(b"gone"),
                    os_compat: OsCompat::Common,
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
            total_bytes: 11,
            total_files: 2,
        };

        let resolver = MapPathResolver::new().with_token("APPDATA", &target_root);
        let mut pending = PendingQueue::load(&dir.path().join("pending.json")).expect("pending");
        let journal = RollbackJournal::new(dir.path().join("Rollbacks"));
        let cancel = AtomicBool::new(false);

        let res = execute_restore(
            &backup_dir,
            &manifest,
            &sample_os(),
            None,
            &RestoreSelection::default(),
            false,
            &resolver,
            &mut pending,
            &journal,
            &cancel,
            &|_| {},
        );
        assert!(matches!(res, Err(RestoreError::SourceIo(_))));
        assert_eq!(pending.len(), 0);

        let sessions = journal.load_sessions().expect("load sessions");
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].modules.len(), 1);
        assert_eq!(sessions[0].modules[0].module_id, "mod_ok");

        let key = RecoveryKey::generate();
        let crypto = VaultCrypto::new(&key, VaultCrypto::generate_salt());
        let enc_manifest = Manifest {
            format_version: 1,
            backup_id: "bkp-missing-vault".to_string(),
            created_at: Utc::now(),
            source_os: sample_os(),
            encrypted: true,
            user_note: None,
            entries: vec![ManifestEntry {
                id: "ev1".to_string(),
                item_id: "mod_enc".to_string(),
                item_name: "Mod Enc".to_string(),
                category: ItemCategory::AppSettingsMods,
                relative_payload_path: "payload/secret.txt".to_string(),
                vault_file_id: Some("missing-vault-id".to_string()),
                source_path: String::new(),
                restore_target: "{APPDATA}\\secret.txt".to_string(),
                size_bytes: 6,
                sha256: sha256_bytes(b"secret"),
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
            total_bytes: 6,
            total_files: 1,
        };
        let enc_res = execute_restore(
            &backup_dir,
            &enc_manifest,
            &sample_os(),
            Some(&crypto),
            &RestoreSelection::default(),
            false,
            &resolver,
            &mut pending,
            &journal,
            &cancel,
            &|_| {},
        );
        assert!(matches!(enc_res, Err(RestoreError::SourceIo(_))));
        assert_eq!(pending.len(), 0);
    }

    #[test]
    fn restore_checkpoints_rollback_journal_incrementally_after_each_module() {
        let dir = tempdir().expect("tempdir");
        let backup_dir = dir.path().join("backup");
        let target_root = dir.path().join("target");
        fs::create_dir_all(backup_dir.join("payload")).expect("mkdir payload");
        fs::create_dir_all(&target_root).expect("mkdir target");

        fs::write(backup_dir.join("payload\\m1.txt"), b"mod-one").expect("write m1");
        fs::write(backup_dir.join("payload\\m2.txt"), b"mod-two").expect("write m2");

        let manifest = Manifest {
            format_version: 1,
            backup_id: "bkp-checkpoint".to_string(),
            created_at: Utc::now(),
            source_os: sample_os(),
            encrypted: false,
            user_note: None,
            entries: vec![
                ManifestEntry {
                    id: "e1".to_string(),
                    item_id: "mod_1".to_string(),
                    item_name: "Mod 1".to_string(),
                    category: ItemCategory::AppSettingsMods,
                    relative_payload_path: "payload/m1.txt".to_string(),
                    vault_file_id: None,
                    source_path: String::new(),
                    restore_target: "{APPDATA}\\m1.txt".to_string(),
                    size_bytes: 7,
                    sha256: sha256_bytes(b"mod-one"),
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: false,
                    restore_phase: 3,
                    process_names: Vec::new(),
                    is_directory: false,
                },
                ManifestEntry {
                    id: "e2".to_string(),
                    item_id: "mod_2".to_string(),
                    item_name: "Mod 2".to_string(),
                    category: ItemCategory::AppSettingsMods,
                    relative_payload_path: "payload/m2.txt".to_string(),
                    vault_file_id: None,
                    source_path: String::new(),
                    restore_target: "{APPDATA}\\m2.txt".to_string(),
                    size_bytes: 7,
                    sha256: sha256_bytes(b"mod-two"),
                    os_compat: OsCompat::Common,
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
            total_bytes: 14,
            total_files: 2,
        };

        let resolver = MapPathResolver::new().with_token("APPDATA", &target_root);
        let mut pending = PendingQueue::load(&dir.path().join("pending.json")).expect("pending");
        let journal = RollbackJournal::new(dir.path().join("Rollbacks"));
        let cancel = AtomicBool::new(false);
        let saw_mod1_checkpointed = AtomicBool::new(false);

        let res = execute_restore(
            &backup_dir,
            &manifest,
            &sample_os(),
            None,
            &RestoreSelection::default(),
            false,
            &resolver,
            &mut pending,
            &journal,
            &cancel,
            &|progress| {
                if progress.files_processed == 1 {
                    let sessions = journal.load_sessions().expect("load mid-restore sessions");
                    if sessions.len() == 1
                        && sessions[0].modules.len() == 1
                        && sessions[0].modules[0].module_id == "mod_1"
                    {
                        saw_mod1_checkpointed.store(true, Ordering::Relaxed);
                    }
                }
            },
        )
        .expect("restore");

        assert!(saw_mod1_checkpointed.load(Ordering::Relaxed));
        let final_session = journal
            .load_session(&res.session_id)
            .expect("load final session");
        assert_eq!(final_session.modules.len(), 2);
    }

    #[test]
    fn compute_dry_run_only_counts_admin_required_for_executing_items() {
        let dir = tempdir().expect("tempdir");
        let target_root = dir.path().join("target");
        fs::create_dir_all(&target_root).expect("mkdir target");

        let mk_entry = |id: &str, restore_target: &str, os_compat: OsCompat| ManifestEntry {
            id: id.to_string(),
            item_id: id.to_string(),
            item_name: id.to_string(),
            category: ItemCategory::WindowsSettings,
            relative_payload_path: format!("payload/{id}.txt"),
            vault_file_id: None,
            source_path: String::new(),
            restore_target: restore_target.to_string(),
            size_bytes: 10,
            sha256: sha256_bytes(b"0123456789"),
            os_compat,
            sensitivity: Sensitivity::Normal,
            requires_admin: true,
            restore_phase: 3,
            process_names: Vec::new(),
            is_directory: false,
        };

        let manifest = Manifest {
            format_version: 1,
            backup_id: "bkp-dry-run-admin".to_string(),
            created_at: Utc::now(),
            source_os: sample_os(),
            encrypted: false,
            user_note: None,
            entries: vec![
                mk_entry("ok_admin", "{PROGRAMDATA}\\ok.txt", OsCompat::Common),
                mk_entry(
                    "unsafe_admin",
                    "{PROGRAMDATA}\\..\\escape.txt",
                    OsCompat::Common,
                ),
                mk_entry(
                    "os_mismatch_admin",
                    "{PROGRAMDATA}\\old.txt",
                    OsCompat::Win10Only,
                ),
            ],
            packages: Vec::new(),
            hardware_drivers: Vec::new(),
            skipped_files: Vec::new(),
            manual_checklist: Vec::new(),
            total_bytes: 30,
            total_files: 3,
        };

        let resolver = MapPathResolver::new().with_token("PROGRAMDATA", &target_root);

        let skipped = compute_dry_run(
            &manifest,
            &sample_os(),
            &RestoreSelection {
                skip_admin: true,
                ..RestoreSelection::default()
            },
            false,
            &resolver,
        );
        assert_eq!(skipped.admin_required_count, 0);
        assert_eq!(skipped.os_mismatch_count, 1);
        assert_eq!(
            skipped
                .items
                .iter()
                .filter(|i| i.action == DryRunAction::SkipAdminRequired)
                .count(),
            2
        );

        let active = compute_dry_run(
            &manifest,
            &sample_os(),
            &RestoreSelection {
                skip_admin: false,
                ..RestoreSelection::default()
            },
            false,
            &resolver,
        );
        assert_eq!(active.admin_required_count, 1);
        assert_eq!(active.create_count, 1);
        assert_eq!(active.os_mismatch_count, 1);
        assert!(active
            .items
            .iter()
            .any(|i| i.entry_id == "unsafe_admin" && i.action == DryRunAction::SkipUnsafeTarget));
    }

    #[test]
    fn restore_blocks_system32_and_startup_targets_but_allows_hosts_and_icc() {
        let resolver = MapPathResolver::new()
            .with_token("SYSTEMROOT", r"C:\Windows")
            .with_token("APPDATA", r"C:\Users\demo\AppData\Roaming")
            .with_token("PROGRAMDATA", r"C:\ProgramData")
            .with_token("EXISTING_DIR:C:\\Windows\\System32", r"C:\Windows\System32");

        for bad in [
            r"{SYSTEMROOT}\System32\cmd.exe",
            r"{SYSTEMROOT}\System32\Tasks\backdoor",
            r"{EXISTING_DIR:C:\Windows\System32}\evil.dll",
            r"C:\Windows\SysWOW64\evil.dll",
            r"C:\Boot\BCD",
            r"C:\EFI\Microsoft\Boot\bootmgfw.efi",
            r"C:\bootmgr",
            r"{APPDATA}\Microsoft\Windows\Start Menu\Programs\Startup\persist.lnk",
            r"{PROGRAMDATA}\Microsoft\Windows\Start Menu\Programs\StartUp\persist.bat",
        ] {
            let res = resolver.resolve_target(bad);
            assert!(
                matches!(res, Err(RestoreError::UnsafePayloadPath(_))),
                "expected system/startup block for '{bad}', got {res:?}"
            );
        }

        assert!(resolver
            .resolve_target(r"{SYSTEMROOT}\System32\drivers\etc\hosts")
            .expect("hosts allowed")
            .is_some());
        assert!(resolver
            .resolve_target(r"{SYSTEMROOT}\System32\spool\drivers\color\Calibrated.icm")
            .expect("icm allowed")
            .is_some());
    }

    #[test]
    fn existing_dir_token_matches_case_and_slash_insensitively_including_drive_root() {
        let dir = tempdir().expect("tempdir");
        let existing = dir.path().join("MyAppDir");
        fs::create_dir_all(&existing).expect("mkdir existing");

        let raw_upper_slash = existing.to_string_lossy().replace('\\', "/").to_uppercase() + "/";
        let resolver = MapPathResolver::new()
            .with_existing_only_token(format!("EXISTING_DIR:{raw_upper_slash}"), &existing);

        let query_lower_backslash = format!(
            "{{EXISTING_DIR:{}}}\\\\cfg.json",
            existing.to_string_lossy().to_lowercase()
        );
        let resolved = resolver
            .resolve_target(&query_lower_backslash)
            .expect("resolve case/slash insensitive EXISTING_DIR")
            .expect("existing dir should resolve");
        assert_eq!(resolved, existing.join("cfg.json"));

        let root_resolver = MapPathResolver::new().with_token("EXISTING_DIR:C:/", r"C:\SafeRoot");
        let root_resolved = root_resolver
            .resolve_target(r"{EXISTING_DIR:c:\}\settings.ini")
            .expect("resolve drive root token")
            .expect("drive root should match");
        assert_eq!(root_resolved, PathBuf::from(r"C:\SafeRoot\settings.ini"));
    }

    #[test]
    fn duplicate_restore_targets_are_deduplicated_in_dry_run_and_execute_restore() {
        let dir = tempdir().expect("tempdir");
        let backup_dir = dir.path().join("backup");
        let target_root = dir.path().join("target");
        fs::create_dir_all(backup_dir.join("payload")).expect("mkdir payload");
        fs::create_dir_all(&target_root).expect("mkdir target");

        fs::write(backup_dir.join(r"payload\first.txt"), b"first-winner").expect("write first");
        fs::write(backup_dir.join(r"payload\second.txt"), b"second-duplicate")
            .expect("write second");

        let manifest = Manifest {
            format_version: 1,
            backup_id: "bkp-dedup".to_string(),
            created_at: Utc::now(),
            source_os: sample_os(),
            encrypted: false,
            user_note: None,
            entries: vec![
                ManifestEntry {
                    id: "e1".to_string(),
                    item_id: "mod_first".to_string(),
                    item_name: "Mod First".to_string(),
                    category: ItemCategory::AppSettingsMods,
                    relative_payload_path: "payload/first.txt".to_string(),
                    vault_file_id: None,
                    source_path: String::new(),
                    restore_target: r"{APPDATA}\Sub\Shared.txt".to_string(),
                    size_bytes: 12,
                    sha256: sha256_bytes(b"first-winner"),
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: false,
                    restore_phase: 3,
                    process_names: Vec::new(),
                    is_directory: false,
                },
                ManifestEntry {
                    id: "e2".to_string(),
                    item_id: "mod_second".to_string(),
                    item_name: "Mod Second".to_string(),
                    category: ItemCategory::AppSettingsMods,
                    relative_payload_path: "payload/second.txt".to_string(),
                    vault_file_id: None,
                    source_path: String::new(),
                    restore_target: r"{APPDATA}/sub/SHARED.TXT".to_string(),
                    size_bytes: 16,
                    sha256: sha256_bytes(b"second-duplicate"),
                    os_compat: OsCompat::Common,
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
            total_bytes: 28,
            total_files: 2,
        };

        let resolver = MapPathResolver::new().with_token("APPDATA", &target_root);
        let dry_run = compute_dry_run(
            &manifest,
            &sample_os(),
            &RestoreSelection::default(),
            false,
            &resolver,
        );
        assert_eq!(dry_run.create_count, 1);
        assert_eq!(dry_run.total_bytes, 12);
        assert!(dry_run
            .items
            .iter()
            .any(|i| i.entry_id == "e2" && i.action == DryRunAction::SkipUnsafeTarget));

        let mut pending = PendingQueue::load(&dir.path().join("pending.json")).expect("pending");
        let journal = RollbackJournal::new(dir.path().join("Rollbacks"));
        let cancel = AtomicBool::new(false);

        let res = execute_restore(
            &backup_dir,
            &manifest,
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
        .expect("execute restore with duplicate targets");

        assert_eq!(res.created_files, 1);
        assert_eq!(res.overwritten_files, 0);
        assert_eq!(
            fs::read_to_string(target_root.join(r"Sub\Shared.txt")).expect("read shared"),
            "first-winner"
        );
        let session = journal
            .load_session(&res.session_id)
            .expect("load rollback session");
        assert_eq!(session.modules.len(), 1);
        assert_eq!(session.modules[0].module_id, "mod_first");
    }

    #[test]
    fn execute_restore_persists_rollback_on_every_single_file_within_same_module_and_saves_pending_on_error(
    ) {
        let dir = tempdir().expect("tempdir");
        let backup_dir = dir.path().join("backup");
        let target_root = dir.path().join("target");
        fs::create_dir_all(backup_dir.join("payload")).expect("mkdir payload");
        fs::create_dir_all(&target_root).expect("mkdir target");

        fs::write(backup_dir.join(r"payload\f1.txt"), b"one").expect("write f1");
        fs::write(backup_dir.join(r"payload\f2.txt"), b"two").expect("write f2");

        let manifest = Manifest {
            format_version: 1,
            backup_id: "bkp-wal-every-op".to_string(),
            created_at: Utc::now(),
            source_os: sample_os(),
            encrypted: false,
            user_note: None,
            entries: vec![
                ManifestEntry {
                    id: "e-pend".to_string(),
                    item_id: "same_mod".to_string(),
                    item_name: "Same Mod".to_string(),
                    category: ItemCategory::GameSaves,
                    relative_payload_path: "payload/f1.txt".to_string(),
                    vault_file_id: None,
                    source_path: String::new(),
                    restore_target: r"{STEAM_LIBRARY:730}\pend.cfg".to_string(),
                    size_bytes: 3,
                    sha256: sha256_bytes(b"one"),
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: false,
                    restore_phase: 3,
                    process_names: Vec::new(),
                    is_directory: false,
                },
                ManifestEntry {
                    id: "e1".to_string(),
                    item_id: "same_mod".to_string(),
                    item_name: "Same Mod".to_string(),
                    category: ItemCategory::AppSettingsMods,
                    relative_payload_path: "payload/f1.txt".to_string(),
                    vault_file_id: None,
                    source_path: String::new(),
                    restore_target: r"{APPDATA}\f1.txt".to_string(),
                    size_bytes: 3,
                    sha256: sha256_bytes(b"one"),
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: false,
                    restore_phase: 3,
                    process_names: Vec::new(),
                    is_directory: false,
                },
                ManifestEntry {
                    id: "e2".to_string(),
                    item_id: "same_mod".to_string(),
                    item_name: "Same Mod".to_string(),
                    category: ItemCategory::AppSettingsMods,
                    relative_payload_path: "payload/f2.txt".to_string(),
                    vault_file_id: None,
                    source_path: String::new(),
                    restore_target: r"{APPDATA}\f2.txt".to_string(),
                    size_bytes: 3,
                    sha256: sha256_bytes(b"two"),
                    os_compat: OsCompat::Common,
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
            total_bytes: 9,
            total_files: 3,
        };

        let resolver = MapPathResolver::new().with_token("APPDATA", &target_root);
        let pending_path = dir.path().join("pending.json");
        let mut pending = PendingQueue::load(&pending_path).expect("pending");
        let journal = RollbackJournal::new(dir.path().join("Rollbacks"));
        let cancel = AtomicBool::new(false);
        let saw_first_file_saved_on_disk = AtomicBool::new(false);

        execute_restore(
            &backup_dir,
            &manifest,
            &sample_os(),
            None,
            &RestoreSelection::default(),
            false,
            &resolver,
            &mut pending,
            &journal,
            &cancel,
            &|progress| {
                // e-pend was processed (1), then e1 in same_mod was processed (2) while e2 is also in same_mod!
                if progress.files_processed == 2 {
                    let on_disk = journal.load_sessions().expect("load mid-module session");
                    if on_disk.len() == 1
                        && on_disk[0].modules.len() == 1
                        && !on_disk[0].modules[0].operations.is_empty()
                    {
                        saw_first_file_saved_on_disk.store(true, Ordering::Relaxed);
                    }
                }
            },
        )
        .expect("execute restore");

        assert!(
            saw_first_file_saved_on_disk.load(Ordering::Relaxed),
            "rollback session must be persisted immediately on every single file operation even within the same module"
        );
    }
}
