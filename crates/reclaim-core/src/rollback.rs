use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::crypto::{replace_file_atomically, temp_sibling_path};
use crate::models::{RollbackModuleRecord, RollbackOperation, RollbackSession};
use crate::path_safety::{
    atomic_write_bytes, clear_readonly_attribute, get_win32_file_attributes,
    is_symlink_or_junction_path, read_bounded_string, set_win32_file_attributes,
    strip_windows_extended_prefix, validate_absolute_target_path, verify_existing_file_inside_root,
    verify_target_ancestors_safe, windows_long_path, ContainedPathError,
    MAX_METADATA_ARTIFACT_BYTES,
};

const ROLLBACK_JSON_FILENAME: &str = "rollback.json";
const ORIGINALS_DIRNAME: &str = "originals";
const PHASE_INSTALLED_APPS: u8 = 2;

#[derive(Debug, Error)]
pub enum RollbackError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("rollback session not found: {0}")]
    SessionNotFound(String),
    #[error("rollback module '{module_id}' not found in session '{session_id}'")]
    ModuleNotFound {
        session_id: String,
        module_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct UndoReport {
    pub session_id: String,
    pub undone_modules: Vec<String>,
    pub skipped_phase2_modules: Vec<String>,
    pub restored_files: Vec<String>,
    pub deleted_files: Vec<String>,
    pub deleted_dirs: Vec<String>,
    pub pending_system_ops: Vec<RollbackOperation>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct RollbackJournal {
    root_dir: PathBuf,
}

impl RollbackJournal {
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
        }
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn session_dir(&self, session_id: &str) -> PathBuf {
        self.root_dir.join(session_id)
    }

    pub fn load_sessions(&self) -> Result<Vec<RollbackSession>, RollbackError> {
        let long_root = windows_long_path(&self.root_dir);
        if !long_root.is_dir() {
            return Ok(Vec::new());
        }

        let mut sessions = Vec::new();
        for entry in fs::read_dir(&long_root)? {
            let Ok(entry) = entry else {
                continue;
            };
            let path = entry.path();
            if !windows_long_path(&path).is_dir() {
                continue;
            }
            let json_path = path.join(ROLLBACK_JSON_FILENAME);
            if !windows_long_path(&json_path).is_file() {
                continue;
            }
            let Ok(raw) = read_bounded_string(&json_path, MAX_METADATA_ARTIFACT_BYTES) else {
                continue;
            };
            let Ok(session) = serde_json::from_str::<RollbackSession>(&raw) else {
                continue;
            };
            sessions.push(session);
        }

        sessions.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        Ok(sessions)
    }

    pub fn load_session(&self, session_id: &str) -> Result<RollbackSession, RollbackError> {
        validate_session_id(session_id)?;
        let json_path = self.session_dir(session_id).join(ROLLBACK_JSON_FILENAME);
        if !windows_long_path(&json_path).is_file() {
            return Err(RollbackError::SessionNotFound(session_id.to_string()));
        }
        let raw = read_bounded_string(&json_path, MAX_METADATA_ARTIFACT_BYTES)?;
        let session: RollbackSession = serde_json::from_str(&raw)?;
        Ok(session)
    }

    pub fn create_session(
        &self,
        backup_id: &str,
        backup_dir: &Path,
    ) -> Result<RollbackSession, RollbackError> {
        let session_id = Uuid::new_v4().to_string();
        let session_dir = self.session_dir(&session_id);
        let originals_dir = session_dir.join(ORIGINALS_DIRNAME);
        verify_rollback_dir_safe(&self.root_dir)?;
        verify_rollback_dir_safe(&session_dir)?;
        verify_rollback_dir_safe(&originals_dir)?;
        fs::create_dir_all(windows_long_path(&originals_dir))?;
        verify_rollback_dir_safe(&originals_dir)?;

        let session = RollbackSession {
            session_id,
            backup_id: backup_id.to_string(),
            backup_dir: backup_dir.to_string_lossy().into_owned(),
            created_at: Utc::now(),
            modules: Vec::new(),
            original_file_attributes: BTreeMap::new(),
        };
        self.save_session(&session)?;
        Ok(session)
    }

    pub fn save_session(&self, session: &RollbackSession) -> Result<(), RollbackError> {
        validate_session_id(&session.session_id)?;
        let session_dir = self.session_dir(&session.session_id);
        verify_rollback_dir_safe(&self.root_dir)?;
        verify_rollback_dir_safe(&session_dir)?;
        let json_path = session_dir.join(ROLLBACK_JSON_FILENAME);
        verify_target_ancestors_safe(&json_path).map_err(|msg| {
            RollbackError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                msg,
            ))
        })?;
        let serialized = serde_json::to_vec_pretty(session)?;
        atomic_write_bytes(&json_path, &serialized)?;
        Ok(())
    }

    pub fn backup_existing_file(
        &self,
        session: &mut RollbackSession,
        module_id: &str,
        module_name: &str,
        phase: u8,
        requires_admin: bool,
        target_path: &Path,
    ) -> Result<PathBuf, RollbackError> {
        self.backup_before_overwrite(
            session,
            module_id,
            module_name,
            phase,
            requires_admin,
            target_path,
        )
    }

    pub fn backup_before_overwrite(
        &self,
        session: &mut RollbackSession,
        module_id: &str,
        module_name: &str,
        phase: u8,
        requires_admin: bool,
        target_path: &Path,
    ) -> Result<PathBuf, RollbackError> {
        validate_session_id(&session.session_id)?;
        let session_dir = self.session_dir(&session.session_id);
        let originals_dir = session_dir.join(ORIGINALS_DIRNAME);
        verify_rollback_dir_safe(&self.root_dir)?;
        verify_rollback_dir_safe(&session_dir)?;
        verify_rollback_dir_safe(&originals_dir)?;
        fs::create_dir_all(windows_long_path(&originals_dir))?;
        verify_rollback_dir_safe(&originals_dir)?;

        let copy_path = originals_dir.join(Uuid::new_v4().to_string());
        verify_target_ancestors_safe(&copy_path).map_err(|msg| {
            RollbackError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                msg,
            ))
        })?;
        let orig_attrs = get_win32_file_attributes(target_path);
        let long_target = windows_long_path(target_path);
        let long_copy = windows_long_path(&copy_path);
        {
            let mut src_file = fs::File::open(&long_target)?;
            let mut dst_file = fs::File::create(&long_copy)?;
            std::io::copy(&mut src_file, &mut dst_file)?;
            dst_file.sync_all()?;
        }
        let _ = clear_readonly_attribute(&copy_path);

        if let Some(attrs) = orig_attrs {
            session
                .original_file_attributes
                .insert(normalize_rollback_attr_key(&copy_path), attrs);
        }

        let module = get_or_create_module(session, module_id, module_name, phase, requires_admin);
        module
            .operations
            .push(RollbackOperation::RestoreOverwrittenFile {
                target_path: target_path.to_string_lossy().into_owned(),
                backup_copy_path: copy_path.to_string_lossy().into_owned(),
            });

        Ok(copy_path)
    }

    pub fn record_created_file(
        &self,
        session: &mut RollbackSession,
        module_id: &str,
        module_name: &str,
        phase: u8,
        requires_admin: bool,
        path: &Path,
    ) {
        let module = get_or_create_module(session, module_id, module_name, phase, requires_admin);
        module
            .operations
            .push(RollbackOperation::DeleteCreatedFile {
                path: path.to_string_lossy().into_owned(),
            });
    }

    pub fn record_created_dir(
        &self,
        session: &mut RollbackSession,
        module_id: &str,
        module_name: &str,
        phase: u8,
        requires_admin: bool,
        path: &Path,
    ) {
        let module = get_or_create_module(session, module_id, module_name, phase, requires_admin);
        module.operations.push(RollbackOperation::DeleteCreatedDir {
            path: path.to_string_lossy().into_owned(),
        });
    }

    pub fn record_custom_op(
        &self,
        session: &mut RollbackSession,
        module_id: &str,
        module_name: &str,
        phase: u8,
        requires_admin: bool,
        op: RollbackOperation,
    ) {
        let module = get_or_create_module(session, module_id, module_name, phase, requires_admin);
        module.operations.push(op);
    }

    pub fn undo_module(
        &self,
        session_id: &str,
        module_id: &str,
    ) -> Result<UndoReport, RollbackError> {
        let mut session = self.load_session(session_id)?;
        let Some(module) = session
            .modules
            .iter_mut()
            .find(|m| m.module_id == module_id)
        else {
            return Err(RollbackError::ModuleNotFound {
                session_id: session_id.to_string(),
                module_id: module_id.to_string(),
            });
        };

        let mut report = UndoReport {
            session_id: session_id.to_string(),
            ..UndoReport::default()
        };

        let session_dir = self.session_dir(session_id);
        apply_module_undo(
            &session_dir,
            module,
            &session.original_file_attributes,
            &mut report,
        );
        self.save_session(&session)?;
        Ok(report)
    }

    pub fn undo_phase(&self, session_id: &str, phase: u8) -> Result<UndoReport, RollbackError> {
        let mut session = self.load_session(session_id)?;
        let mut report = UndoReport {
            session_id: session_id.to_string(),
            ..UndoReport::default()
        };

        let session_dir = self.session_dir(session_id);
        let orig_attrs = session.original_file_attributes.clone();
        for module in session.modules.iter_mut().rev() {
            if module.phase == phase {
                apply_module_undo(&session_dir, module, &orig_attrs, &mut report);
            }
        }

        self.save_session(&session)?;
        Ok(report)
    }

    pub fn mark_module_undone(
        &self,
        session_id: &str,
        module_id: &str,
    ) -> Result<(), RollbackError> {
        let mut session = self.load_session(session_id)?;
        let Some(module) = session
            .modules
            .iter_mut()
            .find(|m| m.module_id == module_id)
        else {
            return Err(RollbackError::ModuleNotFound {
                session_id: session_id.to_string(),
                module_id: module_id.to_string(),
            });
        };
        module.undone = true;
        self.save_session(&session)?;
        Ok(())
    }
}

fn verify_rollback_dir_safe(dir: &Path) -> Result<(), RollbackError> {
    verify_target_ancestors_safe(dir).map_err(|msg| {
        RollbackError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            msg,
        ))
    })?;
    let long_dir = windows_long_path(dir);
    match fs::symlink_metadata(&long_dir) {
        Ok(meta) => {
            if is_symlink_or_junction_path(dir, &meta) || !meta.is_dir() {
                return Err(RollbackError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing symlink, junction, or non-directory rollback path: {}",
                        dir.display()
                    ),
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(RollbackError::Io(err)),
    }
    Ok(())
}

fn validate_session_id(session_id: &str) -> Result<(), RollbackError> {
    if session_id.is_empty()
        || session_id == "."
        || session_id == ".."
        || session_id.contains('/')
        || session_id.contains('\\')
        || session_id.contains(':')
        || session_id.contains("..")
        || session_id.contains('\0')
    {
        return Err(RollbackError::SessionNotFound(session_id.to_string()));
    }
    Ok(())
}

fn get_or_create_module<'a>(
    session: &'a mut RollbackSession,
    module_id: &str,
    module_name: &str,
    phase: u8,
    requires_admin: bool,
) -> &'a mut RollbackModuleRecord {
    if let Some(pos) = session
        .modules
        .iter()
        .position(|m| m.module_id == module_id)
    {
        session.modules[pos].requires_admin |= requires_admin;
        return &mut session.modules[pos];
    }

    session.modules.push(RollbackModuleRecord {
        module_id: module_id.to_string(),
        module_name: module_name.to_string(),
        phase,
        requires_admin,
        applied_at: Utc::now(),
        undone: false,
        operations: Vec::new(),
    });
    session.modules.last_mut().expect("just pushed")
}

pub fn normalize_rollback_attr_key(path: &Path) -> String {
    let stripped = strip_windows_extended_prefix(path);
    let normalized = stripped.to_string_lossy().replace('/', "\\");
    #[cfg(windows)]
    {
        normalized.to_lowercase()
    }
    #[cfg(not(windows))]
    {
        normalized
    }
}

fn lookup_original_file_attributes(
    attrs_map: &BTreeMap<String, u32>,
    backup_copy_path: &str,
    target_path: &str,
) -> Option<u32> {
    let copy_norm = normalize_rollback_attr_key(Path::new(backup_copy_path));
    if let Some(&v) = attrs_map.get(&copy_norm) {
        return Some(v);
    }
    if let Some(&v) = attrs_map.get(backup_copy_path) {
        return Some(v);
    }
    let target_norm = normalize_rollback_attr_key(Path::new(target_path));
    if let Some(&v) = attrs_map.get(&target_norm) {
        return Some(v);
    }
    attrs_map.get(target_path).copied()
}

fn apply_module_undo(
    session_dir: &Path,
    module: &mut RollbackModuleRecord,
    original_file_attributes: &BTreeMap<String, u32>,
    report: &mut UndoReport,
) {
    if module.undone {
        return;
    }

    if module.phase == PHASE_INSTALLED_APPS {
        report.skipped_phase2_modules.push(module.module_id.clone());
        return;
    }

    let errors_before = report.errors.len();
    let system_ops_before = report.pending_system_ops.len();
    let originals_dir = session_dir.join(ORIGINALS_DIRNAME);
    let mut completed = vec![false; module.operations.len()];

    for (idx, op) in module.operations.iter().enumerate().rev() {
        match op {
            RollbackOperation::RestoreOverwrittenFile {
                target_path,
                backup_copy_path,
            } => {
                if let Err(msg) = validate_absolute_target_path(target_path) {
                    report
                        .errors
                        .push(format!("unsafe restore target {target_path}: {msg}"));
                    continue;
                }
                let target = Path::new(target_path);
                if let Err(msg) = verify_target_ancestors_safe(target) {
                    report
                        .errors
                        .push(format!("unsafe restore target {target_path}: {msg}"));
                    continue;
                }

                let safe_backup = match verify_backup_copy_inside_originals(
                    &originals_dir,
                    Path::new(backup_copy_path),
                ) {
                    Ok(p) => p,
                    Err(msg) => {
                        report
                            .errors
                            .push(format!("unsafe backup copy {backup_copy_path}: {msg}"));
                        continue;
                    }
                };

                if let Some(parent) = target.parent() {
                    if !parent.as_os_str().is_empty() {
                        let long_parent = windows_long_path(parent);
                        if let Err(err) = fs::create_dir_all(&long_parent) {
                            report.errors.push(format!(
                                "failed to create parent dir for {target_path}: {err}"
                            ));
                            continue;
                        }
                    }
                }

                let tmp_path = temp_sibling_path(target);
                let long_backup = windows_long_path(&safe_backup);
                let long_tmp = windows_long_path(&tmp_path);
                let copy_and_sync = || -> std::io::Result<()> {
                    let mut src = fs::File::open(&long_backup)?;
                    let mut dst = fs::File::create(&long_tmp)?;
                    std::io::copy(&mut src, &mut dst)?;
                    dst.sync_all()?;
                    Ok(())
                };
                match copy_and_sync().and_then(|_| replace_file_atomically(&tmp_path, target)) {
                    Ok(()) => {
                        if let Some(attrs) = lookup_original_file_attributes(
                            original_file_attributes,
                            backup_copy_path,
                            target_path,
                        ) {
                            set_win32_file_attributes(target, attrs);
                        }
                        completed[idx] = true;
                        report.restored_files.push(target_path.clone());
                    }
                    Err(err) => {
                        let _ = fs::remove_file(&long_tmp);
                        report.errors.push(format!(
                            "failed to restore {target_path} from {backup_copy_path}: {err}"
                        ));
                    }
                }
            }
            RollbackOperation::DeleteCreatedFile { path } => {
                if let Err(msg) = validate_absolute_target_path(path) {
                    report
                        .errors
                        .push(format!("unsafe file delete {path}: {msg}"));
                    continue;
                }
                let file_path = Path::new(path);
                if let Err(msg) = verify_target_ancestors_safe(file_path) {
                    report
                        .errors
                        .push(format!("unsafe file delete {path}: {msg}"));
                    continue;
                }
                let long_file = windows_long_path(file_path);
                match fs::symlink_metadata(&long_file) {
                    Ok(meta) => {
                        if is_symlink_or_junction_path(file_path, &meta) || !meta.is_file() {
                            report.errors.push(format!(
                                "unsafe file delete {path}: symlink or non-regular file rejected"
                            ));
                            continue;
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        completed[idx] = true;
                        continue;
                    }
                    Err(err) => {
                        report
                            .errors
                            .push(format!("failed to inspect file {path}: {err}"));
                        continue;
                    }
                }
                let _ = clear_readonly_attribute(file_path);
                match fs::remove_file(&long_file) {
                    Ok(()) => {
                        completed[idx] = true;
                        report.deleted_files.push(path.clone());
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        completed[idx] = true;
                    }
                    Err(err) => report
                        .errors
                        .push(format!("failed to delete file {path}: {err}")),
                }
            }
            RollbackOperation::DeleteCreatedDir { path } => {
                if let Err(msg) = validate_absolute_target_path(path) {
                    report
                        .errors
                        .push(format!("unsafe dir delete {path}: {msg}"));
                    continue;
                }
                let dir_path = Path::new(path);
                if let Err(msg) = verify_target_ancestors_safe(dir_path) {
                    report
                        .errors
                        .push(format!("unsafe dir delete {path}: {msg}"));
                    continue;
                }
                let long_dir = windows_long_path(dir_path);
                match fs::symlink_metadata(&long_dir) {
                    Ok(meta) => {
                        if is_symlink_or_junction_path(dir_path, &meta) || !meta.is_dir() {
                            report.errors.push(format!(
                                "refusing to delete symlink/reparse or non-dir {path}"
                            ));
                            continue;
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        completed[idx] = true;
                        continue;
                    }
                    Err(err) => {
                        report
                            .errors
                            .push(format!("failed to inspect dir {path}: {err}"));
                        continue;
                    }
                }
                let remove_res = match fs::remove_dir(&long_dir) {
                    Ok(()) => Ok(()),
                    Err(err) if err.raw_os_error() == Some(5) => {
                        let _ = clear_readonly_attribute(dir_path);
                        fs::remove_dir(&long_dir)
                    }
                    Err(err) => Err(err),
                };
                match remove_res {
                    Ok(()) => {
                        completed[idx] = true;
                        report.deleted_dirs.push(path.clone());
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        completed[idx] = true;
                    }
                    Err(_) => {}
                }
            }
            RollbackOperation::RestoreRegistryValue { .. }
            | RollbackOperation::DeleteCreatedRegistryKey { .. }
            | RollbackOperation::DeleteCreatedService { .. }
            | RollbackOperation::DeleteCreatedScheduledTask { .. }
            | RollbackOperation::RevertDnsConfig { .. }
            | RollbackOperation::RevertWifiProfile { .. } => {
                report.pending_system_ops.push(op.clone());
            }
        }
    }

    let mut op_idx = 0usize;
    module.operations.retain(|_| {
        let keep = !completed[op_idx];
        op_idx += 1;
        keep
    });

    let had_errors = report.errors.len() > errors_before;
    let has_pending_system_ops = report.pending_system_ops.len() > system_ops_before;
    if !had_errors && !has_pending_system_ops {
        module.undone = true;
        report.undone_modules.push(module.module_id.clone());
    }
}

fn verify_backup_copy_inside_originals(
    originals_dir: &Path,
    backup_copy: &Path,
) -> Result<PathBuf, String> {
    let long_originals = windows_long_path(originals_dir);
    let originals_meta = fs::symlink_metadata(&long_originals)
        .map_err(|e| format!("originals directory unavailable: {e}"))?;
    if is_symlink_or_junction_path(originals_dir, &originals_meta) || !originals_meta.is_dir() {
        return Err("originals directory is a symlink or reparse point".to_string());
    }
    let canonical_originals = fs::canonicalize(&long_originals)
        .map_err(|e| format!("failed to canonicalize originals dir: {e}"))?;
    match verify_existing_file_inside_root(originals_dir, &canonical_originals, backup_copy) {
        Ok(p) => Ok(p),
        Err(ContainedPathError::Missing) => Err("backup copy not found".to_string()),
        Err(ContainedPathError::Unsafe(msg)) => Err(msg),
        Err(ContainedPathError::Io(e)) => Err(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn undo_module_restores_overwrites_deletes_created_and_collects_system_ops() {
        let dir = tempdir().expect("tempdir");
        let journal = RollbackJournal::new(dir.path().join("Rollbacks"));
        let target_root = dir.path().join("target");
        fs::create_dir_all(&target_root).expect("mkdir target");

        let existing_file = target_root.join("settings.json");
        fs::write(&existing_file, b"original-content").expect("write original");

        let mut session = journal
            .create_session("bkp-1", dir.path())
            .expect("create session");

        journal
            .backup_before_overwrite(
                &mut session,
                "windhawk",
                "Windhawk",
                3,
                true,
                &existing_file,
            )
            .expect("backup before overwrite");
        fs::write(&existing_file, b"restored-content").expect("overwrite");

        let new_dir = target_root.join("new_sub");
        fs::create_dir_all(&new_dir).expect("mkdir new_sub");
        let new_file = new_dir.join("mod.ini");
        fs::write(&new_file, b"new-mod").expect("write new");

        journal.record_created_dir(&mut session, "windhawk", "Windhawk", 3, true, &new_dir);
        journal.record_created_file(&mut session, "windhawk", "Windhawk", 3, true, &new_file);
        journal.record_custom_op(
            &mut session,
            "windhawk",
            "Windhawk",
            3,
            true,
            RollbackOperation::DeleteCreatedService {
                service_name: "WindhawkService".to_string(),
            },
        );
        journal.save_session(&session).expect("save session");

        let report = journal
            .undo_module(&session.session_id, "windhawk")
            .expect("undo module");

        assert!(report.undone_modules.is_empty());
        assert_eq!(
            fs::read_to_string(&existing_file).expect("read restored"),
            "original-content"
        );
        assert!(!new_file.exists());
        assert!(!new_dir.exists());
        assert_eq!(report.pending_system_ops.len(), 1);
        assert!(report.errors.is_empty());

        let reloaded_before = journal
            .load_session(&session.session_id)
            .expect("reload before mark");
        assert!(!reloaded_before.modules[0].undone);

        journal
            .mark_module_undone(&session.session_id, "windhawk")
            .expect("mark module undone");
        let reloaded_after = journal
            .load_session(&session.session_id)
            .expect("reload after mark");
        assert!(reloaded_after.modules[0].undone);
    }

    #[test]
    fn phase2_installed_apps_are_never_removed_by_undo() {
        let dir = tempdir().expect("tempdir");
        let journal = RollbackJournal::new(dir.path().join("Rollbacks"));
        let app_file = dir.path().join("installed_app.exe");
        fs::write(&app_file, b"binary").expect("write app");

        let mut session = journal
            .create_session("bkp-2", dir.path())
            .expect("create session");
        journal.record_created_file(&mut session, "winget_git", "Git", 2, false, &app_file);
        journal.save_session(&session).expect("save session");

        let report = journal
            .undo_phase(&session.session_id, 2)
            .expect("undo phase 2");

        assert!(report.undone_modules.is_empty());
        assert_eq!(report.skipped_phase2_modules, vec!["winget_git"]);
        assert!(app_file.exists());
    }

    #[test]
    fn failed_undo_leaves_module_not_undone_and_allows_retry() {
        let dir = tempdir().expect("tempdir");
        let journal = RollbackJournal::new(dir.path().join("Rollbacks"));
        let target_file = dir.path().join("config.ini");
        fs::write(&target_file, b"original-v1").expect("write original");

        let mut session = journal
            .create_session("bkp-3", dir.path())
            .expect("create session");
        let backup_copy = journal
            .backup_before_overwrite(&mut session, "app", "App", 3, false, &target_file)
            .expect("backup copy");
        fs::write(&target_file, b"restored-v2").expect("overwrite");
        journal.save_session(&session).expect("save");

        let saved_bytes = fs::read(&backup_copy).expect("read backup copy");
        fs::remove_file(&backup_copy).expect("simulate missing original");

        let failed_report = journal
            .undo_module(&session.session_id, "app")
            .expect("undo returns report");
        assert!(!failed_report.errors.is_empty());
        assert!(failed_report.undone_modules.is_empty());

        let reloaded = journal
            .load_session(&session.session_id)
            .expect("reload session");
        assert!(!reloaded.modules[0].undone);

        fs::write(&backup_copy, saved_bytes).expect("restore backup copy");
        let retry_report = journal
            .undo_module(&session.session_id, "app")
            .expect("retry undo");
        assert!(retry_report.errors.is_empty());
        assert_eq!(retry_report.undone_modules, vec!["app"]);
        assert_eq!(
            fs::read_to_string(&target_file).expect("read target"),
            "original-v1"
        );

        let reloaded_after = journal
            .load_session(&session.session_id)
            .expect("reload after retry");
        assert!(reloaded_after.modules[0].undone);
    }

    #[test]
    fn rejects_invalid_session_ids_and_escaped_backup_copy_paths() {
        let dir = tempdir().expect("tempdir");
        let journal = RollbackJournal::new(dir.path().join("Rollbacks"));

        for bad_id in ["", ".", "..", "a/b", "a\\b", "a:b", "sess\0bad"] {
            assert!(
                matches!(
                    journal.load_session(bad_id),
                    Err(RollbackError::SessionNotFound(_))
                ),
                "expected invalid session id rejection for '{bad_id}'"
            );
        }

        let outside = dir.path().join("outside_secret.txt");
        let target = dir.path().join("target.txt");
        fs::write(&outside, b"escaped-content").expect("write outside");
        fs::write(&target, b"current-content").expect("write target");

        let mut session = journal
            .create_session("bkp-sec", dir.path())
            .expect("create session");
        journal.record_custom_op(
            &mut session,
            "mod_escape",
            "Escape",
            3,
            false,
            RollbackOperation::RestoreOverwrittenFile {
                target_path: target.to_string_lossy().into_owned(),
                backup_copy_path: outside.to_string_lossy().into_owned(),
            },
        );
        journal.save_session(&session).expect("save");

        let report = journal
            .undo_module(&session.session_id, "mod_escape")
            .expect("undo returns error report");
        assert!(!report.errors.is_empty());
        assert!(report.undone_modules.is_empty());
        assert_eq!(
            fs::read_to_string(&target).expect("read target"),
            "current-content"
        );
    }

    #[test]
    fn load_sessions_skips_corrupt_rollback_json() {
        let dir = tempdir().expect("tempdir");
        let journal = RollbackJournal::new(dir.path().join("Rollbacks"));

        let valid = journal
            .create_session("bkp-good", dir.path())
            .expect("create valid session");
        let corrupt_dir = journal.session_dir("corrupt-session");
        fs::create_dir_all(&corrupt_dir).expect("mkdir corrupt");
        fs::write(corrupt_dir.join(ROLLBACK_JSON_FILENAME), b"{truncated")
            .expect("write corrupt json");

        let loaded = journal.load_sessions().expect("load sessions");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].session_id, valid.session_id);
    }

    #[test]
    fn delete_ops_reject_relative_traversal_unc_and_ancestor_junctions() {
        let dir = tempdir().expect("tempdir");
        let journal = RollbackJournal::new(dir.path().join("Rollbacks"));
        let mut session = journal
            .create_session("bkp-del-sec", dir.path())
            .expect("create session");

        for bad_file in [
            "relative\\file.txt",
            "C:\\dir\\..\\outside.txt",
            "\\\\server\\share\\file.txt",
        ] {
            journal.record_custom_op(
                &mut session,
                "mod_bad_del",
                "Bad Del",
                3,
                false,
                RollbackOperation::DeleteCreatedFile {
                    path: bad_file.to_string(),
                },
            );
        }
        for bad_dir in [
            "relative\\dir",
            "C:\\dir\\..\\outside_dir",
            "\\\\server\\share\\dir",
        ] {
            journal.record_custom_op(
                &mut session,
                "mod_bad_del",
                "Bad Del",
                3,
                false,
                RollbackOperation::DeleteCreatedDir {
                    path: bad_dir.to_string(),
                },
            );
        }

        #[cfg(windows)]
        let (outside_file, outside_sub) = {
            let root = dir.path().join("root");
            let outside = dir.path().join("outside");
            let outside_sub = outside.join("victim_dir");
            let outside_file = outside.join("victim.txt");
            fs::create_dir_all(&root).expect("mkdir root");
            fs::create_dir_all(&outside_sub).expect("mkdir outside_sub");
            fs::write(&outside_file, b"keep").expect("write victim");
            let junc = root.join("junc_anc");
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
            journal.record_custom_op(
                &mut session,
                "mod_bad_del",
                "Bad Del",
                3,
                false,
                RollbackOperation::DeleteCreatedFile {
                    path: junc.join("victim.txt").to_string_lossy().into_owned(),
                },
            );
            journal.record_custom_op(
                &mut session,
                "mod_bad_del",
                "Bad Del",
                3,
                false,
                RollbackOperation::DeleteCreatedDir {
                    path: junc.join("victim_dir").to_string_lossy().into_owned(),
                },
            );
            (outside_file, outside_sub)
        };

        journal.save_session(&session).expect("save session");
        let report = journal
            .undo_module(&session.session_id, "mod_bad_del")
            .expect("undo bad del");

        assert!(report.undone_modules.is_empty());
        assert!(report.deleted_files.is_empty());
        assert!(report.deleted_dirs.is_empty());
        assert!(report.errors.len() >= 6);

        #[cfg(windows)]
        {
            assert!(outside_file.is_file());
            assert!(outside_sub.is_dir());
        }
    }

    #[cfg(windows)]
    #[test]
    fn undo_deletes_readonly_created_file_and_restores_readonly_target() {
        let dir = tempdir().expect("tempdir");
        let journal = RollbackJournal::new(dir.path().join("Rollbacks"));
        let target_root = dir.path().join("target");
        fs::create_dir_all(&target_root).expect("mkdir target");

        let existing = target_root.join("cfg.ini");
        fs::write(&existing, b"orig").expect("write orig");

        let mut session = journal
            .create_session("bkp-ro-rb", dir.path())
            .expect("create session");
        journal
            .backup_before_overwrite(&mut session, "app", "App", 3, false, &existing)
            .expect("backup before overwrite");
        fs::write(&existing, b"new").expect("write new");

        let created = target_root.join("created_ro.ini");
        fs::write(&created, b"created").expect("write created");
        journal.record_created_file(&mut session, "app", "App", 3, true, &created);

        for p in [&existing, &created] {
            let mut perms = fs::metadata(p).expect("meta").permissions();
            perms.set_readonly(true);
            fs::set_permissions(p, perms).expect("set readonly");
        }
        assert!(session.modules[0].requires_admin);
        journal.save_session(&session).expect("save session");

        let report = journal
            .undo_module(&session.session_id, "app")
            .expect("undo readonly");
        assert!(report.errors.is_empty());
        assert_eq!(report.undone_modules, vec!["app"]);
        assert_eq!(fs::read_to_string(&existing).expect("read"), "orig");
        assert!(!created.exists());
    }

    #[cfg(windows)]
    #[test]
    fn journal_rejects_junction_at_rollbacks_root_and_originals() {
        let dir = tempdir().expect("tempdir");
        let outside = dir.path().join("outside_victim");
        fs::create_dir_all(&outside).expect("mkdir outside");

        let rb_junction = dir.path().join("Rollbacks");
        let mk1 = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &rb_junction.to_string_lossy(),
                &outside.to_string_lossy(),
            ])
            .output()
            .expect("mklink root");
        assert!(mk1.status.success());

        let junc_journal = RollbackJournal::new(&rb_junction);
        assert!(junc_journal.create_session("bkp-junc", dir.path()).is_err());

        let fake_session = RollbackSession {
            session_id: "sess-1".to_string(),
            backup_id: "bkp-junc".to_string(),
            backup_dir: dir.path().to_string_lossy().into_owned(),
            created_at: Utc::now(),
            modules: Vec::new(),
            original_file_attributes: BTreeMap::new(),
        };
        assert!(junc_journal.save_session(&fake_session).is_err());

        let real_root = dir.path().join("RealRollbacks");
        let real_journal = RollbackJournal::new(&real_root);
        let mut session = real_journal
            .create_session("bkp-orig", dir.path())
            .expect("create real session");
        let originals_path = real_journal
            .session_dir(&session.session_id)
            .join(ORIGINALS_DIRNAME);
        fs::remove_dir(&originals_path).expect("remove empty originals");
        let mk2 = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &originals_path.to_string_lossy(),
                &outside.to_string_lossy(),
            ])
            .output()
            .expect("mklink originals");
        assert!(mk2.status.success());

        let target = dir.path().join("src.txt");
        fs::write(&target, b"payload").expect("write target");
        assert!(real_journal
            .backup_before_overwrite(&mut session, "m1", "M1", 3, false, &target)
            .is_err());
        assert_eq!(fs::read_dir(&outside).expect("read outside").count(), 0);
    }

    #[cfg(windows)]
    #[test]
    fn rollback_records_and_restores_original_win32_file_attributes() {
        use crate::path_safety::{get_win32_file_attributes, set_win32_file_attributes};

        const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
        const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
        const FILE_ATTRIBUTE_SYSTEM: u32 = 0x4;

        let dir = tempdir().expect("tempdir");
        let journal = RollbackJournal::new(dir.path().join("Rollbacks"));
        let target = dir.path().join("desktop.ini");
        fs::write(&target, b"[.ShellClassInfo]\n").expect("write target");
        let orig_attrs = FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM;
        set_win32_file_attributes(&target, orig_attrs);

        let mut session = journal
            .create_session("bkp-attrs", dir.path())
            .expect("create session");
        journal
            .backup_before_overwrite(&mut session, "win_shell", "Shell", 3, false, &target)
            .expect("backup_before_overwrite");
        assert!(!session.original_file_attributes.is_empty());

        set_win32_file_attributes(&target, FILE_ATTRIBUTE_READONLY);
        journal.save_session(&session).expect("save session");

        let report = journal
            .undo_module(&session.session_id, "win_shell")
            .expect("undo module");
        assert!(report.errors.is_empty());
        assert_eq!(get_win32_file_attributes(&target), Some(orig_attrs));
    }
}
