use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use reclaim_core::backup::{
    execute_backup, inspect_backup as core_inspect_backup, read_vault_header, unlock_vault_crypto,
    BackupArtifact, BackupError, BackupRequest, CHECKSUMS_ENC_FILENAME, CHECKSUMS_FILENAME,
    VAULT_HEADER_FILENAME,
};
use reclaim_core::checksum::{sha256_bytes, verify_backup_integrity};
use reclaim_core::crypto::{CryptoError, RecoveryKey, VaultCrypto};
use reclaim_core::exclusions::{ExclusionRules, DEFAULT_STEAM_SCREENSHOT_CAP_MB};
use reclaim_core::leveldb::extract_localstorage_leveldb;
use reclaim_core::models::{
    DiscoveredItem, DriveInfo, DryRunAction, DryRunItem, DryRunReport, ItemCategory, Manifest,
    ManifestEntry, OsCompat, OsInfo, PackageEntry, PackageSource, PendingEntry, Recipe,
    RollbackModuleRecord, RollbackOperation, RollbackSession, Sensitivity, SkippedFile,
    SourceTargetMapping, VaultHeader, VerifyReport,
};
use reclaim_core::obs::{
    rewrite_obs_scene_file_safely, scan_obs_scene_assets, DEFAULT_OBS_ASSET_MAX_BYTES,
};
use reclaim_core::path_safety::{
    atomic_write_bytes, is_symlink_or_reparse_dir, parse_safe_relative_components,
    read_bounded_bytes, read_bounded_string, validate_absolute_target_path,
    validate_safe_restore_target, verify_contained_path, verify_existing_file_inside_root,
    ContainedPathError, MAX_METADATA_ARTIFACT_BYTES,
};
use reclaim_core::pending::{PendingApplyFailure, PendingApplyOptions, PendingError, PendingQueue};
use reclaim_core::recipes::{load_builtin_recipes, load_recipes_with_overrides};
use reclaim_core::restore::{
    compute_dry_run, execute_restore as core_execute_restore, PathTokenResolver, RestoreError,
    RestoreResult, RestoreSelection,
};
use reclaim_core::rollback::{normalize_rollback_attr_key, RollbackJournal, UndoReport};
use reclaim_win::{
    admin_rollbacks_root, apply_network_bundle, apply_rollback_system_op_with_session,
    apply_windows_settings_with_options, capture_hardware_and_drivers,
    capture_network_profiles_for_backup, capture_recipe_registry_keys, capture_windows_settings,
    classify_system_disk_for_path, current_user_sid, default_ai_exclude_patterns,
    detect_locking_processes, detect_os_info, detect_windows_license, essential_runtime_packages,
    extract_drive_letter, filter_settings_bundle_by_os_compat, find_running_processes,
    format_comfyui_custom_nodes_txt, install_elevated_packages, install_selected_packages,
    is_admin_protected_path, is_admin_rollback_op, is_cloud_only_file, is_elevated,
    is_elevated_allowed_package_source, is_path_inside_dir, list_physical_drives,
    normalize_windows_absolute_path, preview_scheduled_tasks, run_elevated_worker,
    run_elevated_worker_for_session, run_full_scan, system32_dir, validate_recovery_card_path,
    verify_admin_rollback_dir_protected, write_recovery_card_exclusively, ElevatedAction,
    HardwareSummary, LicenseInfo, LockingProcess, NetworkApplyReport, NetworkBundle,
    PackageRestoreReport, PortableServiceSpec, RecoveryCardPathValidation, RunningProcess,
    ScanConfig, ScanResult, SettingsApplyOptions, SettingsApplyReport, WindowsPathResolver,
    WindowsSettingsBundle,
};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};
use zeroize::{Zeroize, Zeroizing};

const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(60);
const BUILTIN_RECIPE_REG_IDS: &[&str] = &["windhawk", "equalizer-apo", "winrar", "taskbarx"];

#[derive(Default)]
struct AuthorizedPaths {
    backup_dirs: BTreeSet<String>,
    lock_check_roots: BTreeSet<String>,
}

impl AuthorizedPaths {
    fn normalize_key(path: &Path) -> Option<String> {
        let norm = normalize_windows_absolute_path(path).ok()?;
        Some(
            norm.to_string_lossy()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_ascii_lowercase(),
        )
    }

    fn authorize_backup_dir(&mut self, path: &Path) {
        if let Some(key) = Self::normalize_key(path) {
            self.backup_dirs.insert(key);
        }
    }

    fn is_backup_dir_authorized(&self, path: &Path) -> bool {
        let Some(key) = Self::normalize_key(path) else {
            return false;
        };
        self.backup_dirs.contains(&key)
    }

    fn authorize_lock_check_path(&mut self, path: &Path) {
        if let Some(key) = Self::normalize_key(path) {
            self.lock_check_roots.insert(key);
        }
    }

    fn is_lock_check_path_authorized(&self, path: &Path) -> bool {
        let Some(norm) = normalize_windows_absolute_path(path).ok() else {
            return false;
        };
        let Some(key) = Self::normalize_key(&norm) else {
            return false;
        };
        if self.lock_check_roots.contains(&key) {
            return true;
        }
        self.lock_check_roots
            .iter()
            .any(|root| is_path_inside_dir(&norm, Path::new(root)))
    }
}

#[derive(Default)]
pub struct AppState {
    active_cancel: Arc<Mutex<Option<Arc<AtomicBool>>>>,
    last_scan: Mutex<Option<(ScanConfig, ScanResult)>>,
    pending_lock: Arc<Mutex<()>>,
    rollback_lock: Arc<Mutex<()>>,
    authorized_paths: Mutex<AuthorizedPaths>,
}

impl AppState {
    fn acquire_cancel_token(&self) -> Result<(Arc<AtomicBool>, ActiveOperationGuard), String> {
        let mut guard = self
            .active_cancel
            .lock()
            .map_err(|_| ipc_err("state_poisoned", "application state lock poisoned"))?;
        if guard.is_some() {
            return Err(ipc_err(
                "operation_already_running",
                "another backup or restore operation is already in progress",
            ));
        }
        let token = Arc::new(AtomicBool::new(false));
        *guard = Some(Arc::clone(&token));
        let op_guard = ActiveOperationGuard {
            active_cancel: Arc::clone(&self.active_cancel),
        };
        Ok((token, op_guard))
    }

    fn cancel_active(&self) -> bool {
        if let Ok(guard) = self.active_cancel.lock() {
            if let Some(token) = guard.as_ref() {
                token.store(true, Ordering::Relaxed);
                return true;
            }
        }
        false
    }

    fn set_last_scan(&self, config: ScanConfig, scan: ScanResult) {
        if let Ok(mut guard) = self.last_scan.lock() {
            *guard = Some((config, scan));
        }
    }

    fn get_last_scan_for_config(&self, config: &ScanConfig) -> Option<ScanResult> {
        self.last_scan.lock().ok().and_then(|g| {
            g.as_ref()
                .filter(|(cached_cfg, _)| cached_cfg == config)
                .map(|(_, scan)| scan.clone())
        })
    }

    fn authorize_backup_dir(&self, path: &Path) {
        if let Ok(mut guard) = self.authorized_paths.lock() {
            guard.authorize_backup_dir(path);
        }
    }

    fn is_backup_dir_authorized(&self, path: &Path) -> bool {
        self.authorized_paths
            .lock()
            .ok()
            .is_some_and(|g| g.is_backup_dir_authorized(path))
    }

    fn authorize_lock_check_paths<I, P>(&self, paths: I)
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        if let Ok(mut guard) = self.authorized_paths.lock() {
            for p in paths {
                guard.authorize_lock_check_path(p.as_ref());
            }
        }
    }

    fn is_lock_check_path_authorized(&self, path: &Path) -> bool {
        self.authorized_paths
            .lock()
            .ok()
            .is_some_and(|g| g.is_lock_check_path_authorized(path))
    }

    fn pending_lock(&self) -> Arc<Mutex<()>> {
        Arc::clone(&self.pending_lock)
    }

    fn rollback_lock(&self) -> Arc<Mutex<()>> {
        Arc::clone(&self.rollback_lock)
    }
}

#[derive(Debug)]
struct ActiveOperationGuard {
    active_cancel: Arc<Mutex<Option<Arc<AtomicBool>>>>,
}

impl Drop for ActiveOperationGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.active_cancel.lock() {
            *guard = None;
        }
    }
}

fn validate_ipc_local_path(raw: &str, field_name: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ipc_err(
            "invalid_path",
            format!("{field_name} must not be empty"),
        ));
    }
    validate_absolute_target_path(trimmed).map_err(|msg| {
        ipc_err(
            "invalid_path",
            format!("{field_name} is not a safe local path: {msg}"),
        )
    })
}

#[derive(Debug, Serialize)]
struct IpcErrorPayload<'a> {
    code: &'a str,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    admin_items: Option<Vec<String>>,
}

fn ipc_err(code: &str, message: impl Into<String>) -> String {
    let payload = IpcErrorPayload {
        code,
        message: message.into(),
        admin_items: None,
    };
    serde_json::to_string(&payload).unwrap_or_else(|_| {
        r#"{"code":"internal_error","message":"failed to encode error"}"#.into()
    })
}

fn ipc_err_from_backup(err: BackupError) -> String {
    let code = match &err {
        BackupError::KeyRequired => "key_required",
        BackupError::InvalidRecoveryKey => "invalid_recovery_key",
        BackupError::DestinationExists(_) => "destination_exists",
        BackupError::Cancelled => "cancelled",
        BackupError::InvalidVaultHeader(_) => "invalid_vault_header",
        BackupError::Crypto(_) => "crypto_error",
        BackupError::Checksum(_) => "checksum_error",
        BackupError::Io(_) => "io_error",
        BackupError::Json(_) => "json_error",
    };
    ipc_err(code, err.to_string())
}

fn ipc_err_from_restore(err: RestoreError) -> String {
    let code = match &err {
        RestoreError::Cancelled => "cancelled",
        RestoreError::KeyRequired => "key_required",
        RestoreError::Crypto(
            CryptoError::InvalidKeyLength { .. }
            | CryptoError::InvalidKeyChar(_)
            | CryptoError::InvalidKeyPadding
            | CryptoError::InvalidChecksum,
        ) => "invalid_recovery_key",
        _ => "restore_error",
    };
    ipc_err(code, err.to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DetectedBackupSummary {
    pub path: String,
    pub drive_letter: String,
    pub folder_name: String,
    pub encrypted: bool,
    pub created_at: DateTime<Utc>,
    pub source_os_summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemSummary {
    pub os: OsInfo,
    pub license: LicenseInfo,
    pub drives: Vec<DriveInfo>,
    pub hardware_summary: HardwareSummary,
    pub detected_backups: Vec<DetectedBackupSummary>,
    pub is_elevated: bool,
    pub pending_count: usize,
    pub rollback_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgressEvent {
    pub stage: String,
    pub percent: u8,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GeneratedRecoveryKey {
    pub formatted: String,
    pub last_four: String,
}

impl Drop for GeneratedRecoveryKey {
    fn drop(&mut self) {
        self.formatted.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SaveRecoveryCardResponse {
    pub saved_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LockingProcessesReport {
    pub running: Vec<RunningProcess>,
    pub locking: Vec<LockingProcess>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GuiBackupRequest {
    pub destination_root: String,
    pub selected_item_ids: Vec<String>,
    pub selected_package_ids: Vec<String>,
    #[serde(default)]
    pub custom_folders: Vec<String>,
    #[serde(default)]
    pub extra_env_roots: Vec<String>,
    #[serde(default)]
    pub include_essential_runtimes: bool,
    #[serde(default)]
    pub steam_screenshot_cap_mb: Option<u64>,
    #[serde(default)]
    pub user_note: Option<String>,
    #[serde(default)]
    pub encrypt: bool,
    #[serde(default)]
    pub recovery_key: Option<String>,
    #[serde(default)]
    pub copy_self: bool,
    #[serde(default)]
    pub verify: bool,
    #[serde(default)]
    pub allow_system_disk: bool,
}

impl Drop for GuiBackupRequest {
    fn drop(&mut self) {
        if let Some(ref mut key) = self.recovery_key {
            key.zeroize();
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupProgressEvent {
    pub stage: String,
    pub current_item: String,
    pub current_path: String,
    pub files_processed: u64,
    pub total_files_estimated: u64,
    pub bytes_processed: u64,
    pub total_bytes_estimated: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiBackupResponse {
    pub backup_dir: String,
    pub backup_id: String,
    pub encrypted: bool,
    pub total_files: u64,
    pub total_bytes: u64,
    pub skipped_files: Vec<SkippedFile>,
    pub key_last_four: Option<String>,
    pub verify_report: Option<VerifyReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MismatchedItemInfo {
    pub item_id: String,
    pub item_name: String,
    pub os_compat: OsCompat,
    pub category: ItemCategory,
    pub restore_phase: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuiStartupEntryPreview {
    pub name: String,
    pub command: String,
    pub scope: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuiScheduledTaskPreview {
    pub task_path: String,
    pub command: String,
    pub arguments: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuiPortableServicePreview {
    pub service_name: String,
    pub display_name: String,
    pub binary_path: String,
    pub start_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiBackupInspection {
    pub backup_dir: String,
    pub locked: bool,
    pub header: VaultHeader,
    pub manifest: Option<Manifest>,
    pub current_os: OsInfo,
    pub cross_os: bool,
    pub compatible_count: usize,
    pub mismatched_items: Vec<MismatchedItemInfo>,
    pub has_startup_entries: bool,
    pub has_scheduled_tasks: bool,
    pub has_portable_services: bool,
    pub startup_entry_previews: Vec<GuiStartupEntryPreview>,
    pub scheduled_task_previews: Vec<GuiScheduledTaskPreview>,
    pub portable_service_previews: Vec<GuiPortableServicePreview>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuiDryRunReport {
    pub report: DryRunReport,
    pub selected_package_count: usize,
    pub admin_package_count: usize,
    pub include_runtimes: bool,
    pub requires_elevation: bool,
    pub admin_items: Vec<String>,
    pub current_os: OsInfo,
    pub source_os: OsInfo,
    pub cross_os: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GuiRestoreRequest {
    pub backup_dir: String,
    #[serde(default)]
    pub recovery_key: Option<String>,
    pub selected_item_ids: Vec<String>,
    pub selected_package_ids: Vec<String>,
    #[serde(default)]
    pub include_runtimes: bool,
    #[serde(default)]
    pub allow_os_mismatch: bool,
    #[serde(default)]
    pub skip_admin: bool,
    #[serde(default)]
    pub remaps: BTreeMap<String, String>,
    #[serde(default)]
    pub allow_startup_entries: bool,
    #[serde(default)]
    pub allow_scheduled_tasks: bool,
    #[serde(default)]
    pub allow_portable_services: bool,
    #[serde(default)]
    pub allow_auto_start_services: bool,
    #[serde(default)]
    pub allowed_os_mismatch_item_ids: Vec<String>,
}

impl Drop for GuiRestoreRequest {
    fn drop(&mut self) {
        if let Some(ref mut key) = self.recovery_key {
            key.zeroize();
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreProgressEvent {
    pub stage: String,
    pub phase: u8,
    pub current_item: String,
    pub current_target: String,
    pub files_processed: u64,
    pub total_files: u64,
    pub bytes_processed: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiRestoreResponse {
    pub result: RestoreResult,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub package_report: Option<PackageRestoreReport>,
    pub elevated_applied: bool,
    pub elevated_warnings: Vec<String>,
    pub skipped_admin_items: Vec<String>,
    pub pending_count_added: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingApplySummary {
    pub applied_ids: Vec<String>,
    pub skipped_not_ready: usize,
    pub failed: Vec<PendingApplyFailure>,
    pub remaining_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ChromiumExtensionRecord {
    browser_id: String,
    browser_name: String,
    profile: String,
    id: String,
    name: Option<String>,
    version: Option<String>,
    enabled: bool,
    unpacked: bool,
    unpacked_path: Option<String>,
    store_url: Option<String>,
}

fn reclaim_local_data_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(|p| PathBuf::from(p).join("Reclaim"))
        .unwrap_or_else(|| std::env::temp_dir().join("Reclaim"))
}

fn pending_queue_path() -> PathBuf {
    reclaim_local_data_dir().join("pending_restores.json")
}

fn rollback_root_dir() -> PathBuf {
    reclaim_local_data_dir().join("Rollbacks")
}

fn normalize_absolute_path(path: &Path) -> Result<PathBuf, String> {
    normalize_windows_absolute_path(path).map_err(|msg| ipc_err("invalid_path", msg))
}

pub fn validate_recovery_card_path_with_drives(
    card_path: &str,
    backup_dest: &str,
    drives: &[DriveInfo],
    system_drive_fallback: &str,
) -> RecoveryCardPathValidation {
    validate_recovery_card_path(card_path, backup_dest, drives, system_drive_fallback)
}

pub fn generate_recovery_key_pair() -> GeneratedRecoveryKey {
    let key = RecoveryKey::generate();
    let formatted = Zeroizing::new(key.formatted());
    GeneratedRecoveryKey {
        formatted: formatted.as_str().to_string(),
        last_four: key.last_four(),
    }
}

fn save_recovery_card_with_drives(
    card_path: &str,
    backup_dest: &str,
    recovery_key: &str,
    allow_system_disk: bool,
    drives: &[DriveInfo],
    system_drive_fallback: &str,
) -> Result<SaveRecoveryCardResponse, String> {
    let key_buf = Zeroizing::new(recovery_key.trim().to_string());
    let parsed_key =
        RecoveryKey::parse(&key_buf).map_err(|e| ipc_err("invalid_recovery_key", e.to_string()))?;

    let validation =
        validate_recovery_card_path(card_path, backup_dest, drives, system_drive_fallback);

    if !validation.safe {
        match validation.reason.as_deref() {
            Some("system_drive") | Some("same_physical_disk_as_system") if allow_system_disk => {}
            Some(reason) => {
                return Err(ipc_err(
                    reason,
                    format!("recovery key card path rejected: {reason}"),
                ));
            }
            None => {
                return Err(ipc_err("invalid_path", "recovery key card path rejected"));
            }
        }
    }

    let saved =
        write_recovery_card_exclusively(Path::new(card_path.trim()), backup_dest, &parsed_key)
            .map_err(|e| ipc_err("card_create_failed", e))?;

    Ok(SaveRecoveryCardResponse {
        saved_path: saved.to_string_lossy().into_owned(),
    })
}

fn detect_backups_on_drives(drives: &[DriveInfo]) -> Vec<DetectedBackupSummary> {
    let mut seen = BTreeSet::new();
    let mut found = Vec::new();

    let mut try_dir = |dir: &Path, drive_letter: String| {
        if !dir.join(VAULT_HEADER_FILENAME).is_file() {
            return;
        }
        let Ok(header) = read_vault_header(dir) else {
            return;
        };
        let norm = normalize_windows_absolute_path(dir).unwrap_or_else(|_| dir.to_path_buf());
        let key = norm.to_string_lossy().to_ascii_lowercase();
        if !seen.insert(key) {
            return;
        }
        let folder_name = norm
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| norm.to_string_lossy().into_owned());
        found.push(DetectedBackupSummary {
            path: norm.to_string_lossy().into_owned(),
            drive_letter,
            folder_name,
            encrypted: header.encrypted,
            created_at: header.created_at,
            source_os_summary: header.source_os_summary,
        });
    };

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let dl = extract_drive_letter(dir).unwrap_or_default();
            try_dir(dir, dl);
        }
    }

    for drive in drives {
        let root = PathBuf::from(format!("{}\\", drive.drive_letter));
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                try_dir(&path, drive.drive_letter.clone());
            }
        }
    }

    found.sort_by_key(|b| std::cmp::Reverse(b.created_at));
    found
}

fn find_companion_cli_exe_in(base_dir: &Path) -> Option<PathBuf> {
    let candidates = [
        base_dir.join("reclaim-cli.exe"),
        base_dir.join("binaries").join("reclaim-cli.exe"),
        base_dir
            .join("binaries")
            .join("reclaim-cli-x86_64-pc-windows-msvc.exe"),
        base_dir.join("resources").join("reclaim-cli.exe"),
        base_dir.join("reclaim-cli-x86_64-pc-windows-msvc.exe"),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

fn find_companion_cli_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    find_companion_cli_exe_in(dir)
}

fn find_extra_recipes_dir_in(base_dir: &Path) -> Option<PathBuf> {
    let candidate = base_dir.join("recipes");
    if candidate.is_dir() {
        Some(candidate)
    } else {
        None
    }
}

fn find_extra_recipes_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    find_extra_recipes_dir_in(dir)
}

fn collect_copy_self_binaries() -> Vec<PathBuf> {
    let mut binaries = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push_unique = |path: PathBuf| {
        if path.is_file() {
            let key = normalize_windows_absolute_path(&path)
                .unwrap_or_else(|_| path.clone())
                .to_string_lossy()
                .to_ascii_lowercase();
            if seen.insert(key) {
                binaries.push(path);
            }
        }
    };

    if let Some(cli) = find_companion_cli_exe() {
        push_unique(cli);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let gui = dir.join("reclaim.exe");
            if gui.is_file() {
                push_unique(gui);
            }
        }
        push_unique(exe);
    }
    binaries
}

fn estimate_path_stats(path: &Path, rules: &ExclusionRules) -> (u64, u64) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return (0, 0);
    };
    if is_symlink_or_reparse_dir(&meta) {
        return (0, 0);
    }
    if meta.is_file() {
        return (1, meta.len());
    }
    if !meta.is_dir() {
        return (0, 0);
    }

    let mut stack = vec![path.to_path_buf()];
    let mut files = 0u64;
    let mut bytes = 0u64;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if is_symlink_or_reparse_dir(&m) {
                continue;
            }
            let rel = p.strip_prefix(path).unwrap_or(&p);
            if m.is_dir() {
                if !rules.should_exclude(rel, true, 0) {
                    stack.push(p);
                }
            } else if m.is_file() && !rules.should_exclude(rel, false, m.len()) {
                files += 1;
                bytes = bytes.saturating_add(m.len());
            }
        }
    }
    (files, bytes)
}

fn build_custom_folder_items(
    custom_folders: &[String],
    rules: &ExclusionRules,
) -> Vec<DiscoveredItem> {
    let mut items = Vec::new();
    for (idx, raw) in custom_folders.iter().enumerate() {
        let path = PathBuf::from(raw);
        if !path.exists() {
            continue;
        }
        let (file_count, size_bytes) = estimate_path_stats(&path, rules);
        items.push(DiscoveredItem {
            id: format!("custom_folder_{idx}"),
            name: format!("Custom Folder: {raw}"),
            category: ItemCategory::PersonalCloud,
            source_paths: vec![raw.clone()],
            restore_target: raw.clone(),
            source_mappings: vec![SourceTargetMapping {
                source_path: raw.clone(),
                restore_target: raw.clone(),
            }],
            size_bytes,
            file_count,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            selected_by_default: true,
            process_names: Vec::new(),
            registry_keys: Vec::new(),
            notes: None,
            restore_phase: 6,
        });
    }
    items
}

fn resolve_backup_recovery_key(
    encrypt: bool,
    recovery_key: Option<&Zeroizing<String>>,
) -> Result<Option<RecoveryKey>, String> {
    if !encrypt {
        return Ok(None);
    }
    let Some(trimmed) = recovery_key
        .map(|k| k.as_str().trim())
        .filter(|s| !s.is_empty())
    else {
        return Err(ipc_err(
            "key_required",
            "recovery_key must be provided when encrypt is true",
        ));
    };
    RecoveryKey::parse(trimmed)
        .map(Some)
        .map_err(|e| ipc_err("invalid_recovery_key", e.to_string()))
}

fn ensure_no_encryption_downgrade(
    header: &VaultHeader,
    key_opt: Option<&Zeroizing<String>>,
) -> Result<(), String> {
    let has_key = key_opt
        .map(|k| !k.as_str().trim().is_empty())
        .unwrap_or(false);
    if !header.encrypted && has_key {
        return Err(ipc_err(
            "encryption_downgrade",
            "recovery key was provided for a backup reporting encrypted=false",
        ));
    }
    Ok(())
}

fn parse_optional_recovery_key(
    raw: Option<&Zeroizing<String>>,
) -> Result<Option<RecoveryKey>, String> {
    let Some(text) = raw.map(|s| s.as_str().trim()).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    RecoveryKey::parse(text)
        .map(Some)
        .map_err(|e| ipc_err("invalid_recovery_key", e.to_string()))
}

fn unlock_crypto_if_encrypted(
    header: &VaultHeader,
    key: Option<&RecoveryKey>,
) -> Result<Option<VaultCrypto>, String> {
    if !header.encrypted {
        if key.is_some() {
            return Err(ipc_err(
                "encryption_downgrade",
                "recovery key was provided for a backup reporting encrypted=false",
            ));
        }
        return Ok(None);
    }
    let k = key.ok_or_else(|| {
        ipc_err(
            "key_required",
            "recovery key required to unlock encrypted backup",
        )
    })?;
    let crypto = unlock_vault_crypto(header, k).map_err(ipc_err_from_backup)?;
    Ok(Some(crypto))
}

fn is_windows_settings_bundle_empty(bundle: &WindowsSettingsBundle) -> bool {
    bundle.registry_values.is_empty()
        && bundle.displays.is_empty()
        && bundle.hosts_content.is_none()
        && bundle.env_vars.is_empty()
        && bundle.startup_entries.is_empty()
        && bundle.portable_services.is_empty()
        && bundle.scheduled_tasks.is_empty()
        && bundle.icc_profiles.is_empty()
}

fn filter_windows_settings_bundle_with_recipes(
    mut bundle: WindowsSettingsBundle,
    selected_ids: &BTreeSet<&str>,
    recipe_reg_ids: &BTreeSet<String>,
) -> Option<WindowsSettingsBundle> {
    let has_common = selected_ids.contains("windows_settings_common");
    let has_win10 = selected_ids.contains("windows_settings_win10");
    let has_win11 = selected_ids.contains("windows_settings_win11");
    let has_hosts = selected_ids.contains("windows_hosts");
    let has_tasks = selected_ids.contains("windows_scheduled_tasks");
    let has_icc = selected_ids.contains("windows_icc_profiles");
    let has_portable = selected_ids
        .iter()
        .any(|id| id.starts_with("portable_service_"));
    let has_selected_recipe_reg = recipe_reg_ids
        .iter()
        .any(|rid| selected_ids.contains(rid.as_str()));

    if !(has_common
        || has_win10
        || has_win11
        || has_hosts
        || has_tasks
        || has_icc
        || has_portable
        || has_selected_recipe_reg)
    {
        return None;
    }

    bundle.registry_values.retain(|v| {
        if recipe_reg_ids.contains(&v.module_id) {
            selected_ids.contains(v.module_id.as_str())
        } else {
            match v.os_compat {
                OsCompat::Common => has_common,
                OsCompat::Win10Only => has_win10,
                OsCompat::Win11Only => has_win11,
            }
        }
    });
    if !has_common {
        bundle.displays.clear();
        bundle.env_vars.clear();
        bundle.startup_entries.clear();
    }
    if !has_hosts {
        bundle.hosts_content = None;
    }
    if has_portable {
        bundle.portable_services.retain(|svc| {
            let item_id = format!("portable_service_{}", svc.service_name.to_ascii_lowercase());
            selected_ids.contains(item_id.as_str())
        });
    } else {
        bundle.portable_services.clear();
    }
    if !has_tasks {
        bundle.scheduled_tasks.clear();
    }
    if !has_icc {
        bundle.icc_profiles.clear();
    }

    if is_windows_settings_bundle_empty(&bundle) {
        None
    } else {
        Some(bundle)
    }
}

#[cfg(test)]
fn filter_windows_settings_bundle(
    bundle: WindowsSettingsBundle,
    selected_ids: &BTreeSet<&str>,
) -> Option<WindowsSettingsBundle> {
    let recipe_reg_ids: BTreeSet<String> = BUILTIN_RECIPE_REG_IDS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    filter_windows_settings_bundle_with_recipes(bundle, selected_ids, &recipe_reg_ids)
}

fn bundle_effective_os_compat(bundle: &WindowsSettingsBundle) -> OsCompat {
    let has_common_non_reg = !bundle.displays.is_empty()
        || bundle.hosts_content.is_some()
        || !bundle.env_vars.is_empty()
        || !bundle.startup_entries.is_empty()
        || !bundle.portable_services.is_empty()
        || !bundle.scheduled_tasks.is_empty()
        || !bundle.icc_profiles.is_empty();
    if has_common_non_reg || bundle.registry_values.is_empty() {
        return OsCompat::Common;
    }
    let all_win10 = bundle
        .registry_values
        .iter()
        .all(|v| v.os_compat == OsCompat::Win10Only);
    if all_win10 {
        return OsCompat::Win10Only;
    }
    let all_win11 = bundle
        .registry_values
        .iter()
        .all(|v| v.os_compat == OsCompat::Win11Only);
    if all_win11 {
        return OsCompat::Win11Only;
    }
    OsCompat::Common
}

fn normalize_os_mismatch_item_ids(ids: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push_unique = |s: String| {
        let lower = s.to_ascii_lowercase();
        if !lower.is_empty() && seen.insert(lower) {
            out.push(s);
        }
    };
    for raw in ids {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        push_unique(trimmed.to_string());
        if let Some(stripped) = trimmed.strip_prefix("windows_settings_") {
            if !matches!(
                trimmed.to_ascii_lowercase().as_str(),
                "windows_settings_bundle" | "windows_settings_win10" | "windows_settings_win11"
            ) && !stripped.is_empty()
            {
                push_unique(stripped.to_string());
            }
        }
    }
    out
}

fn is_os_mismatch_allowed_for_entry(
    item_id: &str,
    os_compat: OsCompat,
    allow_os_mismatch: bool,
    allowed_os_mismatch_item_ids: &[String],
) -> bool {
    if allow_os_mismatch {
        return true;
    }
    if allowed_os_mismatch_item_ids.is_empty() {
        return false;
    }
    let compat_bucket = match os_compat {
        OsCompat::Win10Only => Some("windows_settings_win10"),
        OsCompat::Win11Only => Some("windows_settings_win11"),
        OsCompat::Common => None,
    };
    allowed_os_mismatch_item_ids.iter().any(|id| {
        id.eq_ignore_ascii_case(item_id)
            || compat_bucket.is_some_and(|b| id.eq_ignore_ascii_case(b))
    })
}

fn build_settings_apply_options(
    allow_os_mismatch: bool,
    skip_admin: bool,
    allow_startup_entries: bool,
    allow_scheduled_tasks: bool,
    allow_portable_services: bool,
    allow_auto_start_services: bool,
    allowed_os_mismatch_item_ids: &[String],
) -> SettingsApplyOptions {
    SettingsApplyOptions {
        allow_os_mismatch,
        skip_admin,
        allow_startup_entries,
        allow_portable_services,
        allow_auto_start_services: allow_portable_services && allow_auto_start_services,
        allow_scheduled_tasks,
        allow_hosts: None,
        allow_os_mismatch_item_ids: normalize_os_mismatch_item_ids(allowed_os_mismatch_item_ids),
    }
}

fn windows_settings_bundle_requires_admin_with_options(
    bundle: &WindowsSettingsBundle,
    options: &SettingsApplyOptions,
    current_os: &OsInfo,
) -> bool {
    let hosts_admin = bundle.hosts_content.is_some() && options.allow_hosts != Some(false);
    let services_admin = options.allow_portable_services && !bundle.portable_services.is_empty();
    let tasks_admin = options.allow_scheduled_tasks && !bundle.scheduled_tasks.is_empty();
    let reg_admin = bundle.registry_values.iter().any(|v| {
        let is_admin = v.requires_admin
            || v.hive.eq_ignore_ascii_case("HKLM")
            || v.hive.eq_ignore_ascii_case("HKEY_LOCAL_MACHINE");
        let os_ok = v.os_compat.is_compatible_with(current_os)
            || options.allows_os_mismatch_for(&v.module_id, v.os_compat);
        is_admin && os_ok
    });
    let env_admin = bundle
        .env_vars
        .iter()
        .any(|e| e.requires_admin || e.scope.eq_ignore_ascii_case("machine"));
    let startup_admin =
        options.allow_startup_entries && bundle.startup_entries.iter().any(|s| s.requires_admin);
    hosts_admin || services_admin || tasks_admin || reg_admin || env_admin || startup_admin
}

fn windows_settings_bundle_requires_admin(bundle: &WindowsSettingsBundle) -> bool {
    bundle.hosts_content.is_some()
        || !bundle.portable_services.is_empty()
        || !bundle.scheduled_tasks.is_empty()
        || bundle.registry_values.iter().any(|v| {
            v.requires_admin
                || v.hive.eq_ignore_ascii_case("HKLM")
                || v.hive.eq_ignore_ascii_case("HKEY_LOCAL_MACHINE")
        })
        || bundle
            .env_vars
            .iter()
            .any(|e| e.requires_admin || e.scope.eq_ignore_ascii_case("machine"))
        || bundle.startup_entries.iter().any(|s| s.requires_admin)
}

fn sanitize_slug(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "default".to_string()
    } else {
        trimmed.to_string()
    }
}

fn unique_profile_slug(input: &str) -> String {
    let base = sanitize_slug(input);
    let digest = sha256_bytes(input.as_bytes());
    let suffix = &digest[..8];
    format!("{base}_{suffix}")
}

fn load_recipes_resilient(extra_recipes_dir: Option<&Path>) -> Vec<Recipe> {
    match load_recipes_with_overrides(extra_recipes_dir) {
        Ok(recipes) => recipes,
        Err(err) => {
            eprintln!(
                "Warning: failed to load recipe overrides ({err}); falling back to built-in recipes."
            );
            load_builtin_recipes()
        }
    }
}

fn is_chromium_store_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

fn parse_chromium_extensions_from_preferences(
    prefs_path: &Path,
    browser_id: &str,
    browser_name: &str,
    profile_name: &str,
) -> Vec<ChromiumExtensionRecord> {
    let mut records = Vec::new();
    let mut seen_ids = BTreeSet::new();

    let mut candidate_files = vec![prefs_path.to_path_buf()];
    if let Some(parent) = prefs_path.parent() {
        let secure_prefs = parent.join("Secure Preferences");
        if secure_prefs.is_file() {
            candidate_files.push(secure_prefs);
        }
    }

    for file_path in candidate_files {
        let Ok(raw) = read_bounded_string(&file_path, MAX_METADATA_ARTIFACT_BYTES) else {
            continue;
        };
        let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };
        let Some(settings) = json
            .get("extensions")
            .and_then(|e| e.get("settings"))
            .and_then(|s| s.as_object())
        else {
            continue;
        };

        for (ext_id, val) in settings {
            if !seen_ids.insert(ext_id.clone()) {
                continue;
            }
            let location = val.get("location").and_then(|l| l.as_u64());
            if matches!(location, Some(5) | Some(10)) {
                continue;
            }
            let manifest = val.get("manifest");
            let name = manifest
                .and_then(|m| m.get("name"))
                .and_then(|v| v.as_str())
                .map(String::from);
            let version = manifest
                .and_then(|m| m.get("version"))
                .and_then(|v| v.as_str())
                .map(String::from);
            let enabled = val.get("state").and_then(|s| s.as_u64()).unwrap_or(1) != 0;
            let unpacked = location == Some(4);
            let unpacked_path = if unpacked {
                val.get("path").and_then(|p| p.as_str()).map(String::from)
            } else {
                None
            };
            let store_url = if !unpacked && is_chromium_store_id(ext_id) {
                Some(format!("https://chromewebstore.google.com/detail/{ext_id}"))
            } else {
                None
            };

            records.push(ChromiumExtensionRecord {
                browser_id: browser_id.to_string(),
                browser_name: browser_name.to_string(),
                profile: profile_name.to_string(),
                id: ext_id.clone(),
                name,
                version,
                enabled,
                unpacked,
                unpacked_path,
                store_url,
            });
        }
    }

    records
}

fn collect_chromium_artifacts(
    selected_items: &[DiscoveredItem],
    extra_artifacts: &mut Vec<BackupArtifact>,
    manual_checklist: &mut Vec<String>,
) {
    let mut all_extensions = Vec::new();
    let mut seen_leveldb = BTreeSet::new();
    let mut seen_prefs = BTreeSet::new();

    for item in selected_items {
        if item.category != ItemCategory::Browsers {
            continue;
        }
        let paths: Vec<&str> = if !item.source_mappings.is_empty() {
            item.source_mappings
                .iter()
                .map(|m| m.source_path.as_str())
                .collect()
        } else {
            item.source_paths.iter().map(String::as_str).collect()
        };

        for raw_src in paths {
            let norm_lower = raw_src.replace('\\', "/").to_ascii_lowercase();
            let src_path = Path::new(raw_src);

            if norm_lower.ends_with("/local storage/leveldb") && src_path.is_dir() {
                if !seen_leveldb.insert(norm_lower.clone()) {
                    continue;
                }
                if let Ok(origins) = extract_localstorage_leveldb(src_path) {
                    if !origins.is_empty() {
                        let profile_name = src_path
                            .parent()
                            .and_then(Path::parent)
                            .and_then(Path::file_name)
                            .and_then(|n| n.to_str())
                            .unwrap_or("Default")
                            .to_string();
                        let browser_slug = sanitize_slug(&item.id);
                        let profile_slug = unique_profile_slug(&profile_name);
                        let payload_val = serde_json::json!({
                            "browser_id": item.id,
                            "browser_name": item.name,
                            "profile": profile_name,
                            "source_dir": raw_src,
                            "origins": origins,
                        });
                        if let Ok(bytes) = serde_json::to_vec_pretty(&payload_val) {
                            extra_artifacts.push(BackupArtifact {
                                item_id: item.id.clone(),
                                item_name: format!("{} LocalStorage ({})", item.name, profile_name),
                                category: ItemCategory::Browsers,
                                relative_payload_path: format!(
                                    "payload/04_browsers/{browser_slug}/{profile_slug}/localstorage_export.json"
                                ),
                                restore_target: format!(
                                    "{{LOCALAPPDATA}}\\Reclaim\\RestoredMetadata\\browsers\\{browser_slug}\\{profile_slug}\\localstorage_export.json"
                                ),
                                bytes,
                                os_compat: OsCompat::Common,
                                sensitivity: Sensitivity::Normal,
                                requires_admin: false,
                                restore_phase: 5,
                            });
                        }
                    }
                }
            } else if norm_lower.ends_with("/preferences") && src_path.is_file() {
                if !seen_prefs.insert(norm_lower.clone()) {
                    continue;
                }
                let profile_name = src_path
                    .parent()
                    .and_then(Path::file_name)
                    .and_then(|n| n.to_str())
                    .unwrap_or("Default");
                let mut exts = parse_chromium_extensions_from_preferences(
                    src_path,
                    &item.id,
                    &item.name,
                    profile_name,
                );
                all_extensions.append(&mut exts);
            }
        }
    }

    if !all_extensions.is_empty() {
        let unpacked_count = all_extensions.iter().filter(|e| e.unpacked).count();
        if unpacked_count > 0 {
            manual_checklist.push(format!(
                "Reload {unpacked_count} unpacked Chromium extension(s) listed in extensions_inventory.json via chrome://extensions (Developer Mode)."
            ));
        }
        if let Ok(bytes) = serde_json::to_vec_pretty(&all_extensions) {
            extra_artifacts.push(BackupArtifact {
                item_id: "browser_extensions_inventory".to_string(),
                item_name: "Chromium Extensions Inventory".to_string(),
                category: ItemCategory::Browsers,
                relative_payload_path: "payload/04_browsers/extensions_inventory.json".to_string(),
                restore_target:
                    "{LOCALAPPDATA}\\Reclaim\\RestoredMetadata\\extensions_inventory.json"
                        .to_string(),
                bytes,
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                restore_phase: 5,
            });
        }
    }
}

fn normalize_source_key(raw: &str) -> String {
    raw.trim()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn select_backup_items(
    scan_items: Vec<DiscoveredItem>,
    selected_item_ids: &[String],
    custom_folders: &[String],
    rules: &ExclusionRules,
) -> Vec<DiscoveredItem> {
    let selected_id_set: BTreeSet<&str> = selected_item_ids.iter().map(String::as_str).collect();
    let scanned_custom_sources: BTreeSet<String> = scan_items
        .iter()
        .filter(|i| i.id.starts_with("custom_folder_"))
        .flat_map(|i| i.source_paths.iter().map(|s| normalize_source_key(s)))
        .collect();
    let scanned_custom_ids: BTreeSet<String> = scan_items
        .iter()
        .filter(|i| i.id.starts_with("custom_folder_"))
        .map(|i| i.id.clone())
        .collect();

    let mut selected_items: Vec<DiscoveredItem> = scan_items
        .into_iter()
        .filter(|i| selected_id_set.contains(i.id.as_str()))
        .collect();

    let existing_sources: BTreeSet<String> = selected_items
        .iter()
        .flat_map(|i| i.source_paths.iter().map(|s| normalize_source_key(s)))
        .collect();

    for custom in build_custom_folder_items(custom_folders, rules) {
        let was_scanned = scanned_custom_ids.contains(&custom.id)
            || (!custom.source_paths.is_empty()
                && custom
                    .source_paths
                    .iter()
                    .all(|s| scanned_custom_sources.contains(&normalize_source_key(s))));
        if was_scanned {
            continue;
        }
        let already = custom
            .source_paths
            .iter()
            .all(|s| existing_sources.contains(&normalize_source_key(s)));
        if !already {
            selected_items.push(custom);
        }
    }

    selected_items
}

fn package_source_key(source: PackageSource) -> &'static str {
    match source {
        PackageSource::Winget => "winget",
        PackageSource::Scoop => "scoop",
        PackageSource::Chocolatey => "chocolatey",
        PackageSource::StoreAppx => "store_appx",
        PackageSource::UninstallRegistry => "uninstall_registry",
        PackageSource::NpmGlobal => "npm_global",
        PackageSource::Pip => "pip",
        PackageSource::Cargo => "cargo",
        PackageSource::GhExtension => "gh_extension",
        PackageSource::VscodeExtension => "vscode_extension",
        PackageSource::CursorExtension => "cursor_extension",
        PackageSource::EssentialRuntime => "essential_runtime",
    }
}

fn package_matches_selection(pkg: &PackageEntry, selected: &BTreeSet<&str>) -> bool {
    let composite = format!("{}:{}", package_source_key(pkg.source), pkg.id);
    selected.contains(composite.as_str()) || selected.contains(pkg.id.as_str())
}

fn tokenize_external_asset_path(raw: &str, resolver: &dyn PathTokenResolver) -> String {
    let norm = raw.replace('/', "\\");
    let norm_lower = norm.to_ascii_lowercase();
    let mut best: Option<(usize, String)> = None;

    for token in [
        "DOCUMENTS",
        "PICTURES",
        "VIDEOS",
        "MUSIC",
        "DESKTOP",
        "DOWNLOADS",
        "APPDATA",
        "LOCALAPPDATA",
        "USERPROFILE",
    ] {
        let Some(base) = resolver.resolve_token(token) else {
            continue;
        };
        let base_str = base
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_string();
        if base_str.is_empty() {
            continue;
        }
        let prefix_lower = format!("{}\\", base_str.to_ascii_lowercase());
        if norm_lower.starts_with(&prefix_lower) {
            let suffix = &norm[base_str.len() + 1..];
            let cand = format!("{{{token}}}\\{suffix}");
            if best.as_ref().is_none_or(|(len, _)| base_str.len() > *len) {
                best = Some((base_str.len(), cand));
            }
        }
    }

    best.map(|(_, s)| s).unwrap_or(norm)
}

fn collect_obs_scene_assets(
    selected_items: &mut [DiscoveredItem],
    extra_artifacts: &mut Vec<BackupArtifact>,
) {
    let resolver = WindowsPathResolver::detect();
    for item in selected_items.iter_mut() {
        if item.id != "obs-studio" {
            continue;
        }
        let dir_candidates: Vec<String> = item
            .source_paths
            .iter()
            .filter(|p| Path::new(p).is_dir())
            .cloned()
            .collect();

        let mut existing_sources: BTreeSet<String> = item
            .source_paths
            .iter()
            .map(|p| p.to_ascii_lowercase())
            .collect();

        if item.source_mappings.is_empty() && !item.source_paths.is_empty() {
            for src in &item.source_paths {
                item.source_mappings.push(SourceTargetMapping {
                    source_path: src.clone(),
                    restore_target: item.restore_target.clone(),
                });
            }
        }

        let mut existing_targets: BTreeSet<String> = item
            .source_mappings
            .iter()
            .map(|m| normalize_source_key(&m.restore_target))
            .collect();

        let mut all_scans = Vec::new();
        for dir_str in &dir_candidates {
            let dir_path = Path::new(dir_str);
            let Ok(obs_scan) = scan_obs_scene_assets(dir_path, DEFAULT_OBS_ASSET_MAX_BYTES) else {
                continue;
            };
            if obs_scan.assets.is_empty()
                && obs_scan.skipped_over_cap.is_empty()
                && obs_scan.missing_references.is_empty()
            {
                continue;
            }

            let norm_obs_dir = normalize_windows_absolute_path(dir_path)
                .unwrap_or_else(|_| dir_path.to_path_buf());
            for asset in &obs_scan.assets {
                let asset_path = Path::new(&asset.original_path);
                if !asset_path.is_file() || is_cloud_only_file(asset_path) {
                    continue;
                }
                let norm_asset = normalize_windows_absolute_path(asset_path)
                    .unwrap_or_else(|_| asset_path.to_path_buf());
                if is_path_inside_dir(&norm_asset, &norm_obs_dir) {
                    continue;
                }
                let key = asset.original_path.to_ascii_lowercase();
                let tokenized = tokenize_external_asset_path(&asset.original_path, &resolver);
                let target_key = normalize_source_key(&tokenized);
                if existing_sources.insert(key) && existing_targets.insert(target_key) {
                    item.source_paths.push(asset.original_path.clone());
                    item.source_mappings.push(SourceTargetMapping {
                        source_path: asset.original_path.clone(),
                        restore_target: tokenized,
                    });
                    item.file_count = item.file_count.saturating_add(1);
                    item.size_bytes = item.size_bytes.saturating_add(asset.size_bytes);
                }
            }

            all_scans.push(obs_scan);
        }

        if !all_scans.is_empty() {
            if let Ok(bytes) = serde_json::to_vec_pretty(&all_scans) {
                extra_artifacts.push(BackupArtifact {
                    item_id: "obs-studio".to_string(),
                    item_name: "OBS Studio Scene Assets".to_string(),
                    category: ItemCategory::AppSettingsMods,
                    relative_payload_path:
                        "payload/03_appdata_roaming/obs-studio/obs_scene_assets.json".to_string(),
                    restore_target:
                        "{LOCALAPPDATA}\\Reclaim\\RestoredMetadata\\obs_scene_assets.json"
                            .to_string(),
                    bytes,
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: false,
                    restore_phase: 3,
                });
            }
        }
    }
}

fn deduplicate_backup_restore_targets(
    items: &mut Vec<DiscoveredItem>,
    extra_artifacts: &mut Vec<BackupArtifact>,
) {
    let mut seen_targets: BTreeSet<String> = BTreeSet::new();

    items.retain_mut(|item| {
        if !item.source_mappings.is_empty() {
            item.source_mappings.retain(|m| {
                let key = normalize_source_key(&m.restore_target);
                key.is_empty() || seen_targets.insert(key)
            });
            item.source_paths = item
                .source_mappings
                .iter()
                .map(|m| m.source_path.clone())
                .collect();
            !item.source_mappings.is_empty()
        } else if !item.source_paths.is_empty() {
            let key = normalize_source_key(&item.restore_target);
            if key.is_empty() || seen_targets.insert(key) {
                true
            } else {
                item.source_paths.clear();
                false
            }
        } else {
            true
        }
    });

    extra_artifacts.retain(|artifact| {
        let key = normalize_source_key(&artifact.restore_target);
        key.is_empty() || seen_targets.insert(key)
    });
}

fn expand_windows_settings_into_dry_run(
    report: &mut DryRunReport,
    admin_items_set: &mut BTreeSet<String>,
    bundle: &WindowsSettingsBundle,
    current_os: &OsInfo,
    options: &SettingsApplyOptions,
) {
    let skip_admin = options.skip_admin;
    let mut removed_items = Vec::new();
    let mut retained_items = Vec::with_capacity(report.items.len());
    for item in report.items.drain(..) {
        if matches!(
            item.item_id.as_str(),
            "windows_settings_bundle"
                | "windows_settings_win10"
                | "windows_settings_win11"
                | "portable_services_bundle"
        ) {
            removed_items.push(item);
        } else {
            retained_items.push(item);
        }
    }
    report.items = retained_items;

    for removed in removed_items {
        if removed.requires_admin && removed.action != DryRunAction::SkipOsMismatch {
            report.admin_required_count = report.admin_required_count.saturating_sub(1);
        }
        match removed.action {
            DryRunAction::Create => {
                report.create_count = report.create_count.saturating_sub(1);
                report.total_bytes = report.total_bytes.saturating_sub(removed.size_bytes);
            }
            DryRunAction::Overwrite => {
                report.overwrite_count = report.overwrite_count.saturating_sub(1);
                report.total_bytes = report.total_bytes.saturating_sub(removed.size_bytes);
            }
            DryRunAction::Pending => {
                report.pending_count = report.pending_count.saturating_sub(1);
            }
            DryRunAction::SkipOsMismatch => {
                report.os_mismatch_count = report.os_mismatch_count.saturating_sub(1);
            }
            DryRunAction::SkipAdminRequired => {}
            DryRunAction::SkipUnsafeTarget => {}
        }
    }
    admin_items_set.remove("windows_settings_bundle");
    admin_items_set.remove("windows_settings_win10");
    admin_items_set.remove("windows_settings_win11");
    admin_items_set.remove("portable_services_bundle");
    if !options.allow_scheduled_tasks {
        admin_items_set.remove("windows_scheduled_tasks");
    }

    let mut reg_groups: BTreeMap<(String, u8, bool), (OsCompat, usize)> = BTreeMap::new();
    for reg in &bundle.registry_values {
        let requires_admin = reg.requires_admin
            || reg.hive.eq_ignore_ascii_case("HKLM")
            || reg.hive.eq_ignore_ascii_case("HKEY_LOCAL_MACHINE");
        let compat_rank = match reg.os_compat {
            OsCompat::Common => 0,
            OsCompat::Win10Only => 1,
            OsCompat::Win11Only => 2,
        };
        let entry = reg_groups
            .entry((reg.module_id.clone(), compat_rank, requires_admin))
            .or_insert((reg.os_compat, 0));
        entry.1 += 1;
    }

    for ((module_id, _, requires_admin), (os_compat, count)) in reg_groups {
        let os_allowed = os_compat.is_compatible_with(current_os)
            || options.allows_os_mismatch_for(&module_id, os_compat);
        let (action, reason) = if !os_allowed {
            report.os_mismatch_count += 1;
            (
                DryRunAction::SkipOsMismatch,
                Some(format!(
                    "incompatible os_compat ({os_compat:?}) for {}",
                    current_os.summary()
                )),
            )
        } else if requires_admin && skip_admin {
            (
                DryRunAction::SkipAdminRequired,
                Some("requires_admin".to_string()),
            )
        } else {
            report.overwrite_count += 1;
            if requires_admin {
                report.admin_required_count += 1;
                admin_items_set.insert(format!("windows_settings:{module_id}"));
            }
            (DryRunAction::Overwrite, None)
        };

        report.items.push(DryRunItem {
            entry_id: format!("ws_reg_{}_{:?}", sanitize_slug(&module_id), os_compat),
            item_id: format!("windows_settings_{module_id}"),
            item_name: format!("Windows Registry: {module_id} ({count} value(s))"),
            category: ItemCategory::WindowsSettings,
            restore_phase: 3,
            resolved_target: format!("Registry ({module_id}): {count} value(s)"),
            action,
            requires_admin,
            os_compat,
            size_bytes: 0,
            reason,
        });
    }

    let user_env_count = bundle
        .env_vars
        .iter()
        .filter(|e| !e.requires_admin && !e.scope.eq_ignore_ascii_case("machine"))
        .count();
    if user_env_count > 0 {
        report.overwrite_count += 1;
        report.items.push(DryRunItem {
            entry_id: "ws_env_user".to_string(),
            item_id: "windows_settings_env_user".to_string(),
            item_name: format!("Environment Variables (User): {user_env_count} var(s)"),
            category: ItemCategory::WindowsSettings,
            restore_phase: 3,
            resolved_target: format!("HKCU\\Environment ({user_env_count} var(s))"),
            action: DryRunAction::Overwrite,
            requires_admin: false,
            os_compat: OsCompat::Common,
            size_bytes: 0,
            reason: None,
        });
    }

    let machine_env_count = bundle.env_vars.len().saturating_sub(user_env_count);
    if machine_env_count > 0 {
        let (action, reason) = if skip_admin {
            (
                DryRunAction::SkipAdminRequired,
                Some("requires_admin".to_string()),
            )
        } else {
            report.overwrite_count += 1;
            report.admin_required_count += 1;
            admin_items_set.insert("windows_settings:env_machine".to_string());
            (DryRunAction::Overwrite, None)
        };
        report.items.push(DryRunItem {
            entry_id: "ws_env_machine".to_string(),
            item_id: "windows_settings_env_machine".to_string(),
            item_name: format!("Environment Variables (Machine): {machine_env_count} var(s)"),
            category: ItemCategory::WindowsSettings,
            restore_phase: 3,
            resolved_target: format!("HKLM\\SYSTEM\\...\\Environment ({machine_env_count} var(s))"),
            action,
            requires_admin: true,
            os_compat: OsCompat::Common,
            size_bytes: 0,
            reason,
        });
    }

    if options.allow_startup_entries && !bundle.startup_entries.is_empty() {
        let user_startup_count = bundle
            .startup_entries
            .iter()
            .filter(|s| !s.requires_admin)
            .count();
        if user_startup_count > 0 {
            report.overwrite_count += 1;
            report.items.push(DryRunItem {
                entry_id: "ws_startup_user".to_string(),
                item_id: "windows_settings_startup_user".to_string(),
                item_name: format!("Startup Entries (User): {user_startup_count} entry(ies)"),
                category: ItemCategory::WindowsSettings,
                restore_phase: 3,
                resolved_target: format!("HKCU\\...\\Run ({user_startup_count} entry(ies))"),
                action: DryRunAction::Overwrite,
                requires_admin: false,
                os_compat: OsCompat::Common,
                size_bytes: 0,
                reason: None,
            });
        }
        let admin_startup_count = bundle
            .startup_entries
            .len()
            .saturating_sub(user_startup_count);
        if admin_startup_count > 0 {
            let (action, reason) = if skip_admin {
                (
                    DryRunAction::SkipAdminRequired,
                    Some("requires_admin".to_string()),
                )
            } else {
                report.overwrite_count += 1;
                report.admin_required_count += 1;
                admin_items_set.insert("windows_settings:startup_machine".to_string());
                (DryRunAction::Overwrite, None)
            };
            report.items.push(DryRunItem {
                entry_id: "ws_startup_machine".to_string(),
                item_id: "windows_settings_startup_machine".to_string(),
                item_name: format!("Startup Entries (Machine): {admin_startup_count} entry(ies)"),
                category: ItemCategory::WindowsSettings,
                restore_phase: 3,
                resolved_target: format!("HKLM\\...\\Run ({admin_startup_count} entry(ies))"),
                action,
                requires_admin: true,
                os_compat: OsCompat::Common,
                size_bytes: 0,
                reason,
            });
        }
    }

    if let Some(ref hosts) = bundle.hosts_content {
        if options.allow_hosts != Some(false) {
            let (action, reason) = if skip_admin {
                (
                    DryRunAction::SkipAdminRequired,
                    Some("requires_admin".to_string()),
                )
            } else {
                report.overwrite_count += 1;
                report.admin_required_count += 1;
                report.total_bytes = report.total_bytes.saturating_add(hosts.len() as u64);
                admin_items_set.insert("windows_hosts".to_string());
                (DryRunAction::Overwrite, None)
            };
            report.items.push(DryRunItem {
                entry_id: "ws_hosts".to_string(),
                item_id: "windows_hosts".to_string(),
                item_name: "Windows Hosts File".to_string(),
                category: ItemCategory::WindowsSettings,
                restore_phase: 3,
                resolved_target: r"C:\Windows\System32\drivers\etc\hosts".to_string(),
                action,
                requires_admin: true,
                os_compat: OsCompat::Common,
                size_bytes: hosts.len() as u64,
                reason,
            });
        }
    }

    if options.allow_portable_services {
        for svc in &bundle.portable_services {
            let svc_id = format!("portable_service_{}", svc.service_name.to_ascii_lowercase());
            let (action, reason) = if skip_admin {
                (
                    DryRunAction::SkipAdminRequired,
                    Some("requires_admin".to_string()),
                )
            } else {
                report.create_count += 1;
                report.admin_required_count += 1;
                admin_items_set.insert(svc_id.clone());
                (DryRunAction::Create, None)
            };
            report.items.push(DryRunItem {
                entry_id: format!("ws_svc_{}", unique_profile_slug(&svc.service_name)),
                item_id: svc_id,
                item_name: format!(
                    "Portable Service: {} ({})",
                    svc.display_name, svc.service_name
                ),
                category: ItemCategory::WindowsSettings,
                restore_phase: 1,
                resolved_target: svc.binary_path.clone(),
                action,
                requires_admin: true,
                os_compat: OsCompat::Common,
                size_bytes: 0,
                reason,
            });
        }
    }

    if options.allow_scheduled_tasks {
        for task in &bundle.scheduled_tasks {
            let (action, reason) = if skip_admin {
                (
                    DryRunAction::SkipAdminRequired,
                    Some("requires_admin".to_string()),
                )
            } else {
                report.create_count += 1;
                report.admin_required_count += 1;
                admin_items_set.insert("windows_scheduled_tasks".to_string());
                (DryRunAction::Create, None)
            };
            report.items.push(DryRunItem {
                entry_id: format!("ws_task_{}", unique_profile_slug(&task.task_path)),
                item_id: "windows_scheduled_tasks".to_string(),
                item_name: format!("Scheduled Task: {}", task.task_path),
                category: ItemCategory::WindowsSettings,
                restore_phase: 3,
                resolved_target: task.task_path.clone(),
                action,
                requires_admin: true,
                os_compat: OsCompat::Common,
                size_bytes: task.xml_content.len() as u64,
                reason,
            });
        }
    }

    report.items.sort_by_key(|i| i.restore_phase);
}

fn merge_dry_run_reports(dst: &mut DryRunReport, src: DryRunReport) {
    dst.items.extend(src.items);
    dst.create_count += src.create_count;
    dst.overwrite_count += src.overwrite_count;
    dst.pending_count += src.pending_count;
    dst.os_mismatch_count += src.os_mismatch_count;
    dst.admin_required_count += src.admin_required_count;
    dst.total_bytes = dst.total_bytes.saturating_add(src.total_bytes);
    let mut conflicts: BTreeSet<String> = dst.conflicting_processes.drain(..).collect();
    conflicts.extend(src.conflicting_processes);
    dst.conflicting_processes = conflicts.into_iter().collect();
}

#[allow(clippy::too_many_arguments)]
pub fn build_restore_dry_run_with_options(
    manifest: &Manifest,
    current_os: &OsInfo,
    selected_item_ids: &[String],
    selected_package_ids: &[String],
    include_runtimes: bool,
    options: &SettingsApplyOptions,
    running_processes: &[String],
    resolver: &dyn PathTokenResolver,
    settings_bundle: Option<&WindowsSettingsBundle>,
) -> GuiDryRunReport {
    let selected_item_set: BTreeSet<&str> = selected_item_ids.iter().map(String::as_str).collect();
    let matching_entries: Vec<&ManifestEntry> = manifest
        .entries
        .iter()
        .filter(|e| selected_item_set.contains(e.item_id.as_str()))
        .collect();

    let mut allowed_entry_ids = Vec::new();
    let mut disallowed_mismatch_ids = Vec::new();
    for entry in &matching_entries {
        if entry.os_compat.is_compatible_with(current_os)
            || is_os_mismatch_allowed_for_entry(
                &entry.item_id,
                entry.os_compat,
                options.allow_os_mismatch,
                &options.allow_os_mismatch_item_ids,
            )
        {
            allowed_entry_ids.push(entry.id.clone());
        } else {
            disallowed_mismatch_ids.push(entry.id.clone());
        }
    }

    let mut report = if allowed_entry_ids.is_empty() && disallowed_mismatch_ids.is_empty() {
        let selection = RestoreSelection {
            phases: Vec::new(),
            item_ids: Vec::new(),
            entry_ids: vec!["__reclaim_none__".to_string()],
            skip_admin: options.skip_admin,
            running_processes: running_processes.to_vec(),
        };
        compute_dry_run(manifest, current_os, &selection, false, resolver)
    } else {
        let mut combined = DryRunReport::default();
        if !allowed_entry_ids.is_empty() {
            let selection = RestoreSelection {
                phases: Vec::new(),
                item_ids: Vec::new(),
                entry_ids: allowed_entry_ids,
                skip_admin: options.skip_admin,
                running_processes: running_processes.to_vec(),
            };
            let part = compute_dry_run(manifest, current_os, &selection, true, resolver);
            merge_dry_run_reports(&mut combined, part);
        }
        if !disallowed_mismatch_ids.is_empty() {
            let selection = RestoreSelection {
                phases: Vec::new(),
                item_ids: Vec::new(),
                entry_ids: disallowed_mismatch_ids,
                skip_admin: options.skip_admin,
                running_processes: running_processes.to_vec(),
            };
            let part = compute_dry_run(manifest, current_os, &selection, false, resolver);
            merge_dry_run_reports(&mut combined, part);
        }
        combined.items.sort_by_key(|i| i.restore_phase);
        combined
    };

    let pkg_set: BTreeSet<&str> = selected_package_ids.iter().map(String::as_str).collect();
    let selected_packages: Vec<&PackageEntry> = manifest
        .packages
        .iter()
        .filter(|p| package_matches_selection(p, &pkg_set))
        .collect();

    let mut admin_items_set = BTreeSet::new();
    for entry in &matching_entries {
        if !entry.os_compat.is_compatible_with(current_os)
            && !is_os_mismatch_allowed_for_entry(
                &entry.item_id,
                entry.os_compat,
                options.allow_os_mismatch,
                &options.allow_os_mismatch_item_ids,
            )
        {
            continue;
        }
        if entry.requires_admin {
            admin_items_set.insert(entry.item_id.clone());
        }
    }

    if let Some(bundle) = settings_bundle {
        expand_windows_settings_into_dry_run(
            &mut report,
            &mut admin_items_set,
            bundle,
            current_os,
            options,
        );
    }

    let mut admin_package_count = 0usize;
    for pkg in &selected_packages {
        if pkg.requires_admin && is_elevated_allowed_package_source(pkg.source) {
            admin_package_count += 1;
            admin_items_set.insert(pkg.id.clone());
        }
    }

    if include_runtimes {
        admin_items_set.insert("essential_runtimes".to_string());
    }

    let admin_items: Vec<String> = admin_items_set.into_iter().collect();
    let requires_elevation = !options.skip_admin && !admin_items.is_empty();

    GuiDryRunReport {
        report,
        selected_package_count: selected_packages.len(),
        admin_package_count,
        include_runtimes,
        requires_elevation,
        admin_items,
        current_os: current_os.clone(),
        source_os: manifest.source_os.clone(),
        cross_os: manifest.source_os.is_win11() != current_os.is_win11(),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_restore_dry_run_with_settings(
    manifest: &Manifest,
    current_os: &OsInfo,
    selected_item_ids: &[String],
    selected_package_ids: &[String],
    include_runtimes: bool,
    allow_os_mismatch: bool,
    skip_admin: bool,
    running_processes: &[String],
    resolver: &dyn PathTokenResolver,
    settings_bundle: Option<&WindowsSettingsBundle>,
) -> GuiDryRunReport {
    let options = build_settings_apply_options(
        allow_os_mismatch,
        skip_admin,
        false,
        false,
        false,
        false,
        &[],
    );
    build_restore_dry_run_with_options(
        manifest,
        current_os,
        selected_item_ids,
        selected_package_ids,
        include_runtimes,
        &options,
        running_processes,
        resolver,
        settings_bundle,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_restore_dry_run(
    manifest: &Manifest,
    current_os: &OsInfo,
    selected_item_ids: &[String],
    selected_package_ids: &[String],
    include_runtimes: bool,
    allow_os_mismatch: bool,
    skip_admin: bool,
    running_processes: &[String],
    resolver: &dyn PathTokenResolver,
) -> GuiDryRunReport {
    build_restore_dry_run_with_settings(
        manifest,
        current_os,
        selected_item_ids,
        selected_package_ids,
        include_runtimes,
        allow_os_mismatch,
        skip_admin,
        running_processes,
        resolver,
        None,
    )
}

fn is_system_rollback_op(op: &RollbackOperation) -> bool {
    !matches!(
        op,
        RollbackOperation::DeleteCreatedFile { .. }
            | RollbackOperation::DeleteCreatedDir { .. }
            | RollbackOperation::RestoreOverwrittenFile { .. }
    )
}

fn is_safe_single_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && !segment.contains('/')
        && !segment.contains('\\')
        && !segment.contains(':')
        && !segment.contains('\0')
}

fn read_manifest_entry_bytes(
    backup_dir: &Path,
    encrypted: bool,
    entry: &ManifestEntry,
    crypto: Option<&VaultCrypto>,
) -> Result<Vec<u8>, String> {
    let bytes = if encrypted {
        let vault_crypto = crypto.ok_or_else(|| {
            ipc_err(
                "key_required",
                "recovery key required to read encrypted entry",
            )
        })?;
        let file_id = entry.vault_file_id.as_deref().ok_or_else(|| {
            ipc_err(
                "missing_vault_file_id",
                format!("missing vault_file_id for '{}'", entry.id),
            )
        })?;
        if !is_safe_single_segment(file_id) {
            return Err(ipc_err(
                "unsafe_payload_path",
                format!("unsafe vault_file_id '{file_id}'"),
            ));
        }
        let vault_dir = backup_dir.join("vault");
        let canon_vault =
            fs::canonicalize(&vault_dir).map_err(|e| ipc_err("io_error", e.to_string()))?;
        let src = vault_dir.join(format!("{file_id}.enc"));
        let safe_src =
            verify_existing_file_inside_root(&vault_dir, &canon_vault, &src).map_err(|err| {
                match err {
                    ContainedPathError::Unsafe(msg) => ipc_err("unsafe_payload_path", msg),
                    ContainedPathError::Missing => {
                        ipc_err("io_error", format!("encrypted payload missing: {file_id}"))
                    }
                    ContainedPathError::Io(e) => ipc_err("io_error", e.to_string()),
                }
            })?;
        let ciphertext = read_bounded_bytes(&safe_src, MAX_METADATA_ARTIFACT_BYTES)
            .map_err(|e| ipc_err("io_error", e.to_string()))?;
        vault_crypto
            .decrypt_bytes(&ciphertext, file_id)
            .map_err(|e| ipc_err("crypto_error", e.to_string()))?
    } else {
        let parts =
            parse_safe_relative_components(&entry.relative_payload_path).ok_or_else(|| {
                ipc_err(
                    "unsafe_payload_path",
                    format!("unsafe payload path '{}'", entry.relative_payload_path),
                )
            })?;
        let canon_root =
            fs::canonicalize(backup_dir).map_err(|e| ipc_err("io_error", e.to_string()))?;
        let contained =
            verify_contained_path(backup_dir, &canon_root, &parts).map_err(|err| match err {
                ContainedPathError::Unsafe(msg) => ipc_err("unsafe_payload_path", msg),
                ContainedPathError::Missing => ipc_err(
                    "io_error",
                    format!("payload file missing: {}", entry.relative_payload_path),
                ),
                ContainedPathError::Io(e) => ipc_err("io_error", e.to_string()),
            })?;
        let safe_src = verify_existing_file_inside_root(backup_dir, &canon_root, &contained)
            .map_err(|err| match err {
                ContainedPathError::Unsafe(msg) => ipc_err("unsafe_payload_path", msg),
                ContainedPathError::Missing => ipc_err(
                    "io_error",
                    format!("payload file missing: {}", entry.relative_payload_path),
                ),
                ContainedPathError::Io(e) => ipc_err("io_error", e.to_string()),
            })?;
        read_bounded_bytes(&safe_src, MAX_METADATA_ARTIFACT_BYTES)
            .map_err(|e| ipc_err("io_error", e.to_string()))?
    };

    let actual_sha = sha256_bytes(&bytes);
    if !actual_sha.eq_ignore_ascii_case(&entry.sha256) {
        return Err(ipc_err(
            "checksum_mismatch",
            format!(
                "SHA-256 mismatch for '{}': expected {}, got {actual_sha}",
                entry.item_id, entry.sha256
            ),
        ));
    }

    Ok(bytes)
}

fn is_windows_settings_metadata_entry(entry: &ManifestEntry) -> bool {
    matches!(
        entry.item_id.as_str(),
        "windows_settings_bundle" | "windows_settings_win10" | "windows_settings_win11"
    )
}

fn is_portable_services_metadata_entry(entry: &ManifestEntry) -> bool {
    entry.item_id == "portable_services_bundle"
        || entry
            .relative_payload_path
            .replace('\\', "/")
            .eq_ignore_ascii_case("payload/01_system/portable_services.json")
}

fn merge_windows_settings_bundles(dst: &mut WindowsSettingsBundle, src: WindowsSettingsBundle) {
    if dst.source_os.is_none() {
        dst.source_os = src.source_os;
    }
    if dst.license.is_none() {
        dst.license = src.license;
    }
    if dst.hosts_content.is_none() {
        dst.hosts_content = src.hosts_content;
    }
    dst.registry_values.extend(src.registry_values);
    dst.displays.extend(src.displays);
    dst.env_vars.extend(src.env_vars);
    dst.startup_entries.extend(src.startup_entries);
    dst.scheduled_tasks.extend(src.scheduled_tasks);
    dst.icc_profiles.extend(src.icc_profiles);
    let mut seen_services: BTreeSet<String> = dst
        .portable_services
        .iter()
        .map(|s| s.service_name.to_ascii_lowercase())
        .collect();
    for svc in src.portable_services {
        if seen_services.insert(svc.service_name.to_ascii_lowercase()) {
            dst.portable_services.push(svc);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn load_combined_settings_bundle(
    backup_dir: &Path,
    encrypted: bool,
    entries: &[&ManifestEntry],
    crypto: Option<&VaultCrypto>,
    current_os: &OsInfo,
    allow_os_mismatch: bool,
    allowed_os_mismatch_item_ids: &[String],
    filter_os_mismatch: bool,
) -> (Option<WindowsSettingsBundle>, Vec<String>) {
    let mut combined = WindowsSettingsBundle::default();
    let mut loaded_any = false;
    let mut warnings = Vec::new();
    let mut seen_services: BTreeSet<String> = BTreeSet::new();

    for entry in entries {
        if filter_os_mismatch
            && !entry.os_compat.is_compatible_with(current_os)
            && !is_os_mismatch_allowed_for_entry(
                &entry.item_id,
                entry.os_compat,
                allow_os_mismatch,
                allowed_os_mismatch_item_ids,
            )
        {
            continue;
        }
        if is_windows_settings_metadata_entry(entry) {
            match read_manifest_entry_bytes(backup_dir, encrypted, entry, crypto) {
                Ok(raw_bytes) => {
                    match serde_json::from_slice::<WindowsSettingsBundle>(&raw_bytes) {
                        Ok(bundle) => {
                            for svc in &bundle.portable_services {
                                seen_services.insert(svc.service_name.to_ascii_lowercase());
                            }
                            merge_windows_settings_bundles(&mut combined, bundle);
                            loaded_any = true;
                        }
                        Err(err) => warnings.push(format!(
                            "failed to parse windows settings bundle '{}': {err}",
                            entry.item_id
                        )),
                    }
                }
                Err(err) => warnings.push(format!(
                    "failed to load windows settings bundle '{}': {err}",
                    entry.item_id
                )),
            }
        } else if is_portable_services_metadata_entry(entry) {
            match read_manifest_entry_bytes(backup_dir, encrypted, entry, crypto) {
                Ok(raw_bytes) => {
                    match serde_json::from_slice::<Vec<PortableServiceSpec>>(&raw_bytes) {
                        Ok(specs) => {
                            for svc in specs {
                                if seen_services.insert(svc.service_name.to_ascii_lowercase()) {
                                    combined.portable_services.push(svc);
                                }
                            }
                            loaded_any = true;
                        }
                        Err(err) => warnings.push(format!(
                            "failed to parse portable services bundle '{}': {err}",
                            entry.item_id
                        )),
                    }
                }
                Err(err) => warnings.push(format!(
                    "failed to load portable services bundle '{}': {err}",
                    entry.item_id
                )),
            }
        }
    }

    if loaded_any && !is_windows_settings_bundle_empty(&combined) {
        (Some(combined), warnings)
    } else {
        (None, warnings)
    }
}

fn is_network_bundle_metadata_entry(entry: &ManifestEntry) -> bool {
    let rel_lower = entry
        .relative_payload_path
        .replace('\\', "/")
        .to_ascii_lowercase();
    let target_lower = entry.restore_target.replace('\\', "/").to_ascii_lowercase();
    entry.item_id == "network_vpn_profiles"
        && (rel_lower.ends_with("/network_profiles.json")
            || rel_lower == "network_profiles.json"
            || target_lower.ends_with("/network_profiles.json")
            || target_lower == "network_profiles.json")
}

fn merge_rollback_modules(
    session: &mut RollbackSession,
    incoming_modules: Vec<RollbackModuleRecord>,
    fallback_ops: Vec<RollbackOperation>,
    fallback_id: &str,
    fallback_name: &str,
    fallback_phase: u8,
) {
    if !incoming_modules.is_empty() {
        for inc in incoming_modules {
            if let Some(existing) = session
                .modules
                .iter_mut()
                .find(|m| m.module_id == inc.module_id)
            {
                existing.operations.extend(inc.operations);
                existing.requires_admin |= inc.requires_admin;
            } else {
                session.modules.push(inc);
            }
        }
    } else if !fallback_ops.is_empty() {
        if let Some(existing) = session
            .modules
            .iter_mut()
            .find(|m| m.module_id == fallback_id)
        {
            existing.operations.extend(fallback_ops);
            existing.requires_admin = true;
        } else {
            session.modules.push(RollbackModuleRecord {
                module_id: fallback_id.to_string(),
                module_name: fallback_name.to_string(),
                phase: fallback_phase,
                requires_admin: true,
                applied_at: Utc::now(),
                undone: false,
                operations: fallback_ops,
            });
        }
    }
}

fn merge_restore_result(total: &mut RestoreResult, part: &RestoreResult) {
    total.created_files += part.created_files;
    total.overwritten_files += part.overwritten_files;
    total.enqueued_pending += part.enqueued_pending;
    total.skipped_os_mismatch += part.skipped_os_mismatch;
    total.skipped_admin += part.skipped_admin;
    total.bytes_restored = total.bytes_restored.saturating_add(part.bytes_restored);
}

fn merge_package_reports(
    target: &mut Option<PackageRestoreReport>,
    incoming: PackageRestoreReport,
) {
    let dest = target.get_or_insert_with(PackageRestoreReport::default);
    dest.installed.extend(incoming.installed);
    dest.failed.extend(incoming.failed);
    dest.skipped.extend(incoming.skipped);
}

fn is_restored_obs_scene_json_path(path: &Path) -> bool {
    let is_json = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"));
    if !is_json {
        return false;
    }
    let parent_is_scenes = path
        .parent()
        .and_then(Path::file_name)
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("scenes"));
    let grandparent_is_basic = path
        .parent()
        .and_then(Path::parent)
        .and_then(Path::file_name)
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("basic"));
    parent_is_scenes && grandparent_is_basic
}

#[allow(clippy::too_many_arguments)]
fn maybe_rewrite_obs_scenes(
    manifest: &Manifest,
    matching_entries: &[&ManifestEntry],
    current_os: &OsInfo,
    allow_os_mismatch: bool,
    allowed_os_mismatch_item_ids: &[String],
    skip_admin: bool,
    remaps: &BTreeMap<String, String>,
    resolver: &dyn PathTokenResolver,
    rollback: Option<(&RollbackJournal, &mut RollbackSession)>,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let obs_entries: Vec<&ManifestEntry> = matching_entries
        .iter()
        .copied()
        .filter(|e| {
            e.item_id == "obs-studio"
                && (e.os_compat.is_compatible_with(current_os)
                    || is_os_mismatch_allowed_for_entry(
                        &e.item_id,
                        e.os_compat,
                        allow_os_mismatch,
                        allowed_os_mismatch_item_ids,
                    ))
                && !(e.requires_admin && skip_admin)
        })
        .collect();
    if obs_entries.is_empty() {
        return warnings;
    }

    let mut path_map = BTreeMap::new();
    let mut restored_scene_files: Vec<PathBuf> = Vec::new();
    let mut seen_scene_files = BTreeSet::new();

    for entry in &obs_entries {
        if let Ok(Some(resolved)) = resolver.resolve_target(&entry.restore_target) {
            let resolved_str = resolved.to_string_lossy().into_owned();
            if !entry.source_path.is_empty()
                && !entry.source_path.eq_ignore_ascii_case(&resolved_str)
            {
                path_map.insert(entry.source_path.clone(), resolved_str.clone());
            }
            if is_restored_obs_scene_json_path(&resolved) && resolved.is_file() {
                let key = resolved_str.to_ascii_lowercase();
                if seen_scene_files.insert(key) {
                    restored_scene_files.push(resolved);
                }
            }
        }
    }

    if restored_scene_files.is_empty() {
        return warnings;
    }

    if let Ok(current_profile) = std::env::var("USERPROFILE") {
        let src_user = manifest.source_os.username.trim();
        if !src_user.is_empty() {
            let old_profile = format!(r"C:\Users\{src_user}");
            if !old_profile.eq_ignore_ascii_case(&current_profile) {
                path_map.insert(old_profile, current_profile);
            }
        }
    }

    for (from, to) in remaps {
        let from_trimmed = from.trim();
        let bytes = from_trimmed.as_bytes();
        let looks_like_drive_or_path =
            (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
                || from_trimmed.contains('\\')
                || from_trimmed.contains('/');
        if looks_like_drive_or_path && !from_trimmed.eq_ignore_ascii_case(to.trim()) {
            path_map.insert(from_trimmed.to_string(), to.trim().to_string());
        }
    }

    if path_map.is_empty() {
        return warnings;
    }

    let mut rollback_pair = rollback;
    for scene_file in restored_scene_files {
        let rb = rollback_pair.as_mut().map(|(j, s)| (*j, &mut **s));
        if let Err(err) = rewrite_obs_scene_file_safely(&scene_file, &path_map, rb) {
            warnings.push(err);
        }
    }

    warnings
}

fn absorb_rollback_subsession(
    journal: &RollbackJournal,
    primary_session: &mut RollbackSession,
    sub_session_id: &str,
) -> Result<(), String> {
    if sub_session_id.is_empty() || sub_session_id == primary_session.session_id {
        return Ok(());
    }
    let mut sub = journal
        .load_session(sub_session_id)
        .map_err(|e| ipc_err("rollback_error", e.to_string()))?;

    let sub_dir = journal.session_dir(sub_session_id);
    if sub.modules.is_empty() {
        let _ = fs::remove_dir_all(&sub_dir);
        return Ok(());
    }

    let sub_originals = sub_dir.join("originals");
    let primary_originals = journal
        .session_dir(&primary_session.session_id)
        .join("originals");
    fs::create_dir_all(&primary_originals).map_err(|e| ipc_err("rollback_error", e.to_string()))?;

    let mut relocated: BTreeMap<String, PathBuf> = BTreeMap::new();
    if sub_originals.is_dir() {
        if let Ok(rd) = fs::read_dir(&sub_originals) {
            for entry in rd.flatten() {
                let src = entry.path();
                if !src.is_file() {
                    continue;
                }
                let Some(fname) = src.file_name() else {
                    continue;
                };
                let dst = primary_originals.join(fname);
                if fs::rename(&src, &dst).is_err() {
                    fs::copy(&src, &dst).map_err(|e| ipc_err("rollback_error", e.to_string()))?;
                    let _ = fs::remove_file(&src);
                }
                relocated.insert(normalize_rollback_attr_key(&src), dst);
            }
        }
    }

    for module in &mut sub.modules {
        for op in &mut module.operations {
            if let RollbackOperation::RestoreOverwrittenFile {
                backup_copy_path, ..
            } = op
            {
                let old_key = normalize_rollback_attr_key(Path::new(backup_copy_path));
                if let Some(new_path) = relocated.get(&old_key) {
                    *backup_copy_path = new_path.to_string_lossy().into_owned();
                }
            }
        }
    }

    for (old_key, attrs) in sub.original_file_attributes {
        if let Some(new_path) = relocated.get(&old_key) {
            primary_session
                .original_file_attributes
                .insert(normalize_rollback_attr_key(new_path), attrs);
        } else {
            primary_session
                .original_file_attributes
                .insert(old_key, attrs);
        }
    }

    merge_rollback_modules(
        primary_session,
        sub.modules,
        Vec::new(),
        "restored_files",
        "Restored Files",
        3,
    );
    journal
        .save_session(primary_session)
        .map_err(|e| ipc_err("rollback_error", e.to_string()))?;
    let _ = fs::remove_dir_all(&sub_dir);
    Ok(())
}

fn normalize_module_admin_flag(module: &mut RollbackModuleRecord) {
    if !module.operations.is_empty() {
        module.requires_admin = module.operations.iter().any(is_admin_rollback_op);
    }
}

fn module_requires_admin_effective(module: &RollbackModuleRecord) -> bool {
    if module.operations.is_empty() {
        module.requires_admin
    } else {
        module.operations.iter().any(is_admin_rollback_op)
    }
}

fn load_merged_rollback_sessions_from(
    user_root: &Path,
    admin_root: Option<&Path>,
) -> Result<Vec<RollbackSession>, String> {
    let user_journal = RollbackJournal::new(user_root);
    let user_sessions = user_journal
        .load_sessions()
        .map_err(|e| ipc_err("rollback_error", e.to_string()))?;

    let mut by_id: BTreeMap<String, RollbackSession> = BTreeMap::new();
    for mut s in user_sessions {
        for m in &mut s.modules {
            normalize_module_admin_flag(m);
        }
        by_id.insert(s.session_id.clone(), s);
    }

    if let Some(admin_dir) = admin_root {
        if admin_dir.is_dir() && verify_admin_rollback_dir_protected(admin_dir).is_ok() {
            let admin_journal = RollbackJournal::new(admin_dir);
            if let Ok(admin_sessions) = admin_journal.load_sessions() {
                for mut admin_s in admin_sessions {
                    for m in &mut admin_s.modules {
                        normalize_module_admin_flag(m);
                    }
                    if let Some(existing) = by_id.get_mut(&admin_s.session_id) {
                        for admin_m in admin_s.modules {
                            if let Some(em) = existing
                                .modules
                                .iter_mut()
                                .find(|m| m.module_id == admin_m.module_id)
                            {
                                em.undone = em.undone || admin_m.undone;
                                em.requires_admin = em.requires_admin || admin_m.requires_admin;
                            } else {
                                existing.modules.push(admin_m);
                            }
                        }
                    } else {
                        by_id.insert(admin_s.session_id.clone(), admin_s);
                    }
                }
            }
        }
    }

    let mut merged: Vec<RollbackSession> = by_id.into_values().collect();
    merged.sort_by_key(|s| std::cmp::Reverse(s.created_at));
    Ok(merged)
}

fn load_merged_rollback_sessions() -> Result<Vec<RollbackSession>, String> {
    let user_root = rollback_root_dir();
    let admin_root = admin_rollbacks_root();
    load_merged_rollback_sessions_from(&user_root, Some(&admin_root))
}

fn prune_completed_ops_from_session(
    journal: &RollbackJournal,
    session_id: &str,
    module_id: &str,
    completed_ops: &[RollbackOperation],
) -> Result<(), String> {
    if completed_ops.is_empty() {
        return Ok(());
    }
    let mut session = journal
        .load_session(session_id)
        .map_err(|e| ipc_err("rollback_error", e.to_string()))?;
    if let Some(module) = session
        .modules
        .iter_mut()
        .find(|m| m.module_id == module_id)
    {
        for done in completed_ops {
            if let Some(pos) = module.operations.iter().position(|op| op == done) {
                module.operations.remove(pos);
            }
        }
        if module.operations.is_empty() {
            module.undone = true;
        }
        journal
            .save_session(&session)
            .map_err(|e| ipc_err("rollback_error", e.to_string()))?;
    }
    Ok(())
}

fn record_undone_marker_in_user_journal(
    user_journal: &RollbackJournal,
    admin_session: &RollbackSession,
    module_id: &str,
) {
    if let Ok(mut existing) = user_journal.load_session(&admin_session.session_id) {
        if let Some(m) = existing
            .modules
            .iter_mut()
            .find(|m| m.module_id == module_id)
        {
            m.undone = true;
            let _ = user_journal.save_session(&existing);
            return;
        }
        if let Some(src_mod) = admin_session
            .modules
            .iter()
            .find(|m| m.module_id == module_id)
        {
            let mut copy = src_mod.clone();
            copy.undone = true;
            existing.modules.push(copy);
            let _ = user_journal.save_session(&existing);
        }
        return;
    }

    let Some(src_mod) = admin_session
        .modules
        .iter()
        .find(|m| m.module_id == module_id)
    else {
        return;
    };
    let mut copy = src_mod.clone();
    copy.undone = true;
    let stub = RollbackSession {
        session_id: admin_session.session_id.clone(),
        backup_id: admin_session.backup_id.clone(),
        backup_dir: admin_session.backup_dir.clone(),
        created_at: admin_session.created_at,
        modules: vec![copy],
        original_file_attributes: BTreeMap::new(),
    };
    let session_dir = user_journal.session_dir(&stub.session_id);
    if fs::create_dir_all(&session_dir).is_ok() {
        let _ = user_journal.save_session(&stub);
    }
}

fn build_inspection_previews(
    bundle: Option<&WindowsSettingsBundle>,
    manifest: &Manifest,
) -> (
    bool,
    bool,
    bool,
    Vec<GuiStartupEntryPreview>,
    Vec<GuiScheduledTaskPreview>,
    Vec<GuiPortableServicePreview>,
) {
    let mut startup_entry_previews = Vec::new();
    let mut scheduled_task_previews = Vec::new();
    let mut portable_service_previews = Vec::new();

    if let Some(b) = bundle {
        for s in &b.startup_entries {
            let scope = if s.location.trim().is_empty() {
                if s.requires_admin {
                    "HKLM".to_string()
                } else {
                    "HKCU".to_string()
                }
            } else {
                s.location.clone()
            };
            startup_entry_previews.push(GuiStartupEntryPreview {
                name: s.name.clone(),
                command: s.command.clone(),
                scope,
            });
        }

        for preview in preview_scheduled_tasks(&b.scheduled_tasks) {
            if preview.actions.is_empty() {
                scheduled_task_previews.push(GuiScheduledTaskPreview {
                    task_path: preview.task_path,
                    command: String::new(),
                    arguments: None,
                });
            } else {
                for act in preview.actions {
                    scheduled_task_previews.push(GuiScheduledTaskPreview {
                        task_path: preview.task_path.clone(),
                        command: act.command,
                        arguments: act.arguments,
                    });
                }
            }
        }

        for svc in &b.portable_services {
            portable_service_previews.push(GuiPortableServicePreview {
                service_name: svc.service_name.clone(),
                display_name: svc.display_name.clone(),
                binary_path: svc.binary_path.clone(),
                start_type: svc.start_type.clone(),
            });
        }
    }

    let has_startup_entries = !startup_entry_previews.is_empty();
    let has_scheduled_tasks = !scheduled_task_previews.is_empty()
        || manifest
            .entries
            .iter()
            .any(|e| e.item_id == "windows_scheduled_tasks");
    let has_portable_services = !portable_service_previews.is_empty()
        || manifest.entries.iter().any(|e| {
            e.item_id == "portable_services_bundle" || e.item_id.starts_with("portable_service_")
        });

    (
        has_startup_entries,
        has_scheduled_tasks,
        has_portable_services,
        startup_entry_previews,
        scheduled_task_previews,
        portable_service_previews,
    )
}

#[tauri::command]
pub async fn get_system_summary(state: State<'_, AppState>) -> Result<SystemSummary, String> {
    let pending_lock = state.pending_lock();
    let rollback_lock = state.rollback_lock();
    let summary = tauri::async_runtime::spawn_blocking(move || -> Result<SystemSummary, String> {
        let os = detect_os_info();
        let license = detect_windows_license();
        let drives = list_physical_drives();
        let hardware_summary = capture_hardware_and_drivers().summary;
        let detected_backups = detect_backups_on_drives(&drives);
        let elevated = is_elevated();
        let pending_count = {
            let _guard = pending_lock.lock().ok();
            PendingQueue::load(&pending_queue_path())
                .map(|q| q.len())
                .unwrap_or(0)
        };
        let rollback_count = {
            let _guard = rollback_lock.lock().ok();
            load_merged_rollback_sessions()
                .map(|s| s.len())
                .unwrap_or(0)
        };

        Ok(SystemSummary {
            os,
            license,
            drives,
            hardware_summary,
            detected_backups,
            is_elevated: elevated,
            pending_count,
            rollback_count,
        })
    })
    .await
    .map_err(|e| ipc_err("task_join_error", e.to_string()))??;

    for b in &summary.detected_backups {
        state.authorize_backup_dir(Path::new(&b.path));
    }
    Ok(summary)
}

fn resolve_steam_screenshot_cap_mb(cap_mb: Option<u64>) -> u64 {
    cap_mb.unwrap_or(DEFAULT_STEAM_SCREENSHOT_CAP_MB)
}

fn build_normalized_scan_config(
    extra_env_roots: &[String],
    custom_folders: &[String],
    steam_screenshot_cap_mb: u64,
    extra_recipes_dir: Option<PathBuf>,
) -> Result<ScanConfig, String> {
    let mut norm_env = Vec::with_capacity(extra_env_roots.len());
    for raw in extra_env_roots {
        let p = validate_ipc_local_path(raw, "extra_env_roots")?;
        norm_env.push(normalize_absolute_path(&p)?);
    }
    let mut norm_custom = Vec::with_capacity(custom_folders.len());
    for raw in custom_folders {
        let p = validate_ipc_local_path(raw, "custom_folders")?;
        norm_custom.push(normalize_absolute_path(&p)?);
    }
    Ok(ScanConfig {
        extra_env_roots: norm_env,
        custom_folders: norm_custom,
        steam_screenshot_cap_mb,
        extra_recipes_dir,
    })
}

#[tauri::command]
pub async fn scan_environment(
    app: AppHandle,
    state: State<'_, AppState>,
    extra_env_roots: Vec<String>,
    custom_folders: Vec<String>,
    steam_screenshot_cap_mb: Option<u64>,
) -> Result<ScanResult, String> {
    let cap_mb = resolve_steam_screenshot_cap_mb(steam_screenshot_cap_mb);
    let config = build_normalized_scan_config(
        &extra_env_roots,
        &custom_folders,
        cap_mb,
        find_extra_recipes_dir(),
    )?;
    let config_for_cache = config.clone();
    let app_clone = app.clone();

    let result = tauri::async_runtime::spawn_blocking(move || {
        let _ = app_clone.emit(
            "reclaim://scan-progress",
            ScanProgressEvent {
                stage: "starting".to_string(),
                percent: 5,
                message: "Initializing environment discovery".to_string(),
            },
        );

        let _ = app_clone.emit(
            "reclaim://scan-progress",
            ScanProgressEvent {
                stage: "scanning".to_string(),
                percent: 35,
                message: "Scanning drives, apps, browsers, games, and system settings".to_string(),
            },
        );

        let scan = run_full_scan(&config);

        let _ = app_clone.emit(
            "reclaim://scan-progress",
            ScanProgressEvent {
                stage: "complete".to_string(),
                percent: 100,
                message: format!("Discovered {} items", scan.items.len()),
            },
        );

        scan
    })
    .await
    .map_err(|e| ipc_err("task_join_error", e.to_string()))?;

    let mut auth_paths: Vec<PathBuf> = Vec::new();
    auth_paths.extend(config_for_cache.extra_env_roots.iter().cloned());
    auth_paths.extend(config_for_cache.custom_folders.iter().cloned());
    for item in &result.items {
        for p in &item.source_paths {
            auth_paths.push(PathBuf::from(p));
        }
    }
    state.authorize_lock_check_paths(auth_paths);
    state.set_last_scan(config_for_cache, result.clone());
    Ok(result)
}

#[tauri::command]
pub fn generate_recovery_key() -> Result<GeneratedRecoveryKey, String> {
    Ok(generate_recovery_key_pair())
}

#[tauri::command]
pub fn validate_recovery_key_card_path(
    card_path: String,
    backup_dest: String,
) -> Result<RecoveryCardPathValidation, String> {
    let drives = list_physical_drives();
    let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    Ok(validate_recovery_card_path(
        &card_path,
        &backup_dest,
        &drives,
        &sys_drive,
    ))
}

#[tauri::command]
pub fn save_recovery_card(
    card_path: String,
    backup_dest: String,
    recovery_key: String,
    #[allow(unused_variables)] allow_system_disk: bool,
) -> Result<SaveRecoveryCardResponse, String> {
    let key_buf = Zeroizing::new(recovery_key);
    validate_ipc_local_path(&card_path, "card_path")?;
    validate_ipc_local_path(&backup_dest, "backup_dest")?;
    let drives = list_physical_drives();
    let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    save_recovery_card_with_drives(
        &card_path,
        &backup_dest,
        &key_buf,
        false,
        &drives,
        &sys_drive,
    )
}

#[tauri::command]
pub async fn check_locking_processes(
    state: State<'_, AppState>,
    process_names: Vec<String>,
    sample_paths: Vec<String>,
) -> Result<LockingProcessesReport, String> {
    let mut validated_paths = Vec::with_capacity(sample_paths.len());
    for raw_path in &sample_paths {
        let valid = validate_ipc_local_path(raw_path, "sample_paths")?;
        if !state.is_lock_check_path_authorized(&valid) {
            return Err(ipc_err(
                "unauthorized_path",
                format!(
                    "sample path '{}' is not within an authorized scan or dry-run target",
                    valid.display()
                ),
            ));
        }
        validated_paths.push(valid);
    }

    tauri::async_runtime::spawn_blocking(move || {
        let running = find_running_processes(&process_names);
        let mut seen = BTreeSet::new();
        let mut locking = Vec::new();
        for p in validated_paths {
            if !p.exists() {
                continue;
            }
            for lp in detect_locking_processes(&p) {
                if seen.insert((lp.pid, lp.app_name.clone())) {
                    locking.push(lp);
                }
            }
        }
        Ok(LockingProcessesReport { running, locking })
    })
    .await
    .map_err(|e| ipc_err("task_join_error", e.to_string()))?
}

#[tauri::command]
pub async fn start_backup(
    app: AppHandle,
    state: State<'_, AppState>,
    mut request: GuiBackupRequest,
) -> Result<GuiBackupResponse, String> {
    let dest_trimmed = request.destination_root.trim().to_string();
    if dest_trimmed.is_empty() {
        return Err(ipc_err(
            "invalid_destination",
            "destination_root must not be empty",
        ));
    }
    let validated_dest = validate_ipc_local_path(&dest_trimmed, "destination_root")?;

    let key_buf = request.recovery_key.take().map(Zeroizing::new);
    let parsed_key = resolve_backup_recovery_key(request.encrypt, key_buf.as_ref())?;

    let selected_item_ids = std::mem::take(&mut request.selected_item_ids);
    let selected_package_ids = std::mem::take(&mut request.selected_package_ids);
    let custom_folders = std::mem::take(&mut request.custom_folders);
    let extra_env_roots = std::mem::take(&mut request.extra_env_roots);
    let include_essential_runtimes = request.include_essential_runtimes;
    let steam_screenshot_cap_mb = request.steam_screenshot_cap_mb;
    let user_note = request.user_note.take();
    let encrypt = request.encrypt;
    let copy_self = request.copy_self;
    let verify = request.verify;
    let allow_system_disk = request.allow_system_disk;
    drop(request);

    let screenshot_cap_mb = resolve_steam_screenshot_cap_mb(steam_screenshot_cap_mb);
    let extra_recipes_dir = find_extra_recipes_dir();
    let scan_config = build_normalized_scan_config(
        &extra_env_roots,
        &custom_folders,
        screenshot_cap_mb,
        extra_recipes_dir.clone(),
    )?;

    let (cancel_token, op_guard) = state.acquire_cancel_token()?;
    let cached_scan = state.get_last_scan_for_config(&scan_config);
    let app_clone = app.clone();

    let (response, fresh_scan) = tauri::async_runtime::spawn_blocking(move || {
        let _op_guard = op_guard;
        let drives = list_physical_drives();
        let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
        let norm_dest = normalize_absolute_path(&validated_dest)?;

        if !allow_system_disk {
            if let Some(reason) = classify_system_disk_for_path(&norm_dest, &drives, &sys_drive) {
                return Err(ipc_err(
                    "system_disk_blocked",
                    format!(
                        "destination '{}' is blocked ({reason}); enable allow_system_disk to override",
                        norm_dest.display()
                    ),
                ));
            }
        }

        let _ = app_clone.emit(
            "reclaim://backup-progress",
            BackupProgressEvent {
                stage: "preparing".to_string(),
                current_item: String::new(),
                current_path: String::new(),
                files_processed: 0,
                total_files_estimated: 0,
                bytes_processed: 0,
                total_bytes_estimated: 0,
            },
        );

        let rules = ExclusionRules::with_screenshot_cap_mb(screenshot_cap_mb);

        let (scan, ran_fresh_scan) = match cached_scan {
            Some(s) => (s, None),
            None => {
                let s = run_full_scan(&scan_config);
                let clone_for_cache = s.clone();
                (s, Some((scan_config.clone(), clone_for_cache)))
            }
        };

        let recipes = load_recipes_resilient(extra_recipes_dir.as_deref());
        let mut item_exclude_patterns = scan.item_exclude_patterns;
        for r in &recipes {
            if !r.exclude.is_empty() {
                let entry = item_exclude_patterns.entry(r.id.clone()).or_default();
                for pat in &r.exclude {
                    if !entry.contains(pat) {
                        entry.push(pat.clone());
                    }
                }
            }
        }

        let mut selected_items =
            select_backup_items(scan.items, &selected_item_ids, &custom_folders, &rules);

        for item in &selected_items {
            if item.id.starts_with("ai_") {
                let defaults = default_ai_exclude_patterns(&item.id);
                if !defaults.is_empty() {
                    let entry = item_exclude_patterns.entry(item.id.clone()).or_default();
                    for pat in defaults {
                        if !entry.contains(&pat) {
                            entry.push(pat);
                        }
                    }
                }
            }
        }

        let pkg_id_set: BTreeSet<&str> = selected_package_ids
            .iter()
            .map(String::as_str)
            .collect();
        let mut selected_packages: Vec<PackageEntry> = scan
            .packages
            .entries
            .into_iter()
            .filter(|p| package_matches_selection(p, &pkg_id_set))
            .map(|mut p| {
                p.selected = true;
                p
            })
            .collect();

        if include_essential_runtimes {
            for rt in essential_runtime_packages() {
                if !selected_packages
                    .iter()
                    .any(|p| p.id.eq_ignore_ascii_case(&rt.id))
                {
                    selected_packages.push(rt);
                }
            }
        }

        if selected_items.is_empty() && selected_packages.is_empty() {
            return Err(ipc_err(
                "no_matching_items",
                "no items or packages were selected for backup",
            ));
        }

        let mut extra_artifacts = Vec::new();
        let mut manual_checklist = Vec::new();

        collect_obs_scene_assets(&mut selected_items, &mut extra_artifacts);
        collect_chromium_artifacts(&selected_items, &mut extra_artifacts, &mut manual_checklist);

        if selected_items.iter().any(|i| i.id.starts_with("ai_comfyui"))
            && !scan.comfyui_custom_nodes.is_empty()
        {
            let text = format_comfyui_custom_nodes_txt(&scan.comfyui_custom_nodes);
            extra_artifacts.push(BackupArtifact {
                item_id: "ai_comfyui".to_string(),
                item_name: "ComfyUI Custom Nodes List".to_string(),
                category: ItemCategory::DevAi,
                relative_payload_path: "payload/06_dev_and_ai/comfyui_custom_nodes.txt".to_string(),
                restore_target:
                    "{LOCALAPPDATA}\\Reclaim\\RestoredMetadata\\comfyui_custom_nodes.txt"
                        .to_string(),
                bytes: text.into_bytes(),
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                restore_phase: 3,
            });
        }

        let selected_item_ids_for_settings: BTreeSet<&str> =
            selected_items.iter().map(|i| i.id.as_str()).collect();
        let needs_win_settings = selected_item_ids_for_settings.iter().any(|&id| {
            matches!(
                id,
                "windows_settings_common"
                    | "windows_settings_win10"
                    | "windows_settings_win11"
                    | "windows_hosts"
                    | "windows_scheduled_tasks"
                    | "windows_icc_profiles"
            ) || id.starts_with("portable_service_")
        });

        let selected_recipes_with_reg: Vec<_> = recipes
            .iter()
            .filter(|r| {
                !r.registry_keys.is_empty()
                    && selected_item_ids_for_settings.contains(r.id.as_str())
            })
            .cloned()
            .collect();

        let mut recipe_reg_id_set: BTreeSet<String> = BUILTIN_RECIPE_REG_IDS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        for r in &recipes {
            if !r.registry_keys.is_empty() {
                recipe_reg_id_set.insert(r.id.clone());
            }
        }

        if needs_win_settings || !selected_recipes_with_reg.is_empty() {
            let mut bundle = if needs_win_settings {
                let raw_bundle = capture_windows_settings();
                filter_windows_settings_bundle_with_recipes(
                    raw_bundle,
                    &selected_item_ids_for_settings,
                    &recipe_reg_id_set,
                )
                .unwrap_or_else(|| WindowsSettingsBundle {
                    source_os: Some(scan.os.clone()),
                    ..WindowsSettingsBundle::default()
                })
            } else {
                WindowsSettingsBundle {
                    source_os: Some(scan.os.clone()),
                    ..WindowsSettingsBundle::default()
                }
            };

            if !selected_recipes_with_reg.is_empty() {
                let mut seen_reg: BTreeSet<(String, String, String)> = bundle
                    .registry_values
                    .iter()
                    .map(|v| {
                        (
                            v.hive.to_ascii_uppercase(),
                            v.subkey.to_ascii_uppercase(),
                            v.value_name.to_ascii_uppercase(),
                        )
                    })
                    .collect();
                for captured in capture_recipe_registry_keys(&selected_recipes_with_reg) {
                    let key = (
                        captured.hive.to_ascii_uppercase(),
                        captured.subkey.to_ascii_uppercase(),
                        captured.value_name.to_ascii_uppercase(),
                    );
                    if seen_reg.insert(key) {
                        bundle.registry_values.push(captured);
                    }
                }
            }

            if !is_windows_settings_bundle_empty(&bundle) {
                for (os_compat, item_id, item_name, rel_path, target) in [
                    (
                        OsCompat::Common,
                        "windows_settings_bundle",
                        "Windows Settings Bundle",
                        "payload/01_system/windows_settings.json",
                        "{LOCALAPPDATA}\\Reclaim\\RestoredMetadata\\windows_settings.json",
                    ),
                    (
                        OsCompat::Win10Only,
                        "windows_settings_win10",
                        "Windows 10 Settings Bundle",
                        "payload/01_system/windows_settings_win10.json",
                        "{LOCALAPPDATA}\\Reclaim\\RestoredMetadata\\windows_settings_win10.json",
                    ),
                    (
                        OsCompat::Win11Only,
                        "windows_settings_win11",
                        "Windows 11 Settings Bundle",
                        "payload/01_system/windows_settings_win11.json",
                        "{LOCALAPPDATA}\\Reclaim\\RestoredMetadata\\windows_settings_win11.json",
                    ),
                ] {
                    let part = filter_settings_bundle_by_os_compat(&bundle, os_compat);
                    if is_windows_settings_bundle_empty(&part) {
                        continue;
                    }
                    let requires_admin = windows_settings_bundle_requires_admin(&part);
                    let effective_compat = bundle_effective_os_compat(&part);
                    if let Ok(bytes) = serde_json::to_vec_pretty(&part) {
                        extra_artifacts.push(BackupArtifact {
                            item_id: item_id.to_string(),
                            item_name: item_name.to_string(),
                            category: ItemCategory::WindowsSettings,
                            relative_payload_path: rel_path.to_string(),
                            restore_target: target.to_string(),
                            bytes,
                            os_compat: effective_compat,
                            sensitivity: Sensitivity::Normal,
                            requires_admin,
                            restore_phase: 3,
                        });
                    }
                }
            }
        }

        if selected_items.iter().any(|i| i.id == "network_vpn_profiles") {
            let network = capture_network_profiles_for_backup();
            if let Ok(bytes) = serde_json::to_vec_pretty(&network) {
                extra_artifacts.push(BackupArtifact {
                    item_id: "network_vpn_profiles".to_string(),
                    item_name: "Network & VPN Profiles".to_string(),
                    category: ItemCategory::NetworkVpn,
                    relative_payload_path:
                        "payload/08_network_and_hardware/network_profiles.json".to_string(),
                    restore_target:
                        "{LOCALAPPDATA}\\Reclaim\\RestoredMetadata\\network_profiles.json"
                            .to_string(),
                    bytes,
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Sensitive,
                    requires_admin: true,
                    restore_phase: 3,
                });
            }
        }

        if selected_items
            .iter()
            .any(|i| i.id == "hardware_driver_report")
        {
            if let Ok(bytes) = serde_json::to_vec_pretty(&scan.hardware) {
                extra_artifacts.push(BackupArtifact {
                    item_id: "hardware_driver_report".to_string(),
                    item_name: "Hardware & Driver Inventory".to_string(),
                    category: ItemCategory::HardwareDrivers,
                    relative_payload_path:
                        "payload/08_network_and_hardware/hardware_drivers.json".to_string(),
                    restore_target:
                        "{LOCALAPPDATA}\\Reclaim\\RestoredMetadata\\hardware_drivers.json"
                            .to_string(),
                    bytes,
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: false,
                    restore_phase: 3,
                });
            }
        }

        if selected_items
            .iter()
            .any(|i| i.category == ItemCategory::Browsers)
        {
            manual_checklist.push(
                "Export or sync Chromium passwords and cookies manually (Windows DPAPI cannot be transferred across reinstalls)."
                    .to_string(),
            );
        }

        deduplicate_backup_restore_targets(&mut selected_items, &mut extra_artifacts);

        let copy_binaries = if copy_self {
            collect_copy_self_binaries()
        } else {
            Vec::new()
        };

        let backup_req = BackupRequest {
            destination_root: norm_dest,
            backup_folder_name: None,
            source_os: scan.os,
            items: selected_items,
            packages: selected_packages,
            hardware_drivers: scan.hardware.drivers,
            extra_artifacts,
            manual_checklist,
            user_note,
            exclusion_rules: rules,
            item_exclude_patterns,
            encrypt,
            recovery_key: parsed_key,
            copy_binaries,
        };

        let last_emit = Mutex::new(Instant::now() - PROGRESS_EMIT_INTERVAL);
        let app_for_cb = app_clone.clone();
        let result = execute_backup(
            &backup_req,
            &cancel_token,
            &is_cloud_only_file,
            &move |progress| {
                let should_emit = if progress.files_processed <= 1
                    || progress.files_processed >= progress.total_files_estimated
                {
                    true
                } else if let Ok(mut guard) = last_emit.lock() {
                    if guard.elapsed() >= PROGRESS_EMIT_INTERVAL {
                        *guard = Instant::now();
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };

                if should_emit {
                    let _ = app_for_cb.emit(
                        "reclaim://backup-progress",
                        BackupProgressEvent {
                            stage: "copying".to_string(),
                            current_item: progress.current_item,
                            current_path: progress.current_path,
                            files_processed: progress.files_processed,
                            total_files_estimated: progress.total_files_estimated,
                            bytes_processed: progress.bytes_processed,
                            total_bytes_estimated: progress.total_bytes_estimated,
                        },
                    );
                }
            },
        )
        .map_err(ipc_err_from_backup)?;

        let backup_crypto = if result.vault_header.encrypted {
            let k = result
                .recovery_key
                .as_ref()
                .ok_or_else(|| ipc_err("key_required", "missing recovery key for encrypted backup"))?;
            Some(unlock_vault_crypto(&result.vault_header, k).map_err(ipc_err_from_backup)?)
        } else {
            None
        };

        let verify_report = if verify {
            let _ = app_clone.emit(
                "reclaim://backup-progress",
                BackupProgressEvent {
                    stage: "verifying".to_string(),
                    current_item: "SHA-256 Verification".to_string(),
                    current_path: result.backup_dir.to_string_lossy().into_owned(),
                    files_processed: result.manifest.total_files,
                    total_files_estimated: result.manifest.total_files,
                    bytes_processed: result.manifest.total_bytes,
                    total_bytes_estimated: result.manifest.total_bytes,
                },
            );

            let report = verify_backup_integrity(
                &result.backup_dir,
                &result.checksums_path,
                backup_crypto.as_ref(),
            )
            .map_err(|e| ipc_err("verify_error", e.to_string()))?;
            Some(report)
        } else {
            None
        };

        let _ = app_clone.emit(
            "reclaim://backup-progress",
            BackupProgressEvent {
                stage: "complete".to_string(),
                current_item: String::new(),
                current_path: result.backup_dir.to_string_lossy().into_owned(),
                files_processed: result.manifest.total_files,
                total_files_estimated: result.manifest.total_files,
                bytes_processed: result.manifest.total_bytes,
                total_bytes_estimated: result.manifest.total_bytes,
            },
        );

        let key_last_four = result.recovery_key.as_ref().map(RecoveryKey::last_four);

        Ok((
            GuiBackupResponse {
                backup_dir: result.backup_dir.to_string_lossy().into_owned(),
                backup_id: result.manifest.backup_id,
                encrypted: result.vault_header.encrypted,
                total_files: result.manifest.total_files,
                total_bytes: result.manifest.total_bytes,
                skipped_files: result.manifest.skipped_files,
                key_last_four,
                verify_report,
            },
            ran_fresh_scan,
        ))
    })
    .await
    .map_err(|e| ipc_err("task_join_error", e.to_string()))??;

    state.authorize_backup_dir(Path::new(&response.backup_dir));
    if let Some((cfg, scan)) = fresh_scan {
        state.set_last_scan(cfg, scan);
    }
    Ok(response)
}

#[tauri::command]
pub fn cancel_active_operation(state: State<'_, AppState>) -> Result<bool, String> {
    Ok(state.cancel_active())
}

#[tauri::command]
pub async fn inspect_backup(
    state: State<'_, AppState>,
    backup_dir: String,
    recovery_key: Option<String>,
) -> Result<GuiBackupInspection, String> {
    let validated_dir = validate_ipc_local_path(&backup_dir, "backup_dir")?;
    let auth_dir = validated_dir.clone();
    let key_buf = recovery_key.map(Zeroizing::new);
    let result =
        tauri::async_runtime::spawn_blocking(move || -> Result<GuiBackupInspection, String> {
            let dir = validated_dir;
            let header = read_vault_header(&dir).map_err(ipc_err_from_backup)?;
            let current_os = detect_os_info();

            ensure_no_encryption_downgrade(&header, key_buf.as_ref())?;

            let key_trimmed = key_buf.as_ref().map(|k| k.as_str().trim()).unwrap_or("");
            if header.encrypted && key_trimmed.is_empty() {
                return Ok(GuiBackupInspection {
                    backup_dir: dir.to_string_lossy().into_owned(),
                    locked: true,
                    header,
                    manifest: None,
                    current_os,
                    cross_os: false,
                    compatible_count: 0,
                    mismatched_items: Vec::new(),
                    has_startup_entries: false,
                    has_scheduled_tasks: false,
                    has_portable_services: false,
                    startup_entry_previews: Vec::new(),
                    scheduled_task_previews: Vec::new(),
                    portable_service_previews: Vec::new(),
                });
            }

            let parsed_key = parse_optional_recovery_key(key_buf.as_ref())?;
            let inspection =
                core_inspect_backup(&dir, parsed_key.as_ref()).map_err(ipc_err_from_backup)?;
            let crypto = unlock_crypto_if_encrypted(&inspection.vault_header, parsed_key.as_ref())?;

            let mut compatible_count = 0usize;
            let mut seen_mismatch = BTreeSet::new();
            let mut mismatched_items = Vec::new();

            for entry in &inspection.manifest.entries {
                if entry.os_compat.is_compatible_with(&current_os) {
                    compatible_count += 1;
                } else if seen_mismatch.insert(entry.item_id.clone()) {
                    mismatched_items.push(MismatchedItemInfo {
                        item_id: entry.item_id.clone(),
                        item_name: entry.item_name.clone(),
                        os_compat: entry.os_compat,
                        category: entry.category,
                        restore_phase: entry.restore_phase,
                    });
                }
            }

            let all_settings_entries: Vec<&ManifestEntry> = inspection
                .manifest
                .entries
                .iter()
                .filter(|e| {
                    is_windows_settings_metadata_entry(e) || is_portable_services_metadata_entry(e)
                })
                .collect();
            let (combined_bundle, _) = load_combined_settings_bundle(
                &inspection.backup_dir,
                inspection.manifest.encrypted,
                &all_settings_entries,
                crypto.as_ref(),
                &current_os,
                true,
                &[],
                false,
            );

            if let Some(ref bundle) = combined_bundle {
                for reg in &bundle.registry_values {
                    if !reg.os_compat.is_compatible_with(&current_os) {
                        let mismatch_id = format!("windows_settings_{}", reg.module_id);
                        if seen_mismatch.insert(mismatch_id.clone()) {
                            mismatched_items.push(MismatchedItemInfo {
                                item_id: mismatch_id,
                                item_name: format!("Windows Registry: {}", reg.module_id),
                                os_compat: reg.os_compat,
                                category: ItemCategory::WindowsSettings,
                                restore_phase: 3,
                            });
                        }
                    }
                }
            }

            let (
                has_startup_entries,
                has_scheduled_tasks,
                has_portable_services,
                startup_entry_previews,
                scheduled_task_previews,
                portable_service_previews,
            ) = build_inspection_previews(combined_bundle.as_ref(), &inspection.manifest);

            let cross_os = inspection.manifest.source_os.is_win11() != current_os.is_win11();

            Ok(GuiBackupInspection {
                backup_dir: inspection.backup_dir.to_string_lossy().into_owned(),
                locked: false,
                header: inspection.vault_header,
                manifest: Some(inspection.manifest),
                current_os,
                cross_os,
                compatible_count,
                mismatched_items,
                has_startup_entries,
                has_scheduled_tasks,
                has_portable_services,
                startup_entry_previews,
                scheduled_task_previews,
                portable_service_previews,
            })
        })
        .await
        .map_err(|e| ipc_err("task_join_error", e.to_string()))??;

    state.authorize_backup_dir(&auth_dir);
    state.authorize_backup_dir(Path::new(&result.backup_dir));
    Ok(result)
}

#[tauri::command]
pub async fn verify_backup(
    state: State<'_, AppState>,
    backup_dir: String,
    recovery_key: Option<String>,
) -> Result<VerifyReport, String> {
    let validated_dir = validate_ipc_local_path(&backup_dir, "backup_dir")?;
    let auth_dir = validated_dir.clone();
    let key_buf = recovery_key.map(Zeroizing::new);
    let report = tauri::async_runtime::spawn_blocking(move || {
        let dir = validated_dir;
        let header = read_vault_header(&dir).map_err(ipc_err_from_backup)?;
        ensure_no_encryption_downgrade(&header, key_buf.as_ref())?;
        let parsed_key = parse_optional_recovery_key(key_buf.as_ref())?;
        let crypto = unlock_crypto_if_encrypted(&header, parsed_key.as_ref())?;

        let checksums_path = if header.encrypted {
            dir.join(CHECKSUMS_ENC_FILENAME)
        } else {
            dir.join(CHECKSUMS_FILENAME)
        };

        verify_backup_integrity(&dir, &checksums_path, crypto.as_ref())
            .map_err(|e| ipc_err("verify_error", e.to_string()))
    })
    .await
    .map_err(|e| ipc_err("task_join_error", e.to_string()))??;

    state.authorize_backup_dir(&auth_dir);
    Ok(report)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn compute_restore_dry_run(
    state: State<'_, AppState>,
    backup_dir: String,
    recovery_key: Option<String>,
    selected_item_ids: Vec<String>,
    selected_package_ids: Vec<String>,
    include_runtimes: bool,
    allow_os_mismatch: bool,
    skip_admin: bool,
    allow_startup_entries: Option<bool>,
    allow_scheduled_tasks: Option<bool>,
    allow_portable_services: Option<bool>,
    allowed_os_mismatch_item_ids: Option<Vec<String>>,
) -> Result<GuiDryRunReport, String> {
    let validated_dir = validate_ipc_local_path(&backup_dir, "backup_dir")?;
    let auth_dir = validated_dir.clone();
    let key_buf = recovery_key.map(Zeroizing::new);
    let allow_startup = allow_startup_entries.unwrap_or(false);
    let allow_tasks = allow_scheduled_tasks.unwrap_or(false);
    let allow_services = allow_portable_services.unwrap_or(false);
    let mismatch_ids = allowed_os_mismatch_item_ids.unwrap_or_default();

    let dry_run =
        tauri::async_runtime::spawn_blocking(move || -> Result<GuiDryRunReport, String> {
            let dir = validated_dir;
            let header = read_vault_header(&dir).map_err(ipc_err_from_backup)?;
            ensure_no_encryption_downgrade(&header, key_buf.as_ref())?;
            let parsed_key = parse_optional_recovery_key(key_buf.as_ref())?;
            let inspection =
                core_inspect_backup(&dir, parsed_key.as_ref()).map_err(ipc_err_from_backup)?;
            let crypto = unlock_crypto_if_encrypted(&inspection.vault_header, parsed_key.as_ref())?;

            let current_os = detect_os_info();
            let resolver = WindowsPathResolver::detect();

            let selected_set: BTreeSet<&str> =
                selected_item_ids.iter().map(String::as_str).collect();
            let proc_queries: Vec<String> = inspection
                .manifest
                .entries
                .iter()
                .filter(|e| selected_set.contains(e.item_id.as_str()))
                .flat_map(|e| e.process_names.iter().cloned())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let running_processes: Vec<String> = find_running_processes(&proc_queries)
                .into_iter()
                .map(|p| p.name)
                .collect();

            let selected_settings_entries: Vec<&ManifestEntry> = inspection
                .manifest
                .entries
                .iter()
                .filter(|e| {
                    selected_set.contains(e.item_id.as_str())
                        && (is_windows_settings_metadata_entry(e)
                            || is_portable_services_metadata_entry(e))
                })
                .collect();
            let (settings_bundle, _) = load_combined_settings_bundle(
                &inspection.backup_dir,
                inspection.manifest.encrypted,
                &selected_settings_entries,
                crypto.as_ref(),
                &current_os,
                allow_os_mismatch,
                &mismatch_ids,
                false,
            );

            let options = build_settings_apply_options(
                allow_os_mismatch,
                skip_admin,
                allow_startup,
                allow_tasks,
                allow_services,
                false,
                &mismatch_ids,
            );

            Ok(build_restore_dry_run_with_options(
                &inspection.manifest,
                &current_os,
                &selected_item_ids,
                &selected_package_ids,
                include_runtimes,
                &options,
                &running_processes,
                &resolver,
                settings_bundle.as_ref(),
            ))
        })
        .await
        .map_err(|e| ipc_err("task_join_error", e.to_string()))??;

    state.authorize_backup_dir(&auth_dir);
    let target_paths: Vec<PathBuf> = dry_run
        .report
        .items
        .iter()
        .filter_map(|item| validate_absolute_target_path(&item.resolved_target).ok())
        .collect();
    state.authorize_lock_check_paths(target_paths);
    Ok(dry_run)
}

#[allow(clippy::too_many_arguments)]
fn run_core_restore_subset(
    app: &AppHandle,
    backup_dir: &Path,
    manifest: &Manifest,
    current_os: &OsInfo,
    crypto: Option<&VaultCrypto>,
    entry_ids: Vec<String>,
    skip_admin: bool,
    allow_os_mismatch: bool,
    resolver: &WindowsPathResolver,
    pending_queue: &mut PendingQueue,
    rollback_journal: &RollbackJournal,
    cancel_token: &AtomicBool,
) -> Result<RestoreResult, String> {
    let selection = RestoreSelection {
        phases: Vec::new(),
        item_ids: Vec::new(),
        entry_ids,
        skip_admin,
        running_processes: Vec::new(),
    };
    let last_emit = Mutex::new(Instant::now() - PROGRESS_EMIT_INTERVAL);
    let app_for_cb = app.clone();
    core_execute_restore(
        backup_dir,
        manifest,
        current_os,
        crypto,
        &selection,
        allow_os_mismatch,
        resolver,
        pending_queue,
        rollback_journal,
        cancel_token,
        &move |progress| {
            let should_emit = if progress.files_processed <= 1
                || progress.files_processed >= progress.total_files
            {
                true
            } else if let Ok(mut guard) = last_emit.lock() {
                if guard.elapsed() >= PROGRESS_EMIT_INTERVAL {
                    *guard = Instant::now();
                    true
                } else {
                    false
                }
            } else {
                false
            };

            if should_emit {
                let _ = app_for_cb.emit(
                    "reclaim://restore-progress",
                    RestoreProgressEvent {
                        stage: "restoring".to_string(),
                        phase: progress.phase,
                        current_item: progress.current_item,
                        current_target: progress.current_target,
                        files_processed: progress.files_processed,
                        total_files: progress.total_files,
                        bytes_processed: progress.bytes_processed,
                    },
                );
            }
        },
    )
    .map_err(ipc_err_from_restore)
}

struct PrimaryRollbackSessionGuard {
    journal: RollbackJournal,
    session: RollbackSession,
    rollback_lock: Arc<Mutex<()>>,
    finalized: bool,
}

impl PrimaryRollbackSessionGuard {
    fn create(
        journal: RollbackJournal,
        backup_id: &str,
        backup_dir: &Path,
        rollback_lock: Arc<Mutex<()>>,
    ) -> Result<Self, String> {
        let session = {
            let _guard = rollback_lock
                .lock()
                .map_err(|_| ipc_err("state_poisoned", "rollback lock poisoned"))?;
            journal
                .create_session(backup_id, backup_dir)
                .map_err(|e| ipc_err("rollback_error", e.to_string()))?
        };
        Ok(Self {
            journal,
            session,
            rollback_lock,
            finalized: false,
        })
    }

    fn persist(&self, warnings: &mut Vec<String>) {
        if self.session.modules.is_empty() {
            return;
        }
        if let Ok(_guard) = self.rollback_lock.lock() {
            if let Err(err) = self.journal.save_session(&self.session) {
                warnings.push(format!("failed to save rollback session: {err}"));
            }
        }
    }

    fn absorb(&mut self, sub_session_id: &str) -> Result<(), String> {
        let _guard = self
            .rollback_lock
            .lock()
            .map_err(|_| ipc_err("state_poisoned", "rollback lock poisoned"))?;
        absorb_rollback_subsession(&self.journal, &mut self.session, sub_session_id)
    }

    fn finish(mut self, warnings: &mut Vec<String>) -> Option<String> {
        self.finalized = true;
        let _guard = self.rollback_lock.lock().ok();
        if !self.session.modules.is_empty() {
            if let Err(err) = self.journal.save_session(&self.session) {
                warnings.push(format!("failed to save rollback session: {err}"));
                if self.journal.load_session(&self.session.session_id).is_ok() {
                    return Some(self.session.session_id.clone());
                }
                return None;
            }
            Some(self.session.session_id.clone())
        } else {
            let _ = fs::remove_dir_all(self.journal.session_dir(&self.session.session_id));
            None
        }
    }
}

impl Drop for PrimaryRollbackSessionGuard {
    fn drop(&mut self) {
        if self.finalized {
            return;
        }
        let _guard = self.rollback_lock.lock().ok();
        if !self.session.modules.is_empty() {
            let _ = self.journal.save_session(&self.session);
        } else {
            let _ = fs::remove_dir_all(self.journal.session_dir(&self.session.session_id));
        }
    }
}

fn validate_restore_remaps(remaps: &BTreeMap<String, String>) -> Result<(), String> {
    for target in remaps.values() {
        let validated = validate_absolute_target_path(target)
            .map_err(|msg| ipc_err("invalid_path", format!("unsafe remap target: {msg}")))?;
        validate_safe_restore_target(&validated)
            .map_err(|msg| ipc_err("invalid_path", format!("unsafe remap target: {msg}")))?;
    }
    Ok(())
}

fn extract_ipc_error_message(raw_err: &str) -> String {
    serde_json::from_str::<serde_json::Value>(raw_err)
        .ok()
        .and_then(|v| v.get("message").and_then(|m| m.as_str()).map(String::from))
        .unwrap_or_else(|| raw_err.to_string())
}

fn build_elevated_remap_for_pending(
    original_token: &str,
    remapped_target: &str,
) -> Result<Option<(String, String)>, String> {
    let trimmed = original_token.trim();
    let Some(rest_after_open) = trimmed.strip_prefix('{') else {
        if trimmed.eq_ignore_ascii_case(remapped_target.trim()) {
            return Ok(None);
        }
        return Err(format!(
            "cannot remap literal admin restore target '{trimmed}' via elevated worker"
        ));
    };
    let Some((token_name, after_close)) = rest_after_open.split_once('}') else {
        return Err(format!("malformed restore target token '{original_token}'"));
    };
    let suffix = after_close.trim_start_matches(['\\', '/']);
    let target_norm = remapped_target
        .trim()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_string();
    let mapped_base = if suffix.is_empty() {
        target_norm
    } else {
        let suffix_norm = suffix.replace('/', "\\");
        let suffix_lower = format!("\\{}", suffix_norm.to_ascii_lowercase());
        if target_norm.to_ascii_lowercase().ends_with(&suffix_lower) {
            let cut = target_norm.len().saturating_sub(suffix_lower.len());
            let base = &target_norm[..cut];
            if base.len() == 2 && base.ends_with(':') {
                format!("{base}\\")
            } else {
                base.to_string()
            }
        } else {
            target_norm
        }
    };
    Ok(Some((token_name.to_string(), mapped_base)))
}

#[tauri::command]
pub async fn execute_restore(
    app: AppHandle,
    state: State<'_, AppState>,
    mut request: GuiRestoreRequest,
) -> Result<GuiRestoreResponse, String> {
    let key_buf = request.recovery_key.take().map(Zeroizing::new);
    let backup_dir_str = std::mem::take(&mut request.backup_dir);
    let selected_item_ids = std::mem::take(&mut request.selected_item_ids);
    let selected_package_ids = std::mem::take(&mut request.selected_package_ids);
    let include_runtimes = request.include_runtimes;
    let allow_os_mismatch = request.allow_os_mismatch;
    let skip_admin = request.skip_admin;
    let remaps = std::mem::take(&mut request.remaps);
    let allow_startup_entries = request.allow_startup_entries;
    let allow_scheduled_tasks = request.allow_scheduled_tasks;
    let allow_portable_services = request.allow_portable_services;
    let allow_auto_start_services = request.allow_auto_start_services;
    let allowed_os_mismatch_item_ids =
        normalize_os_mismatch_item_ids(&request.allowed_os_mismatch_item_ids);
    drop(request);

    let validated_dir = validate_ipc_local_path(&backup_dir_str, "backup_dir")?;
    if !state.is_backup_dir_authorized(&validated_dir) {
        return Err(ipc_err(
            "unauthorized_path",
            format!(
                "backup directory '{}' has not been inspected or authorized in this session",
                validated_dir.display()
            ),
        ));
    }
    validate_restore_remaps(&remaps)?;

    let (cancel_token, op_guard) = state.acquire_cancel_token()?;
    let pending_lock = state.pending_lock();
    let rollback_lock = state.rollback_lock();
    let app_clone = app.clone();

    tauri::async_runtime::spawn_blocking(move || -> Result<GuiRestoreResponse, String> {
        let _op_guard = op_guard;
        let dir = validated_dir;
        let header = read_vault_header(&dir).map_err(ipc_err_from_backup)?;
        ensure_no_encryption_downgrade(&header, key_buf.as_ref())?;
        let parsed_key = parse_optional_recovery_key(key_buf.as_ref())?;
        let inspection =
            core_inspect_backup(&dir, parsed_key.as_ref()).map_err(ipc_err_from_backup)?;
        let crypto = unlock_crypto_if_encrypted(&inspection.vault_header, parsed_key.as_ref())?;

        let current_os = detect_os_info();
        let build_resolver = |remap_map: &BTreeMap<String, String>| {
            let mut r = WindowsPathResolver::detect();
            for (token, target) in remap_map {
                r = r.with_remap(token.clone(), PathBuf::from(target));
            }
            r
        };
        let mut resolver = build_resolver(&remaps);

        let _ = app_clone.emit(
            "reclaim://restore-progress",
            RestoreProgressEvent {
                stage: "preparing".to_string(),
                phase: 1,
                current_item: String::new(),
                current_target: String::new(),
                files_processed: 0,
                total_files: 0,
                bytes_processed: 0,
            },
        );

        let selected_set: BTreeSet<&str> = selected_item_ids.iter().map(String::as_str).collect();
        let matching_entries: Vec<&ManifestEntry> = inspection
            .manifest
            .entries
            .iter()
            .filter(|e| selected_set.contains(e.item_id.as_str()))
            .collect();

        let pkg_set: BTreeSet<&str> = selected_package_ids.iter().map(String::as_str).collect();
        let selected_packages: Vec<PackageEntry> = inspection
            .manifest
            .packages
            .iter()
            .filter(|p| package_matches_selection(p, &pkg_set))
            .cloned()
            .collect();

        let entry_os_allowed = |e: &ManifestEntry| {
            e.os_compat.is_compatible_with(&current_os)
                || is_os_mismatch_allowed_for_entry(
                    &e.item_id,
                    e.os_compat,
                    allow_os_mismatch,
                    &allowed_os_mismatch_item_ids,
                )
        };

        let net_entry_opt = matching_entries
            .iter()
            .copied()
            .find(|e| is_network_bundle_metadata_entry(e))
            .filter(|e| entry_os_allowed(e));

        let mut elevated_applied = false;
        let mut elevated_warnings = Vec::new();
        let mut skipped_admin_set = BTreeSet::new();

        let metadata_os_mismatches = matching_entries
            .iter()
            .filter(|e| {
                (is_windows_settings_metadata_entry(e) || is_portable_services_metadata_entry(e))
                    && !entry_os_allowed(e)
            })
            .count();

        let (ws_bundle_opt, ws_load_warnings) = load_combined_settings_bundle(
            &inspection.backup_dir,
            inspection.manifest.encrypted,
            &matching_entries,
            crypto.as_ref(),
            &current_os,
            allow_os_mismatch,
            &allowed_os_mismatch_item_ids,
            true,
        );
        elevated_warnings.extend(ws_load_warnings);

        let elevated_process = is_elevated();
        let p_path = pending_queue_path();
        let rb_root = rollback_root_dir();
        let mut pending_queue = {
            let _p_guard = pending_lock
                .lock()
                .map_err(|_| ipc_err("state_poisoned", "pending lock poisoned"))?;
            PendingQueue::load(&p_path)
                .map_err(|e| ipc_err("pending_load_failed", e.to_string()))?
        };
        let rollback_journal = RollbackJournal::new(&rb_root);
        let mut session_guard = PrimaryRollbackSessionGuard::create(
            rollback_journal.clone(),
            &inspection.manifest.backup_id,
            &inspection.backup_dir,
            Arc::clone(&rollback_lock),
        )?;

        let mut total_result = RestoreResult {
            session_id: String::new(),
            created_files: 0,
            overwritten_files: 0,
            enqueued_pending: 0,
            skipped_os_mismatch: metadata_os_mismatches,
            skipped_admin: 0,
            bytes_restored: 0,
        };
        let mut admin_file_session_id: Option<String> = None;

        let file_entries: Vec<&ManifestEntry> = matching_entries
            .iter()
            .copied()
            .filter(|e| {
                !is_windows_settings_metadata_entry(e)
                    && !is_portable_services_metadata_entry(e)
                    && !is_network_bundle_metadata_entry(e)
            })
            .collect();

        let phase1_user_entries: Vec<&ManifestEntry> = file_entries
            .iter()
            .copied()
            .filter(|e| e.restore_phase == 1 && !e.requires_admin)
            .collect();
        let phase1_admin_entries: Vec<&ManifestEntry> = file_entries
            .iter()
            .copied()
            .filter(|e| e.restore_phase == 1 && e.requires_admin)
            .collect();

        if !phase1_user_entries.is_empty() {
            let mut allowed_ids = Vec::new();
            for e in &phase1_user_entries {
                if entry_os_allowed(e) {
                    allowed_ids.push(e.id.clone());
                } else {
                    total_result.skipped_os_mismatch += 1;
                }
            }
            if !allowed_ids.is_empty() {
                let part = {
                    let _p_guard = pending_lock
                        .lock()
                        .map_err(|_| ipc_err("state_poisoned", "pending lock poisoned"))?;
                    run_core_restore_subset(
                        &app_clone,
                        &inspection.backup_dir,
                        &inspection.manifest,
                        &current_os,
                        crypto.as_ref(),
                        allowed_ids,
                        true,
                        true,
                        &resolver,
                        &mut pending_queue,
                        &rollback_journal,
                        &cancel_token,
                    )
                }?;
                session_guard.absorb(&part.session_id)?;
                merge_restore_result(&mut total_result, &part);
            }
        }

        if !phase1_admin_entries.is_empty() {
            let mut allowed_entries = Vec::new();
            for e in &phase1_admin_entries {
                if entry_os_allowed(e) {
                    allowed_entries.push(*e);
                } else {
                    total_result.skipped_os_mismatch += 1;
                }
            }
            if !allowed_entries.is_empty() {
                if skip_admin {
                    for e in &allowed_entries {
                        skipped_admin_set.insert(e.item_id.clone());
                        total_result.skipped_admin += 1;
                    }
                } else if elevated_process {
                    let ids = allowed_entries.iter().map(|e| e.id.clone()).collect();
                    let part = {
                        let _p_guard = pending_lock
                            .lock()
                            .map_err(|_| ipc_err("state_poisoned", "pending lock poisoned"))?;
                        run_core_restore_subset(
                            &app_clone,
                            &inspection.backup_dir,
                            &inspection.manifest,
                            &current_os,
                            crypto.as_ref(),
                            ids,
                            false,
                            true,
                            &resolver,
                            &mut pending_queue,
                            &rollback_journal,
                            &cancel_token,
                        )
                    }?;
                    elevated_applied = true;
                    session_guard.absorb(&part.session_id)?;
                    merge_restore_result(&mut total_result, &part);
                } else if let Some(cli_exe) = find_companion_cli_exe() {
                    let ids: Vec<String> = allowed_entries.iter().map(|e| e.id.clone()).collect();
                    let needs_mismatch_override = allow_os_mismatch
                        || allowed_entries
                            .iter()
                            .any(|e| !e.os_compat.is_compatible_with(&current_os));
                    let worker_res = {
                        let _p_guard = pending_lock
                            .lock()
                            .map_err(|_| ipc_err("state_poisoned", "pending lock poisoned"))?;
                        let res = run_elevated_worker(
                            &cli_exe,
                            ElevatedAction::RestoreAdminFiles {
                                backup_dir: inspection.backup_dir.to_string_lossy().into_owned(),
                                recovery_key: key_buf
                                    .as_ref()
                                    .map(|k| k.as_str().to_string())
                                    .filter(|s| !s.trim().is_empty()),
                                entry_ids: ids,
                                remaps: remaps.clone(),
                                allow_os_mismatch: needs_mismatch_override,
                            },
                        );
                        if let Ok(reloaded) = PendingQueue::load(&p_path) {
                            pending_queue = reloaded;
                        }
                        res
                    };
                    match worker_res {
                        Ok(resp) => {
                            elevated_applied = true;
                            if let Some(val) = resp.result {
                                match serde_json::from_value::<RestoreResult>(val) {
                                    Ok(part) => {
                                        if admin_file_session_id.is_none()
                                            && (part.created_files > 0
                                                || part.overwritten_files > 0)
                                        {
                                            admin_file_session_id = Some(part.session_id.clone());
                                        }
                                        merge_restore_result(&mut total_result, &part);
                                    }
                                    Err(err) => {
                                        elevated_warnings.push(format!(
                                            "failed to parse Phase 1 elevated file restore report: {err}"
                                        ));
                                    }
                                }
                            }
                        }
                        Err(err) => {
                            elevated_warnings.push(err.to_string());
                            for e in &allowed_entries {
                                skipped_admin_set.insert(e.item_id.clone());
                                total_result.skipped_admin += 1;
                            }
                        }
                    }
                } else {
                    elevated_warnings.push(
                        "reclaim-cli.exe not found; Phase 1 admin-protected files skipped"
                            .to_string(),
                    );
                    for e in &allowed_entries {
                        skipped_admin_set.insert(e.item_id.clone());
                        total_result.skipped_admin += 1;
                    }
                }
            }
        }

        if allow_portable_services {
            if let Some(ref full_bundle) = ws_bundle_opt {
                if !full_bundle.portable_services.is_empty() {
                    if cancel_token.load(Ordering::Relaxed) {
                        return Err(ipc_err("cancelled", "restore cancelled"));
                    }
                    let _ = app_clone.emit(
                        "reclaim://restore-progress",
                        RestoreProgressEvent {
                            stage: "settings".to_string(),
                            phase: 1,
                            current_item: "Portable Services".to_string(),
                            current_target: String::new(),
                            files_processed: 0,
                            total_files: full_bundle.portable_services.len() as u64,
                            bytes_processed: total_result.bytes_restored,
                        },
                    );

                    let phase1_bundle = WindowsSettingsBundle {
                        source_os: full_bundle.source_os.clone(),
                        portable_services: full_bundle.portable_services.clone(),
                        ..WindowsSettingsBundle::default()
                    };
                    let phase1_options = build_settings_apply_options(
                        allow_os_mismatch,
                        skip_admin,
                        false,
                        false,
                        true,
                        allow_auto_start_services,
                        &allowed_os_mismatch_item_ids,
                    );

                    if skip_admin {
                        for svc in &phase1_bundle.portable_services {
                            skipped_admin_set.insert(format!(
                                "portable_service_{}",
                                svc.service_name.to_ascii_lowercase()
                            ));
                        }
                    } else if elevated_process {
                        let report = apply_windows_settings_with_options(
                            &phase1_bundle,
                            &current_os,
                            phase1_options,
                            None,
                            Some((&rollback_journal, &mut session_guard.session)),
                        );
                        elevated_applied = true;
                        elevated_warnings.extend(report.warnings);
                        elevated_warnings.extend(report.errors);
                        session_guard.persist(&mut elevated_warnings);
                    } else if let Some(cli_exe) = find_companion_cli_exe() {
                        match run_elevated_worker_for_session(
                            &cli_exe,
                            ElevatedAction::ApplySystemSettingsWithOptions {
                                bundle: Box::new(phase1_bundle),
                                options: phase1_options,
                            },
                            Some(session_guard.session.session_id.clone()),
                        ) {
                            Ok(resp) => {
                                elevated_applied = true;
                                if let Some(val) = resp.result {
                                    if let Ok(report) =
                                        serde_json::from_value::<SettingsApplyReport>(val)
                                    {
                                        elevated_warnings.extend(report.warnings);
                                        elevated_warnings.extend(report.errors);
                                    }
                                }
                                merge_rollback_modules(
                                    &mut session_guard.session,
                                    resp.rollback_modules,
                                    resp.rollback_operations,
                                    "portable_services",
                                    "Portable Services",
                                    1,
                                );
                                session_guard.persist(&mut elevated_warnings);
                            }
                            Err(err) => {
                                elevated_warnings.push(err.to_string());
                                for svc in &full_bundle.portable_services {
                                    skipped_admin_set.insert(format!(
                                        "portable_service_{}",
                                        svc.service_name.to_ascii_lowercase()
                                    ));
                                }
                            }
                        }
                    } else {
                        elevated_warnings.push(
                            "reclaim-cli.exe not found; Phase 1 portable services skipped"
                                .to_string(),
                        );
                        for svc in &full_bundle.portable_services {
                            skipped_admin_set.insert(format!(
                                "portable_service_{}",
                                svc.service_name.to_ascii_lowercase()
                            ));
                        }
                    }
                }
            }
        }

        if cancel_token.load(Ordering::Relaxed) {
            return Err(ipc_err("cancelled", "restore cancelled"));
        }

        let mut package_report: Option<PackageRestoreReport> = None;
        let elevated_pkgs: Vec<PackageEntry> = selected_packages
            .iter()
            .filter(|p| p.requires_admin && is_elevated_allowed_package_source(p.source))
            .cloned()
            .collect();
        let user_pkgs: Vec<PackageEntry> = selected_packages
            .iter()
            .filter(|p| !(p.requires_admin && is_elevated_allowed_package_source(p.source)))
            .cloned()
            .collect();
        let run_runtimes = include_runtimes && !skip_admin;

        if skip_admin {
            for pkg in &elevated_pkgs {
                skipped_admin_set.insert(pkg.id.clone());
            }
            if include_runtimes {
                skipped_admin_set.insert("essential_runtimes".to_string());
            }
        } else if !elevated_pkgs.is_empty() || run_runtimes {
            let _ = app_clone.emit(
                "reclaim://restore-progress",
                RestoreProgressEvent {
                    stage: "packages".to_string(),
                    phase: 2,
                    current_item: "Elevated Packages & Runtimes".to_string(),
                    current_target: String::new(),
                    files_processed: 0,
                    total_files: elevated_pkgs.len() as u64,
                    bytes_processed: total_result.bytes_restored,
                },
            );
            if elevated_process {
                let app_pkg = app_clone.clone();
                let total_pkgs = elevated_pkgs.len() as u64;
                let installed_so_far = AtomicU64::new(0);
                let restored_bytes = total_result.bytes_restored;
                match install_elevated_packages(&elevated_pkgs, run_runtimes, &|msg| {
                    let count = installed_so_far.fetch_add(1, Ordering::Relaxed) + 1;
                    let _ = app_pkg.emit(
                        "reclaim://restore-progress",
                        RestoreProgressEvent {
                            stage: "packages".to_string(),
                            phase: 2,
                            current_item: msg.to_string(),
                            current_target: String::new(),
                            files_processed: count,
                            total_files: total_pkgs,
                            bytes_processed: restored_bytes,
                        },
                    );
                }) {
                    Ok(rep) => {
                        elevated_applied = true;
                        merge_package_reports(&mut package_report, rep);
                    }
                    Err(err) => {
                        elevated_warnings.push(err);
                    }
                }
            } else if let Some(cli_exe) = find_companion_cli_exe() {
                match run_elevated_worker(
                    &cli_exe,
                    ElevatedAction::InstallElevatedPackages {
                        packages: elevated_pkgs.clone(),
                        include_runtimes: run_runtimes,
                    },
                ) {
                    Ok(resp) => {
                        elevated_applied = true;
                        if let Some(val) = resp.result {
                            match serde_json::from_value::<PackageRestoreReport>(val) {
                                Ok(rep) => merge_package_reports(&mut package_report, rep),
                                Err(err) => {
                                    elevated_warnings.push(format!(
                                        "failed to parse elevated package report: {err}"
                                    ));
                                }
                            }
                        }
                    }
                    Err(err) => {
                        elevated_warnings.push(err.to_string());
                        for pkg in &elevated_pkgs {
                            skipped_admin_set.insert(pkg.id.clone());
                        }
                        if run_runtimes {
                            skipped_admin_set.insert("essential_runtimes".to_string());
                        }
                    }
                }
            } else {
                elevated_warnings.push(
                    "reclaim-cli.exe not found; elevated packages and runtimes skipped".to_string(),
                );
                for pkg in &elevated_pkgs {
                    skipped_admin_set.insert(pkg.id.clone());
                }
                if run_runtimes {
                    skipped_admin_set.insert("essential_runtimes".to_string());
                }
            }
        }

        if !user_pkgs.is_empty() {
            if cancel_token.load(Ordering::Relaxed) {
                return Err(ipc_err("cancelled", "restore cancelled"));
            }
            let app_pkg = app_clone.clone();
            let total_pkgs = user_pkgs.len() as u64;
            let installed_so_far = AtomicU64::new(0);
            let restored_bytes = total_result.bytes_restored;
            let rep = install_selected_packages(&user_pkgs, false, &|msg| {
                let count = installed_so_far.fetch_add(1, Ordering::Relaxed) + 1;
                let _ = app_pkg.emit(
                    "reclaim://restore-progress",
                    RestoreProgressEvent {
                        stage: "packages".to_string(),
                        phase: 2,
                        current_item: msg.to_string(),
                        current_target: String::new(),
                        files_processed: count,
                        total_files: total_pkgs,
                        bytes_processed: restored_bytes,
                    },
                );
            });
            merge_package_reports(&mut package_report, rep);
        }

        if package_report.is_some() {
            resolver = build_resolver(&remaps);
        }

        if cancel_token.load(Ordering::Relaxed) {
            return Err(ipc_err("cancelled", "restore cancelled"));
        }

        let phase3_6_user_entries: Vec<&ManifestEntry> = file_entries
            .iter()
            .copied()
            .filter(|e| e.restore_phase != 1 && !e.requires_admin)
            .collect();

        if !phase3_6_user_entries.is_empty() {
            let mut allowed_ids = Vec::new();
            for e in &phase3_6_user_entries {
                if entry_os_allowed(e) {
                    allowed_ids.push(e.id.clone());
                } else {
                    total_result.skipped_os_mismatch += 1;
                }
            }
            if !allowed_ids.is_empty() {
                let part = {
                    let _p_guard = pending_lock
                        .lock()
                        .map_err(|_| ipc_err("state_poisoned", "pending lock poisoned"))?;
                    run_core_restore_subset(
                        &app_clone,
                        &inspection.backup_dir,
                        &inspection.manifest,
                        &current_os,
                        crypto.as_ref(),
                        allowed_ids,
                        true,
                        true,
                        &resolver,
                        &mut pending_queue,
                        &rollback_journal,
                        &cancel_token,
                    )
                }?;
                session_guard.absorb(&part.session_id)?;
                merge_restore_result(&mut total_result, &part);
            }
        }

        let mut hosts_applied_by_settings = false;
        if let Some(full_bundle) = ws_bundle_opt {
            let mut phase3_bundle = full_bundle;
            phase3_bundle.portable_services.clear();

            if !is_windows_settings_bundle_empty(&phase3_bundle) {
                if cancel_token.load(Ordering::Relaxed) {
                    return Err(ipc_err("cancelled", "restore cancelled"));
                }
                let _ = app_clone.emit(
                    "reclaim://restore-progress",
                    RestoreProgressEvent {
                        stage: "settings".to_string(),
                        phase: 3,
                        current_item: "Windows Settings".to_string(),
                        current_target: String::new(),
                        files_processed: 0,
                        total_files: 1,
                        bytes_processed: total_result.bytes_restored,
                    },
                );

                let phase3_options = build_settings_apply_options(
                    allow_os_mismatch,
                    skip_admin,
                    allow_startup_entries,
                    allow_scheduled_tasks,
                    false,
                    false,
                    &allowed_os_mismatch_item_ids,
                );
                let bundle_requires_admin = windows_settings_bundle_requires_admin_with_options(
                    &phase3_bundle,
                    &phase3_options,
                    &current_os,
                );

                if skip_admin || elevated_process || !bundle_requires_admin {
                    let mut local_options = phase3_options.clone();
                    local_options.skip_admin = skip_admin || !elevated_process;
                    let report = apply_windows_settings_with_options(
                        &phase3_bundle,
                        &current_os,
                        local_options,
                        None,
                        Some((&rollback_journal, &mut session_guard.session)),
                    );
                    hosts_applied_by_settings = report.applied_hosts;
                    if elevated_process && !skip_admin && bundle_requires_admin {
                        elevated_applied = true;
                    }
                    if skip_admin {
                        for skipped in &report.skipped_admin {
                            skipped_admin_set.insert(skipped.clone());
                        }
                    }
                    elevated_warnings.extend(report.warnings);
                    elevated_warnings.extend(report.errors);
                    session_guard.persist(&mut elevated_warnings);
                } else if let Some(cli_exe) = find_companion_cli_exe() {
                    match run_elevated_worker_for_session(
                        &cli_exe,
                        ElevatedAction::ApplySystemSettingsWithOptions {
                            bundle: Box::new(phase3_bundle.clone()),
                            options: phase3_options.clone(),
                        },
                        Some(session_guard.session.session_id.clone()),
                    ) {
                        Ok(resp) => {
                            elevated_applied = true;
                            if let Some(val) = resp.result {
                                match serde_json::from_value::<SettingsApplyReport>(val) {
                                    Ok(report) => {
                                        hosts_applied_by_settings = report.applied_hosts;
                                        elevated_warnings.extend(report.warnings);
                                        elevated_warnings.extend(report.errors);
                                    }
                                    Err(err) => {
                                        elevated_warnings.push(format!(
                                            "failed to parse elevated settings report: {err}"
                                        ));
                                    }
                                }
                            }
                            merge_rollback_modules(
                                &mut session_guard.session,
                                resp.rollback_modules,
                                resp.rollback_operations,
                                "windows_settings_elevated",
                                "Windows Settings (Elevated)",
                                3,
                            );
                            session_guard.persist(&mut elevated_warnings);
                        }
                        Err(err) => {
                            elevated_warnings.push(err.to_string());
                            let mut fallback_options = phase3_options.clone();
                            fallback_options.skip_admin = true;
                            let fallback_report = apply_windows_settings_with_options(
                                &phase3_bundle,
                                &current_os,
                                fallback_options,
                                None,
                                Some((&rollback_journal, &mut session_guard.session)),
                            );
                            if fallback_report.skipped_admin.is_empty() {
                                skipped_admin_set.insert("windows_settings_bundle".to_string());
                            } else {
                                for skipped in &fallback_report.skipped_admin {
                                    skipped_admin_set.insert(skipped.clone());
                                }
                            }
                            elevated_warnings.extend(fallback_report.warnings);
                            elevated_warnings.extend(fallback_report.errors);
                            session_guard.persist(&mut elevated_warnings);
                        }
                    }
                } else {
                    elevated_warnings.push(
                        "reclaim-cli.exe not found; applying non-admin Windows settings locally and skipping elevated settings".to_string(),
                    );
                    let mut fallback_options = phase3_options.clone();
                    fallback_options.skip_admin = true;
                    let fallback_report = apply_windows_settings_with_options(
                        &phase3_bundle,
                        &current_os,
                        fallback_options,
                        None,
                        Some((&rollback_journal, &mut session_guard.session)),
                    );
                    if fallback_report.skipped_admin.is_empty() {
                        skipped_admin_set.insert("windows_settings_bundle".to_string());
                    } else {
                        for skipped in &fallback_report.skipped_admin {
                            skipped_admin_set.insert(skipped.clone());
                        }
                    }
                    elevated_warnings.extend(fallback_report.warnings);
                    elevated_warnings.extend(fallback_report.errors);
                    session_guard.persist(&mut elevated_warnings);
                }
            }
        }

        if let Some(net_entry) = net_entry_opt {
            if cancel_token.load(Ordering::Relaxed) {
                return Err(ipc_err("cancelled", "restore cancelled"));
            }
            if skip_admin {
                skipped_admin_set.insert("network_vpn_profiles".to_string());
            } else {
                match read_manifest_entry_bytes(
                    &inspection.backup_dir,
                    inspection.manifest.encrypted,
                    net_entry,
                    crypto.as_ref(),
                ) {
                    Ok(raw_bytes) => {
                        let secret_buf = Zeroizing::new(raw_bytes);
                        match serde_json::from_slice::<NetworkBundle>(&secret_buf) {
                            Ok(net_bundle) => {
                                if !net_bundle.wifi_profiles.is_empty()
                                    || !net_bundle.dns_configs.is_empty()
                                {
                                    let _ = app_clone.emit(
                                        "reclaim://restore-progress",
                                        RestoreProgressEvent {
                                            stage: "settings".to_string(),
                                            phase: 3,
                                            current_item: "Network & Wi-Fi Profiles".to_string(),
                                            current_target: String::new(),
                                            files_processed: 0,
                                            total_files: (net_bundle.wifi_profiles.len()
                                                + net_bundle.dns_configs.len())
                                                as u64,
                                            bytes_processed: total_result.bytes_restored,
                                        },
                                    );

                                    if elevated_process {
                                        let report = apply_network_bundle(
                                            &net_bundle,
                                            false,
                                            Some((&rollback_journal, &mut session_guard.session)),
                                        );
                                        elevated_applied = true;
                                        elevated_warnings.extend(report.warnings);
                                        elevated_warnings.extend(report.errors);
                                        session_guard.persist(&mut elevated_warnings);
                                    } else if let Some(cli_exe) = find_companion_cli_exe() {
                                        match run_elevated_worker_for_session(
                                            &cli_exe,
                                            ElevatedAction::ApplyNetworkBundle {
                                                bundle: net_bundle,
                                            },
                                            Some(session_guard.session.session_id.clone()),
                                        ) {
                                            Ok(resp) => {
                                                elevated_applied = true;
                                                if let Some(val) = resp.result {
                                                    match serde_json::from_value::<NetworkApplyReport>(
                                                        val,
                                                    ) {
                                                        Ok(report) => {
                                                            elevated_warnings
                                                                .extend(report.warnings);
                                                            elevated_warnings.extend(report.errors);
                                                        }
                                                        Err(err) => {
                                                            elevated_warnings.push(format!(
                                                                "failed to parse network apply report: {err}"
                                                            ));
                                                        }
                                                    }
                                                }
                                                merge_rollback_modules(
                                                    &mut session_guard.session,
                                                    resp.rollback_modules,
                                                    resp.rollback_operations,
                                                    "network_vpn_profiles",
                                                    "Network & Wi-Fi Profiles",
                                                    3,
                                                );
                                                session_guard.persist(&mut elevated_warnings);
                                            }
                                            Err(err) => {
                                                elevated_warnings.push(err.to_string());
                                                skipped_admin_set
                                                    .insert("network_vpn_profiles".to_string());
                                            }
                                        }
                                    } else {
                                        elevated_warnings.push(
                                            "reclaim-cli.exe not found; Wi-Fi/DNS restore skipped"
                                                .to_string(),
                                        );
                                        skipped_admin_set
                                            .insert("network_vpn_profiles".to_string());
                                    }
                                }
                            }
                            Err(err) => {
                                elevated_warnings.push(format!(
                                    "failed to parse network profiles bundle: {err}"
                                ));
                            }
                        }
                    }
                    Err(err) => {
                        elevated_warnings.push(format!(
                            "failed to read network profiles bundle: {err}"
                        ));
                    }
                }
            }
        }

        let phase3_6_admin_entries: Vec<&ManifestEntry> = file_entries
            .iter()
            .copied()
            .filter(|e| {
                e.restore_phase != 1
                    && e.requires_admin
                    && !(e.item_id == "windows_hosts" && hosts_applied_by_settings)
            })
            .collect();

        if !phase3_6_admin_entries.is_empty() {
            if cancel_token.load(Ordering::Relaxed) {
                return Err(ipc_err("cancelled", "restore cancelled"));
            }
            let mut allowed_entries = Vec::new();
            for e in &phase3_6_admin_entries {
                if entry_os_allowed(e) {
                    allowed_entries.push(*e);
                } else {
                    total_result.skipped_os_mismatch += 1;
                }
            }
            if !allowed_entries.is_empty() {
                if skip_admin {
                    for e in &allowed_entries {
                        skipped_admin_set.insert(e.item_id.clone());
                        total_result.skipped_admin += 1;
                    }
                } else if elevated_process {
                    let ids = allowed_entries.iter().map(|e| e.id.clone()).collect();
                    let part = {
                        let _p_guard = pending_lock
                            .lock()
                            .map_err(|_| ipc_err("state_poisoned", "pending lock poisoned"))?;
                        run_core_restore_subset(
                            &app_clone,
                            &inspection.backup_dir,
                            &inspection.manifest,
                            &current_os,
                            crypto.as_ref(),
                            ids,
                            false,
                            true,
                            &resolver,
                            &mut pending_queue,
                            &rollback_journal,
                            &cancel_token,
                        )
                    }?;
                    elevated_applied = true;
                    session_guard.absorb(&part.session_id)?;
                    merge_restore_result(&mut total_result, &part);
                } else if let Some(cli_exe) = find_companion_cli_exe() {
                    let ids: Vec<String> = allowed_entries.iter().map(|e| e.id.clone()).collect();
                    let needs_mismatch_override = allow_os_mismatch
                        || allowed_entries
                            .iter()
                            .any(|e| !e.os_compat.is_compatible_with(&current_os));
                    let worker_res = {
                        let _p_guard = pending_lock
                            .lock()
                            .map_err(|_| ipc_err("state_poisoned", "pending lock poisoned"))?;
                        run_elevated_worker(
                            &cli_exe,
                            ElevatedAction::RestoreAdminFiles {
                                backup_dir: inspection.backup_dir.to_string_lossy().into_owned(),
                                recovery_key: key_buf
                                    .as_ref()
                                    .map(|k| k.as_str().to_string())
                                    .filter(|s| !s.trim().is_empty()),
                                entry_ids: ids,
                                remaps: remaps.clone(),
                                allow_os_mismatch: needs_mismatch_override,
                            },
                        )
                    };
                    match worker_res {
                        Ok(resp) => {
                            elevated_applied = true;
                            if let Some(val) = resp.result {
                                match serde_json::from_value::<RestoreResult>(val) {
                                    Ok(part) => {
                                        if admin_file_session_id.is_none()
                                            && (part.created_files > 0
                                                || part.overwritten_files > 0)
                                        {
                                            admin_file_session_id = Some(part.session_id.clone());
                                        }
                                        merge_restore_result(&mut total_result, &part);
                                    }
                                    Err(err) => {
                                        elevated_warnings.push(format!(
                                            "failed to parse elevated file restore report: {err}"
                                        ));
                                    }
                                }
                            }
                        }
                        Err(err) => {
                            elevated_warnings.push(err.to_string());
                            for e in &allowed_entries {
                                skipped_admin_set.insert(e.item_id.clone());
                                total_result.skipped_admin += 1;
                            }
                        }
                    }
                } else {
                    elevated_warnings.push(
                        "reclaim-cli.exe not found; admin-protected file restore skipped"
                            .to_string(),
                    );
                    for e in &allowed_entries {
                        skipped_admin_set.insert(e.item_id.clone());
                        total_result.skipped_admin += 1;
                    }
                }
            }
        }

        let obs_warnings = maybe_rewrite_obs_scenes(
            &inspection.manifest,
            &matching_entries,
            &current_os,
            allow_os_mismatch,
            &allowed_os_mismatch_item_ids,
            skip_admin,
            &remaps,
            &resolver,
            Some((&rollback_journal, &mut session_guard.session)),
        );
        elevated_warnings.extend(obs_warnings);
        session_guard.persist(&mut elevated_warnings);

        let saved_session_id = session_guard
            .finish(&mut elevated_warnings)
            .or(admin_file_session_id);
        total_result.session_id = saved_session_id.clone().unwrap_or_default();

        let skipped_admin_items: Vec<String> = skipped_admin_set.into_iter().collect();

        let _ = app_clone.emit(
            "reclaim://restore-progress",
            RestoreProgressEvent {
                stage: "complete".to_string(),
                phase: 6,
                current_item: String::new(),
                current_target: String::new(),
                files_processed: (total_result.created_files + total_result.overwritten_files)
                    as u64,
                total_files: (total_result.created_files + total_result.overwritten_files) as u64,
                bytes_processed: total_result.bytes_restored,
            },
        );

        let pending_count_added = total_result.enqueued_pending;

        Ok(GuiRestoreResponse {
            result: total_result,
            session_id: saved_session_id,
            package_report,
            elevated_applied,
            elevated_warnings,
            skipped_admin_items,
            pending_count_added,
        })
    })
    .await
    .map_err(|e| ipc_err("task_join_error", e.to_string()))?
}

#[tauri::command]
pub fn list_pending(state: State<'_, AppState>) -> Result<Vec<PendingEntry>, String> {
    let pending_lock = state.pending_lock();
    let _guard = pending_lock
        .lock()
        .map_err(|_| ipc_err("state_poisoned", "pending lock poisoned"))?;
    let queue = PendingQueue::load(&pending_queue_path())
        .map_err(|e| ipc_err("pending_error", e.to_string()))?;
    Ok(queue.entries().to_vec())
}

#[tauri::command]
pub fn rescan_pending(state: State<'_, AppState>) -> Result<Vec<PendingEntry>, String> {
    let pending_lock = state.pending_lock();
    let _guard = pending_lock
        .lock()
        .map_err(|_| ipc_err("state_poisoned", "pending lock poisoned"))?;
    let mut queue = PendingQueue::load(&pending_queue_path())
        .map_err(|e| ipc_err("pending_error", e.to_string()))?;
    let resolver = WindowsPathResolver::detect();
    queue.rescan(&resolver);
    queue
        .save()
        .map_err(|e| ipc_err("pending_error", e.to_string()))?;
    Ok(queue.entries().to_vec())
}

#[tauri::command]
pub fn remap_pending(
    state: State<'_, AppState>,
    id: String,
    new_path: String,
) -> Result<PendingEntry, String> {
    let trimmed = new_path.trim();
    if trimmed.is_empty() {
        return Err(ipc_err("invalid_path", "new_path must not be empty"));
    }
    let pending_lock = state.pending_lock();
    let _guard = pending_lock
        .lock()
        .map_err(|_| ipc_err("state_poisoned", "pending lock poisoned"))?;
    let mut queue = PendingQueue::load(&pending_queue_path())
        .map_err(|e| ipc_err("pending_error", e.to_string()))?;
    let updated = queue
        .remap(&id, trimmed.to_string())
        .map_err(|e| match e {
            PendingError::NotFound(_) => ipc_err("pending_not_found", e.to_string()),
            other => ipc_err("invalid_remap", other.to_string()),
        })?
        .clone();
    queue
        .save()
        .map_err(|e| ipc_err("pending_error", e.to_string()))?;
    Ok(updated)
}

struct PendingApplyContext<'a> {
    pending_path: &'a Path,
    rollback_root: &'a Path,
    resolver: &'a dyn PathTokenResolver,
    current_os: &'a OsInfo,
    elevated: bool,
    allow_os_mismatch: bool,
    skip_admin: bool,
    cli_exe: Option<&'a Path>,
}

fn remove_applied_ids_from_pending_file(
    pending_path: &Path,
    applied_ids: &[String],
) -> Result<PendingQueue, String> {
    let queue =
        PendingQueue::load(pending_path).map_err(|e| ipc_err("pending_error", e.to_string()))?;
    let applied_set: BTreeSet<&str> = applied_ids.iter().map(String::as_str).collect();
    let remaining: Vec<PendingEntry> = queue
        .entries()
        .iter()
        .filter(|e| !applied_set.contains(e.id.as_str()))
        .cloned()
        .collect();
    let bytes = serde_json::to_vec_pretty(&remaining)
        .map_err(|e| ipc_err("pending_error", e.to_string()))?;
    atomic_write_bytes(pending_path, &bytes)
        .map_err(|e| ipc_err("pending_error", e.to_string()))?;
    PendingQueue::load(pending_path).map_err(|e| ipc_err("pending_error", e.to_string()))
}

fn apply_pending_with_context(
    ctx: &PendingApplyContext<'_>,
    ids: Vec<String>,
    backup_dir: Option<String>,
    key_buf: Option<&Zeroizing<String>>,
) -> Result<PendingApplySummary, String> {
    let override_dir = match backup_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(validate_ipc_local_path(raw, "backup_dir")?),
        None => None,
    };

    let mut queue = PendingQueue::load(ctx.pending_path)
        .map_err(|e| ipc_err("pending_error", e.to_string()))?;
    queue.rescan(ctx.resolver);

    let parsed_key = parse_optional_recovery_key(key_buf)?;
    let filter_set: BTreeSet<String> = ids.into_iter().collect();

    let journal = RollbackJournal::new(ctx.rollback_root.to_path_buf());
    let mut applied_ids = Vec::new();
    let mut skipped_not_ready = 0usize;
    let mut failed = Vec::new();

    let mut grouped: BTreeMap<(String, PathBuf), Vec<String>> = BTreeMap::new();
    for entry in queue.entries() {
        let targeted = filter_set.is_empty() || filter_set.contains(&entry.id);
        if !targeted {
            continue;
        }
        if !entry.ready {
            skipped_not_ready += 1;
            continue;
        }
        let effective_dir = match &override_dir {
            Some(dir) => dir.clone(),
            None => match validate_ipc_local_path(&entry.backup_dir, "backup_dir") {
                Ok(dir) => dir,
                Err(err) => {
                    failed.push(PendingApplyFailure {
                        pending_id: entry.id.clone(),
                        item_id: entry.item_id.clone(),
                        message: extract_ipc_error_message(&err),
                    });
                    continue;
                }
            },
        };
        grouped
            .entry((entry.backup_id.clone(), effective_dir))
            .or_default()
            .push(entry.id.clone());
    }

    let mut local_queue_dirty = false;

    for ((_bid, effective_dir), group_entry_ids) in grouped {
        let header = match read_vault_header(&effective_dir) {
            Ok(h) => h,
            Err(err) => {
                for pid in &group_entry_ids {
                    let item_id = queue
                        .entries()
                        .iter()
                        .find(|e| &e.id == pid)
                        .map(|e| e.item_id.clone())
                        .unwrap_or_default();
                    failed.push(PendingApplyFailure {
                        pending_id: pid.clone(),
                        item_id,
                        message: err.to_string(),
                    });
                }
                continue;
            }
        };

        let group_key = if header.encrypted {
            parsed_key.as_ref()
        } else {
            let any_expected_encrypted = group_entry_ids.iter().any(|pid| {
                queue
                    .entries()
                    .iter()
                    .find(|e| &e.id == pid)
                    .and_then(|e| e.encrypted)
                    == Some(true)
            });
            let all_explicitly_plaintext = !group_entry_ids.is_empty()
                && group_entry_ids.iter().all(|pid| {
                    queue
                        .entries()
                        .iter()
                        .find(|e| &e.id == pid)
                        .and_then(|e| e.encrypted)
                        == Some(false)
                });

            if any_expected_encrypted {
                let msg =
                    "pending entry expects an encrypted backup, but the backup reports encrypted=false";
                for pid in &group_entry_ids {
                    let item_id = queue
                        .entries()
                        .iter()
                        .find(|e| &e.id == pid)
                        .map(|e| e.item_id.clone())
                        .unwrap_or_default();
                    failed.push(PendingApplyFailure {
                        pending_id: pid.clone(),
                        item_id,
                        message: msg.to_string(),
                    });
                }
                continue;
            }

            if all_explicitly_plaintext {
                None
            } else if parsed_key.is_some() {
                let msg = "recovery key was provided for a backup reporting encrypted=false";
                for pid in &group_entry_ids {
                    let item_id = queue
                        .entries()
                        .iter()
                        .find(|e| &e.id == pid)
                        .map(|e| e.item_id.clone())
                        .unwrap_or_default();
                    failed.push(PendingApplyFailure {
                        pending_id: pid.clone(),
                        item_id,
                        message: msg.to_string(),
                    });
                }
                continue;
            } else {
                None
            }
        };

        let inspection = match core_inspect_backup(&effective_dir, group_key) {
            Ok(i) => i,
            Err(err) => {
                for pid in &group_entry_ids {
                    let item_id = queue
                        .entries()
                        .iter()
                        .find(|e| &e.id == pid)
                        .map(|e| e.item_id.clone())
                        .unwrap_or_default();
                    failed.push(PendingApplyFailure {
                        pending_id: pid.clone(),
                        item_id,
                        message: err.to_string(),
                    });
                }
                continue;
            }
        };

        let crypto = if !inspection.vault_header.encrypted {
            if group_key.is_some() {
                let msg = "recovery key was provided for a backup reporting encrypted=false";
                for pid in &group_entry_ids {
                    let item_id = queue
                        .entries()
                        .iter()
                        .find(|e| &e.id == pid)
                        .map(|e| e.item_id.clone())
                        .unwrap_or_default();
                    failed.push(PendingApplyFailure {
                        pending_id: pid.clone(),
                        item_id,
                        message: msg.to_string(),
                    });
                }
                continue;
            }
            None
        } else {
            match group_key {
                None => {
                    let msg = "recovery key required to unlock encrypted backup";
                    for pid in &group_entry_ids {
                        let item_id = queue
                            .entries()
                            .iter()
                            .find(|e| &e.id == pid)
                            .map(|e| e.item_id.clone())
                            .unwrap_or_default();
                        failed.push(PendingApplyFailure {
                            pending_id: pid.clone(),
                            item_id,
                            message: msg.to_string(),
                        });
                    }
                    continue;
                }
                Some(k) => match unlock_vault_crypto(&inspection.vault_header, k) {
                    Ok(c) => Some(c),
                    Err(err) => {
                        let msg = err.to_string();
                        for pid in &group_entry_ids {
                            let item_id = queue
                                .entries()
                                .iter()
                                .find(|e| &e.id == pid)
                                .map(|e| e.item_id.clone())
                                .unwrap_or_default();
                            failed.push(PendingApplyFailure {
                                pending_id: pid.clone(),
                                item_id,
                                message: msg.clone(),
                            });
                        }
                        continue;
                    }
                },
            }
        };

        let mut local_ids = Vec::new();
        let mut elevated_entries: Vec<PendingEntry> = Vec::new();

        for pid in &group_entry_ids {
            let Some(pending_entry) = queue.entries().iter().find(|e| &e.id == pid) else {
                continue;
            };
            let manifest_entry = inspection
                .manifest
                .entries
                .iter()
                .find(|me| me.id == pending_entry.entry_id);
            let target_is_admin = pending_entry
                .remapped_target
                .as_deref()
                .or(pending_entry.resolved_target.as_deref())
                .is_some_and(is_admin_protected_path);
            let entry_needs_admin =
                manifest_entry.is_some_and(|me| me.requires_admin) || target_is_admin;
            let os_ok = manifest_entry.is_some_and(|me| {
                me.os_compat == OsCompat::Common
                    || ctx.allow_os_mismatch
                    || me.os_compat.is_compatible_with(ctx.current_os)
            });

            if !ctx.elevated && !ctx.skip_admin && entry_needs_admin && os_ok {
                elevated_entries.push(pending_entry.clone());
            } else {
                local_ids.push(pid.clone());
            }
        }

        if !local_ids.is_empty() {
            let mut session = journal
                .create_session(&inspection.manifest.backup_id, &effective_dir)
                .map_err(|e| ipc_err("rollback_error", e.to_string()))?;

            let options = PendingApplyOptions {
                current_os: Some(ctx.current_os),
                allow_os_mismatch: ctx.allow_os_mismatch,
                is_elevated: ctx.elevated && !ctx.skip_admin,
                only_ids: Some(&local_ids),
            };

            let apply_res = queue.apply_ready_with_options(
                &effective_dir,
                &inspection.manifest,
                crypto.as_ref(),
                Some(&journal),
                Some(&mut session),
                &options,
            );

            let save_res = if !session.modules.is_empty() {
                journal.save_session(&session)
            } else {
                let _ = fs::remove_dir_all(journal.session_dir(&session.session_id));
                Ok(())
            };

            match apply_res {
                Ok(res) => {
                    if !res.applied_ids.is_empty() {
                        local_queue_dirty = true;
                    }
                    applied_ids.extend(res.applied_ids);
                    skipped_not_ready += res.skipped_not_ready;
                    failed.extend(res.failed);
                }
                Err(err) => {
                    for pid in &local_ids {
                        let item_id = queue
                            .entries()
                            .iter()
                            .find(|e| &e.id == pid)
                            .map(|e| e.item_id.clone())
                            .unwrap_or_default();
                        failed.push(PendingApplyFailure {
                            pending_id: pid.clone(),
                            item_id,
                            message: err.to_string(),
                        });
                    }
                }
            }

            if let Err(err) = save_res {
                if local_queue_dirty {
                    let _ = queue.save();
                }
                return Err(ipc_err(
                    "rollback_error",
                    format!("failed to save rollback session: {err}"),
                ));
            }
        }

        if !elevated_entries.is_empty() {
            if local_queue_dirty {
                queue
                    .save()
                    .map_err(|e| ipc_err("pending_error", e.to_string()))?;
                local_queue_dirty = false;
            }

            let Some(cli_exe) = ctx.cli_exe else {
                for entry in &elevated_entries {
                    failed.push(PendingApplyFailure {
                        pending_id: entry.id.clone(),
                        item_id: entry.item_id.clone(),
                        message:
                            "elevation_required: reclaim-cli.exe not found to elevate admin pending entry"
                                .to_string(),
                    });
                }
                continue;
            };

            let mut batches: Vec<(Vec<PendingEntry>, BTreeMap<String, String>)> = Vec::new();
            for entry in elevated_entries {
                let remap_pair = match entry.remapped_target.as_deref() {
                    Some(remapped) => {
                        match build_elevated_remap_for_pending(
                            &entry.original_target_token,
                            remapped,
                        ) {
                            Ok(pair) => pair,
                            Err(msg) => {
                                failed.push(PendingApplyFailure {
                                    pending_id: entry.id.clone(),
                                    item_id: entry.item_id.clone(),
                                    message: msg,
                                });
                                continue;
                            }
                        }
                    }
                    None => None,
                };

                let mut placed = false;
                if let Some((tok, val)) = remap_pair {
                    for (batch_entries, batch_remaps) in &mut batches {
                        let conflict = batch_remaps
                            .get(&tok)
                            .is_some_and(|existing| !existing.eq_ignore_ascii_case(&val));
                        if !conflict {
                            batch_remaps.insert(tok.clone(), val.clone());
                            batch_entries.push(entry.clone());
                            placed = true;
                            break;
                        }
                    }
                    if !placed {
                        let mut map = BTreeMap::new();
                        map.insert(tok, val);
                        batches.push((vec![entry], map));
                    }
                } else if let Some((batch_entries, _)) = batches.first_mut() {
                    batch_entries.push(entry);
                } else {
                    batches.push((vec![entry], BTreeMap::new()));
                }
            }

            let mut elevated_applied_batch_ids = Vec::new();
            for (batch_entries, batch_remaps) in batches {
                let manifest_entry_ids: Vec<String> =
                    batch_entries.iter().map(|e| e.entry_id.clone()).collect();
                match run_elevated_worker(
                    cli_exe,
                    ElevatedAction::RestoreAdminFiles {
                        backup_dir: effective_dir.to_string_lossy().into_owned(),
                        recovery_key: if inspection.vault_header.encrypted {
                            key_buf
                                .map(|k| k.as_str().to_string())
                                .filter(|s| !s.trim().is_empty())
                        } else {
                            None
                        },
                        entry_ids: manifest_entry_ids,
                        remaps: batch_remaps,
                        allow_os_mismatch: ctx.allow_os_mismatch,
                    },
                ) {
                    Ok(resp) => match resp
                        .result
                        .ok_or_else(|| "missing result from elevated worker".to_string())
                        .and_then(|val| {
                            serde_json::from_value::<RestoreResult>(val).map_err(|e| {
                                format!("failed to parse elevated restore result: {e}")
                            })
                        }) {
                        Ok(part) => {
                            if part.enqueued_pending == 0
                                && part.skipped_admin == 0
                                && part.skipped_os_mismatch == 0
                                && (part.created_files > 0 || part.overwritten_files > 0)
                            {
                                for entry in &batch_entries {
                                    applied_ids.push(entry.id.clone());
                                    elevated_applied_batch_ids.push(entry.id.clone());
                                }
                            } else {
                                for entry in &batch_entries {
                                    failed.push(PendingApplyFailure {
                                        pending_id: entry.id.clone(),
                                        item_id: entry.item_id.clone(),
                                        message: "elevated restore did not complete all targeted pending entries"
                                            .to_string(),
                                    });
                                }
                            }
                        }
                        Err(msg) => {
                            for entry in &batch_entries {
                                failed.push(PendingApplyFailure {
                                    pending_id: entry.id.clone(),
                                    item_id: entry.item_id.clone(),
                                    message: msg.clone(),
                                });
                            }
                        }
                    },
                    Err(err) => {
                        let msg = err.to_string();
                        for entry in &batch_entries {
                            failed.push(PendingApplyFailure {
                                pending_id: entry.id.clone(),
                                item_id: entry.item_id.clone(),
                                message: msg.clone(),
                            });
                        }
                    }
                }
            }

            if !elevated_applied_batch_ids.is_empty() {
                queue = remove_applied_ids_from_pending_file(
                    ctx.pending_path,
                    &elevated_applied_batch_ids,
                )?;
            }
        }
    }

    if local_queue_dirty {
        queue
            .save()
            .map_err(|e| ipc_err("pending_error", e.to_string()))?;
    }
    let remaining_count = queue.len();

    Ok(PendingApplySummary {
        applied_ids,
        skipped_not_ready,
        failed,
        remaining_count,
    })
}

#[tauri::command]
pub async fn apply_pending(
    state: State<'_, AppState>,
    ids: Vec<String>,
    backup_dir: Option<String>,
    recovery_key: Option<String>,
    allow_os_mismatch: Option<bool>,
    skip_admin: Option<bool>,
) -> Result<PendingApplySummary, String> {
    if let Some(raw) = backup_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_ipc_local_path(raw, "backup_dir")?;
    }

    let (_cancel_token, op_guard) = state.acquire_cancel_token()?;
    let pending_lock = state.pending_lock();
    let rollback_lock = state.rollback_lock();
    let key_buf = recovery_key.map(Zeroizing::new);
    let allow_mismatch = allow_os_mismatch.unwrap_or(false);
    let skip_admin_flag = skip_admin.unwrap_or(false);

    tauri::async_runtime::spawn_blocking(move || -> Result<PendingApplySummary, String> {
        let _op_guard = op_guard;
        let _pending_guard = pending_lock
            .lock()
            .map_err(|_| ipc_err("state_poisoned", "pending lock poisoned"))?;
        let _rollback_guard = rollback_lock
            .lock()
            .map_err(|_| ipc_err("state_poisoned", "rollback lock poisoned"))?;
        let p_path = pending_queue_path();
        let rb_root = rollback_root_dir();
        let resolver = WindowsPathResolver::detect();
        let current_os = detect_os_info();
        let elevated = is_elevated();
        let cli_exe = find_companion_cli_exe();
        let ctx = PendingApplyContext {
            pending_path: &p_path,
            rollback_root: &rb_root,
            resolver: &resolver,
            current_os: &current_os,
            elevated,
            allow_os_mismatch: allow_mismatch,
            skip_admin: skip_admin_flag,
            cli_exe: cli_exe.as_deref(),
        };
        apply_pending_with_context(&ctx, ids, backup_dir, key_buf.as_ref())
    })
    .await
    .map_err(|e| ipc_err("task_join_error", e.to_string()))?
}

#[tauri::command]
pub fn list_rollbacks(state: State<'_, AppState>) -> Result<Vec<RollbackSession>, String> {
    let rollback_lock = state.rollback_lock();
    let _guard = rollback_lock
        .lock()
        .map_err(|_| ipc_err("state_poisoned", "rollback lock poisoned"))?;
    load_merged_rollback_sessions()
}

#[tauri::command]
pub async fn undo_rollback(
    state: State<'_, AppState>,
    session_id: String,
    module_id: Option<String>,
    phase: Option<u8>,
    skip_admin: bool,
) -> Result<UndoReport, String> {
    if module_id.is_none() && phase.is_none() {
        return Err(ipc_err(
            "invalid_arguments",
            "either module_id or phase must be provided",
        ));
    }
    if module_id.is_some() && phase.is_some() {
        return Err(ipc_err(
            "invalid_arguments",
            "module_id and phase cannot both be provided",
        ));
    }

    let (_cancel_token, op_guard) = state.acquire_cancel_token()?;
    let rollback_lock = state.rollback_lock();

    tauri::async_runtime::spawn_blocking(move || -> Result<UndoReport, String> {
        let _op_guard = op_guard;
        let _rb_guard = rollback_lock
            .lock()
            .map_err(|_| ipc_err("state_poisoned", "rollback lock poisoned"))?;

        let user_root = rollback_root_dir();
        let admin_root = admin_rollbacks_root();
        let user_journal = RollbackJournal::new(&user_root);
        let admin_journal = RollbackJournal::new(&admin_root);

        let user_session_opt = user_journal.load_session(&session_id).ok();
        let admin_session_opt =
            if admin_root.is_dir() && verify_admin_rollback_dir_protected(&admin_root).is_ok() {
                admin_journal.load_session(&session_id).ok()
            } else {
                None
            };

        let merged_sessions = load_merged_rollback_sessions()?;
        let loaded = merged_sessions
            .into_iter()
            .find(|s| s.session_id == session_id)
            .ok_or_else(|| {
                ipc_err(
                    "rollback_not_found",
                    format!("rollback session '{session_id}' not found"),
                )
            })?;

        let target_modules: Vec<RollbackModuleRecord> = loaded
            .modules
            .iter()
            .rev()
            .filter(|m| {
                if let Some(ref mid) = module_id {
                    m.module_id == *mid
                } else if let Some(p) = phase {
                    m.phase == p
                } else {
                    false
                }
            })
            .cloned()
            .collect();

        if module_id.is_some() && target_modules.is_empty() {
            return Err(ipc_err(
                "rollback_error",
                format!(
                    "rollback module '{}' not found in session '{}'",
                    module_id.as_deref().unwrap_or(""),
                    session_id
                ),
            ));
        }

        let elevated = is_elevated();
        let current_sid = current_user_sid();
        let mut report = UndoReport {
            session_id: session_id.clone(),
            ..UndoReport::default()
        };

        let mut elevated_file_modules: Vec<(RollbackModuleRecord, bool, bool)> = Vec::new();
        let mut modules_with_admin_sys_ops: Vec<(String, Vec<RollbackOperation>, bool, bool)> =
            Vec::new();

        for module in target_modules {
            if module.undone {
                continue;
            }
            if module.phase == 2 {
                report.skipped_phase2_modules.push(module.module_id.clone());
                continue;
            }

            let needs_admin = module_requires_admin_effective(&module);
            if skip_admin && needs_admin {
                continue;
            }

            let in_user_journal = user_session_opt
                .as_ref()
                .is_some_and(|s| s.modules.iter().any(|m| m.module_id == module.module_id));
            let in_admin_journal = admin_session_opt
                .as_ref()
                .is_some_and(|s| s.modules.iter().any(|m| m.module_id == module.module_id));

            let has_file_ops = module
                .operations
                .iter()
                .any(|op| !is_system_rollback_op(op));
            let has_admin_file_ops = module
                .operations
                .iter()
                .any(|op| !is_system_rollback_op(op) && is_admin_rollback_op(op));

            if !elevated
                && (has_admin_file_ops || (!in_user_journal && in_admin_journal && has_file_ops))
            {
                let has_sys_ops = module.operations.iter().any(is_system_rollback_op);
                elevated_file_modules.push((module.clone(), in_user_journal, has_sys_ops));
                if has_sys_ops {
                    let sys_ops: Vec<RollbackOperation> = module
                        .operations
                        .iter()
                        .filter(|op| is_system_rollback_op(op))
                        .cloned()
                        .collect();
                    let mut module_admin_ops = Vec::new();
                    let mut completed_local_sys_ops = Vec::new();
                    let mut local_failed = false;
                    let session_dir = if in_admin_journal {
                        admin_journal.session_dir(&session_id)
                    } else {
                        user_journal.session_dir(&session_id)
                    };
                    for op in sys_ops.into_iter().rev() {
                        if is_admin_rollback_op(&op) {
                            module_admin_ops.push(op);
                        } else {
                            match apply_rollback_system_op_with_session(
                                &op,
                                current_sid.as_deref(),
                                Some(&session_dir),
                            ) {
                                Ok(()) => completed_local_sys_ops.push(op),
                                Err(err) => {
                                    report.errors.push(err.to_string());
                                    report.pending_system_ops.push(op);
                                    local_failed = true;
                                }
                            }
                        }
                    }
                    if !completed_local_sys_ops.is_empty() && in_user_journal {
                        if let Err(err) = prune_completed_ops_from_session(
                            &user_journal,
                            &session_id,
                            &module.module_id,
                            &completed_local_sys_ops,
                        ) {
                            report.errors.push(err);
                        }
                    }
                    if !module_admin_ops.is_empty() {
                        modules_with_admin_sys_ops.push((
                            module.module_id.clone(),
                            module_admin_ops,
                            local_failed,
                            in_user_journal,
                        ));
                    }
                }
                continue;
            }

            let (sub_pending_sys_ops, sub_had_file_errors) = if in_user_journal {
                let mut sub = user_journal
                    .undo_module(&session_id, &module.module_id)
                    .map_err(|e| ipc_err("rollback_error", e.to_string()))?;
                let had_errs = !sub.errors.is_empty();
                report.undone_modules.extend(sub.undone_modules);
                report
                    .skipped_phase2_modules
                    .extend(sub.skipped_phase2_modules);
                report.restored_files.extend(sub.restored_files);
                report.deleted_files.extend(sub.deleted_files);
                report.deleted_dirs.extend(sub.deleted_dirs);
                report.errors.extend(sub.errors);
                (std::mem::take(&mut sub.pending_system_ops), had_errs)
            } else if in_admin_journal && elevated {
                let mut sub = admin_journal
                    .undo_module(&session_id, &module.module_id)
                    .map_err(|e| ipc_err("rollback_error", e.to_string()))?;
                let had_errs = !sub.errors.is_empty();
                report.undone_modules.extend(sub.undone_modules);
                report
                    .skipped_phase2_modules
                    .extend(sub.skipped_phase2_modules);
                report.restored_files.extend(sub.restored_files);
                report.deleted_files.extend(sub.deleted_files);
                report.deleted_dirs.extend(sub.deleted_dirs);
                report.errors.extend(sub.errors);
                (std::mem::take(&mut sub.pending_system_ops), had_errs)
            } else {
                let sys_ops: Vec<RollbackOperation> = module
                    .operations
                    .iter()
                    .rev()
                    .filter(|op| is_system_rollback_op(op))
                    .cloned()
                    .collect();
                (sys_ops, false)
            };

            if !sub_pending_sys_ops.is_empty() {
                let mut local_failed = sub_had_file_errors;
                let mut module_admin_ops = Vec::new();
                let mut completed_local_sys_ops = Vec::new();

                for op in sub_pending_sys_ops {
                    let op_session_dir = if in_admin_journal && is_admin_rollback_op(&op) {
                        admin_journal.session_dir(&session_id)
                    } else if in_user_journal {
                        user_journal.session_dir(&session_id)
                    } else {
                        admin_journal.session_dir(&session_id)
                    };

                    if is_admin_rollback_op(&op) {
                        if elevated {
                            match apply_rollback_system_op_with_session(
                                &op,
                                current_sid.as_deref(),
                                Some(&op_session_dir),
                            ) {
                                Ok(()) => completed_local_sys_ops.push(op),
                                Err(err) => {
                                    report.errors.push(err.to_string());
                                    report.pending_system_ops.push(op);
                                    local_failed = true;
                                }
                            }
                        } else {
                            module_admin_ops.push(op);
                        }
                    } else {
                        match apply_rollback_system_op_with_session(
                            &op,
                            current_sid.as_deref(),
                            Some(&op_session_dir),
                        ) {
                            Ok(()) => completed_local_sys_ops.push(op),
                            Err(err) => {
                                report.errors.push(err.to_string());
                                report.pending_system_ops.push(op);
                                local_failed = true;
                            }
                        }
                    }
                }

                if !completed_local_sys_ops.is_empty()
                    && (local_failed || !module_admin_ops.is_empty())
                {
                    if in_user_journal {
                        if let Err(err) = prune_completed_ops_from_session(
                            &user_journal,
                            &session_id,
                            &module.module_id,
                            &completed_local_sys_ops,
                        ) {
                            report.errors.push(err);
                        }
                    }
                    if in_admin_journal && elevated {
                        if let Err(err) = prune_completed_ops_from_session(
                            &admin_journal,
                            &session_id,
                            &module.module_id,
                            &completed_local_sys_ops,
                        ) {
                            report.errors.push(err);
                        }
                    }
                }

                if module_admin_ops.is_empty() {
                    if !local_failed {
                        let mut marked_ok = true;
                        if in_user_journal {
                            if let Err(err) =
                                user_journal.mark_module_undone(&session_id, &module.module_id)
                            {
                                report.errors.push(format!(
                                    "failed to mark module '{}' undone: {err}",
                                    module.module_id
                                ));
                                marked_ok = false;
                            }
                        }
                        if in_admin_journal && elevated {
                            if let Err(err) =
                                admin_journal.mark_module_undone(&session_id, &module.module_id)
                            {
                                report.errors.push(format!(
                                    "failed to mark admin module '{}' undone: {err}",
                                    module.module_id
                                ));
                                marked_ok = false;
                            }
                        } else if in_admin_journal && !in_user_journal {
                            record_undone_marker_in_user_journal(
                                &user_journal,
                                &loaded,
                                &module.module_id,
                            );
                        }
                        if marked_ok {
                            report.undone_modules.push(module.module_id.clone());
                        }
                    }
                } else {
                    modules_with_admin_sys_ops.push((
                        module.module_id.clone(),
                        module_admin_ops,
                        local_failed,
                        in_user_journal,
                    ));
                }
            }
        }

        if !elevated_file_modules.is_empty() {
            let mut combined_ops = Vec::new();
            for (module, _, _) in elevated_file_modules.iter().rev() {
                combined_ops.extend(
                    module
                        .operations
                        .iter()
                        .filter(|op| !is_system_rollback_op(op))
                        .cloned(),
                );
            }

            if let Some(cli_exe) = find_companion_cli_exe() {
                match run_elevated_worker_for_session(
                    &cli_exe,
                    ElevatedAction::UndoAdminFileOps {
                        session_id: session_id.clone(),
                        operations: combined_ops,
                    },
                    Some(session_id.clone()),
                ) {
                    Ok(resp) => {
                        let mut worker_errors = Vec::new();
                        if let Some(val) = resp.result {
                            if let Some(errs) = val.get("errors").and_then(|v| v.as_array()) {
                                for e in errs {
                                    if let Some(msg) = e.as_str() {
                                        worker_errors.push(msg.to_string());
                                    }
                                }
                            }
                        }
                        if worker_errors.is_empty() {
                            for (module, in_user_j, has_sys_ops) in &elevated_file_modules {
                                let file_ops: Vec<RollbackOperation> = module
                                    .operations
                                    .iter()
                                    .filter(|op| !is_system_rollback_op(op))
                                    .cloned()
                                    .collect();
                                for op in file_ops.iter().rev() {
                                    match op {
                                        RollbackOperation::RestoreOverwrittenFile {
                                            target_path,
                                            ..
                                        } => report.restored_files.push(target_path.clone()),
                                        RollbackOperation::DeleteCreatedFile { path } => {
                                            report.deleted_files.push(path.clone())
                                        }
                                        RollbackOperation::DeleteCreatedDir { path } => {
                                            report.deleted_dirs.push(path.clone())
                                        }
                                        _ => {}
                                    }
                                }
                                if *has_sys_ops {
                                    if *in_user_j {
                                        if let Err(err) = prune_completed_ops_from_session(
                                            &user_journal,
                                            &session_id,
                                            &module.module_id,
                                            &file_ops,
                                        ) {
                                            report.errors.push(err);
                                        }
                                    }
                                } else if *in_user_j {
                                    if let Err(err) = user_journal
                                        .mark_module_undone(&session_id, &module.module_id)
                                    {
                                        report.errors.push(format!(
                                            "failed to mark admin module '{}' undone: {err}",
                                            module.module_id
                                        ));
                                    } else {
                                        report.undone_modules.push(module.module_id.clone());
                                    }
                                } else {
                                    record_undone_marker_in_user_journal(
                                        &user_journal,
                                        &loaded,
                                        &module.module_id,
                                    );
                                    report.undone_modules.push(module.module_id.clone());
                                }
                            }
                        } else {
                            report.errors.extend(worker_errors);
                        }
                    }
                    Err(err) => {
                        report.errors.push(err.to_string());
                    }
                }
            } else {
                report.errors.push(
                    "reclaim-cli.exe not found; elevated admin file rollback pending".to_string(),
                );
            }
        }

        if !modules_with_admin_sys_ops.is_empty() {
            let all_admin_sys_ops: Vec<RollbackOperation> = modules_with_admin_sys_ops
                .iter()
                .flat_map(|(_, ops, _, _)| ops.clone())
                .collect();

            if let Some(cli_exe) = find_companion_cli_exe() {
                match run_elevated_worker_for_session(
                    &cli_exe,
                    ElevatedAction::ExecuteRollbackSystemOps {
                        operations: all_admin_sys_ops.clone(),
                    },
                    Some(session_id.clone()),
                ) {
                    Ok(resp) => {
                        let mut worker_errors = Vec::new();
                        if let Some(val) = resp.result {
                            if let Some(errs) = val.get("errors").and_then(|v| v.as_array()) {
                                for e in errs {
                                    if let Some(msg) = e.as_str() {
                                        worker_errors.push(msg.to_string());
                                    }
                                }
                            }
                        }
                        if worker_errors.is_empty() {
                            for (mid, ops, had_local_failure, in_user_j) in
                                &modules_with_admin_sys_ops
                            {
                                if !had_local_failure {
                                    if *in_user_j {
                                        if let Err(err) =
                                            user_journal.mark_module_undone(&session_id, mid)
                                        {
                                            report.errors.push(format!(
                                                "failed to mark module '{mid}' undone: {err}"
                                            ));
                                        } else {
                                            report.undone_modules.push(mid.clone());
                                        }
                                    } else {
                                        record_undone_marker_in_user_journal(
                                            &user_journal,
                                            &loaded,
                                            mid,
                                        );
                                        report.undone_modules.push(mid.clone());
                                    }
                                } else if *in_user_j {
                                    if let Err(err) = prune_completed_ops_from_session(
                                        &user_journal,
                                        &session_id,
                                        mid,
                                        ops,
                                    ) {
                                        report.errors.push(err);
                                    }
                                }
                            }
                        } else {
                            report.errors.extend(worker_errors);
                            report.pending_system_ops.extend(all_admin_sys_ops);
                        }
                    }
                    Err(err) => {
                        report.errors.push(err.to_string());
                        report.pending_system_ops.extend(all_admin_sys_ops);
                    }
                }
            } else {
                report
                    .errors
                    .push("reclaim-cli.exe not found; elevated rollback ops pending".to_string());
                report.pending_system_ops.extend(all_admin_sys_ops);
            }
        }

        Ok(report)
    })
    .await
    .map_err(|e| ipc_err("task_join_error", e.to_string()))?
}

fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{unc}"))
    } else if let Some(stripped) = raw.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        path.to_path_buf()
    }
}

fn resolve_explorer_exe() -> Result<PathBuf, String> {
    if let Some(win_dir) = system32_dir().parent() {
        let candidate = win_dir.join("explorer.exe");
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    let fallback = PathBuf::from(r"C:\Windows\explorer.exe");
    if fallback.is_file() {
        return Ok(fallback);
    }
    Err(ipc_err(
        "explorer_not_found",
        "Windows Explorer executable was not found",
    ))
}

#[tauri::command]
pub fn open_folder_in_explorer(path: String) -> Result<(), String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(ipc_err("invalid_path", "folder path must not be empty"));
    }
    validate_absolute_target_path(trimmed).map_err(|msg| {
        ipc_err(
            "invalid_path",
            format!("folder path is not a safe local path: {msg}"),
        )
    })?;
    let canonical = fs::canonicalize(trimmed).map_err(|e| {
        ipc_err(
            "invalid_path",
            format!("folder path is not accessible: {e}"),
        )
    })?;
    if !canonical.is_dir() {
        return Err(ipc_err(
            "not_a_directory",
            "path must refer to an existing directory",
        ));
    }
    let target_path = strip_windows_verbatim_prefix(&canonical);
    let target_str = target_path.to_string_lossy();
    validate_absolute_target_path(&target_str).map_err(|msg| {
        ipc_err(
            "invalid_path",
            format!("resolved folder path is not a safe local path: {msg}"),
        )
    })?;
    let explorer = resolve_explorer_exe()?;
    std::process::Command::new(&explorer)
        .current_dir(system32_dir())
        .env("NoDefaultCurrentDirectoryInExePath", "1")
        .arg(&target_path)
        .spawn()
        .map_err(|e| {
            ipc_err(
                "open_folder_failed",
                format!("failed to open folder in Explorer: {e}"),
            )
        })?;
    Ok(())
}

#[tauri::command]
pub async fn check_for_updates() -> crate::updater::UpdateCheckResult {
    crate::updater::check_for_updates(env!("CARGO_PKG_VERSION"), None).await
}

#[tauri::command]
pub fn open_release_url(url: String) -> Result<(), String> {
    let safe_url = crate::updater::sanitize_release_url_for_repo(
        Some(url),
        crate::updater::DEFAULT_GITHUB_REPO,
    )
    .ok_or_else(|| {
        ipc_err(
            "invalid_release_url",
            "only verified GitHub release URLs for this repository can be opened",
        )
    })?;

    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let verb: Vec<u16> = OsStr::new("open").encode_wide().chain(Some(0)).collect();
        let target: Vec<u16> = OsStr::new(&safe_url).encode_wide().chain(Some(0)).collect();
        let result = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        } as isize;
        if result <= 32 {
            return Err(ipc_err(
                "open_url_failed",
                format!("failed to open release URL (code {result})"),
            ));
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        let _ = safe_url;
        Err(ipc_err(
            "unsupported_platform",
            "opening release URLs is only supported on Windows",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reclaim_core::crypto::RECOVERY_KEY_CHARS;
    use reclaim_core::models::PackageSource;
    use reclaim_core::restore::MapPathResolver;

    fn sample_drives() -> Vec<DriveInfo> {
        vec![
            DriveInfo {
                drive_letter: "C:".to_string(),
                label: "Windows".to_string(),
                file_system: "NTFS".to_string(),
                total_bytes: 500_000_000_000,
                free_bytes: 120_000_000_000,
                physical_disk_number: Some(0),
                is_system_drive: true,
                same_physical_disk_as_system: true,
                is_removable: false,
            },
            DriveInfo {
                drive_letter: "D:".to_string(),
                label: "DataPartitionSameSSD".to_string(),
                file_system: "NTFS".to_string(),
                total_bytes: 500_000_000_000,
                free_bytes: 300_000_000_000,
                physical_disk_number: Some(0),
                is_system_drive: false,
                same_physical_disk_as_system: true,
                is_removable: false,
            },
            DriveInfo {
                drive_letter: "E:".to_string(),
                label: "BackupUSB".to_string(),
                file_system: "NTFS".to_string(),
                total_bytes: 1_000_000_000_000,
                free_bytes: 800_000_000_000,
                physical_disk_number: Some(1),
                is_system_drive: false,
                same_physical_disk_as_system: false,
                is_removable: true,
            },
        ]
    }

    fn sample_os(is_win11: bool) -> OsInfo {
        OsInfo {
            product_name: if is_win11 {
                "Windows 11 Pro".to_string()
            } else {
                "Windows 10 Pro".to_string()
            },
            display_version: if is_win11 { "24H2" } else { "22H2" }.to_string(),
            build_number: if is_win11 { 26100 } else { 19045 },
            major_version: 10,
            arch: "x86_64".to_string(),
            computer_name: "TEST-PC".to_string(),
            username: "tester".to_string(),
            license_status: Some("Licensed".to_string()),
        }
    }

    #[test]
    fn recovery_card_path_validation_rejects_system_same_disk_inside_dest_and_bad_ext() {
        let drives = sample_drives();

        let on_c = validate_recovery_card_path_with_drives(
            r"C:\Users\tester\Desktop\recovery.txt",
            r"E:\Backups",
            &drives,
            "C:",
        );
        assert!(!on_c.safe);
        assert_eq!(on_c.reason.as_deref(), Some("system_drive"));

        let same_disk = validate_recovery_card_path_with_drives(
            r"D:\Keys\reclaim_key.txt",
            r"E:\Backups",
            &drives,
            "C:",
        );
        assert!(!same_disk.safe);
        assert_eq!(
            same_disk.reason.as_deref(),
            Some("same_physical_disk_as_system")
        );

        let inside_dest = validate_recovery_card_path_with_drives(
            r"E:\Backups\ReclaimBackup_2026\key.txt",
            r"E:\Backups",
            &drives,
            "C:",
        );
        assert!(!inside_dest.safe);
        assert_eq!(
            inside_dest.reason.as_deref(),
            Some("inside_backup_destination")
        );

        let traversal_inside = validate_recovery_card_path_with_drives(
            r"E:\Other\..\Backups\key.txt",
            r"E:\Backups",
            &drives,
            "C:",
        );
        assert!(!traversal_inside.safe);
        assert_eq!(
            traversal_inside.reason.as_deref(),
            Some("inside_backup_destination")
        );

        let bad_ext = validate_recovery_card_path_with_drives(
            r"E:\Keys\startup.bat",
            r"E:\Backups",
            &drives,
            "C:",
        );
        assert!(!bad_ext.safe);
        assert_eq!(bad_ext.reason.as_deref(), Some("invalid_extension"));

        let bad_dest = validate_recovery_card_path_with_drives(
            r"E:\Keys\card.txt",
            "E:relative",
            &drives,
            "C:",
        );
        assert!(!bad_dest.safe);
        assert_eq!(
            bad_dest.reason.as_deref(),
            Some("invalid_backup_destination")
        );

        let empty = validate_recovery_card_path_with_drives("   ", r"E:\Backups", &drives, "C:");
        assert!(!empty.safe);
        assert_eq!(empty.reason.as_deref(), Some("empty_path"));

        let safe = validate_recovery_card_path_with_drives(
            r"E:\Keys\reclaim_recovery_card.txt",
            r"E:\Backups",
            &drives,
            "C:",
        );
        assert!(safe.safe);
        assert_eq!(safe.reason, None);
    }

    #[test]
    fn save_recovery_card_creates_exclusively_and_rejects_injection_and_non_txt() {
        let dir = tempfile::tempdir().expect("tempdir");
        let backup_dir = dir.path().join("backup_dest");
        fs::create_dir_all(&backup_dir).expect("create backup dir");
        let card_path = dir.path().join("keys").join("card.txt");

        let generated = generate_recovery_key_pair();
        let drives = Vec::new();

        let bad_ext = save_recovery_card_with_drives(
            &dir.path().join("keys").join("evil.bat").to_string_lossy(),
            &backup_dir.to_string_lossy(),
            &generated.formatted,
            true,
            &drives,
            "C:",
        );
        assert!(bad_ext.is_err());

        let newline_inj = save_recovery_card_with_drives(
            &dir.path().join("keys").join("inj.txt").to_string_lossy(),
            "E:\\Backups\r\nInjected: 1",
            &generated.formatted,
            true,
            &drives,
            "C:",
        );
        assert!(newline_inj.is_err());

        let saved = save_recovery_card_with_drives(
            &card_path.to_string_lossy(),
            &backup_dir.to_string_lossy(),
            &generated.formatted,
            true,
            &drives,
            "C:",
        )
        .expect("save card");
        assert!(Path::new(&saved.saved_path).is_file());

        let content = fs::read_to_string(&saved.saved_path).expect("read card");
        assert!(content.contains(&generated.formatted));
        assert!(content.contains(&generated.last_four));

        let duplicate = save_recovery_card_with_drives(
            &card_path.to_string_lossy(),
            &backup_dir.to_string_lossy(),
            &generated.formatted,
            true,
            &drives,
            "C:",
        );
        assert!(duplicate.is_err());

        let inside_err = save_recovery_card_with_drives(
            &backup_dir.join("card.txt").to_string_lossy(),
            &backup_dir.to_string_lossy(),
            &generated.formatted,
            true,
            &drives,
            "C:",
        );
        assert!(inside_err.is_err());

        let bad_key = save_recovery_card_with_drives(
            &dir.path().join("other.txt").to_string_lossy(),
            &backup_dir.to_string_lossy(),
            "NOT-A-VALID-KEY",
            true,
            &drives,
            "C:",
        );
        assert!(bad_key.is_err());
    }

    #[test]
    fn generated_recovery_key_matches_54_char_crockford_format_and_roundtrips() {
        let first = generate_recovery_key_pair();
        let second = generate_recovery_key_pair();
        assert_ne!(first.formatted, second.formatted);

        let stripped: String = first.formatted.chars().filter(|&c| c != '-').collect();
        assert_eq!(stripped.len(), RECOVERY_KEY_CHARS);
        assert_eq!(first.formatted.len(), RECOVERY_KEY_CHARS + 13);
        assert_eq!(first.last_four, stripped[RECOVERY_KEY_CHARS - 4..]);

        let parsed = RecoveryKey::parse(&first.formatted).expect("parse generated key");
        assert_eq!(parsed.formatted(), first.formatted);
        assert_eq!(parsed.last_four(), first.last_four);
    }

    #[test]
    fn encryption_downgrade_protection_rejects_key_on_unencrypted_header() {
        let header = VaultHeader {
            format_version: 1,
            encrypted: false,
            kdf: None,
            cipher: None,
            salt: None,
            key_check_tag: None,
            created_at: Utc::now(),
            source_os_summary: "Windows 10".to_string(),
        };
        let key = RecoveryKey::generate();
        let key_str = Zeroizing::new(key.formatted());

        assert!(ensure_no_encryption_downgrade(&header, None).is_ok());
        assert!(
            ensure_no_encryption_downgrade(&header, Some(&Zeroizing::new("  ".into()))).is_ok()
        );

        let err = ensure_no_encryption_downgrade(&header, Some(&key_str))
            .expect_err("must reject key on unencrypted header");
        let parsed: serde_json::Value = serde_json::from_str(&err).expect("json");
        assert_eq!(parsed["code"], "encryption_downgrade");

        let unlock_err = unlock_crypto_if_encrypted(&header, Some(&key))
            .err()
            .expect("unlock must reject key on unencrypted header");
        let unlock_parsed: serde_json::Value = serde_json::from_str(&unlock_err).expect("json");
        assert_eq!(unlock_parsed["code"], "encryption_downgrade");
    }

    #[test]
    fn companion_cli_and_extra_recipes_lookup_checks_expected_locations() {
        let tmp = tempfile::tempdir().expect("tempdir");
        assert!(find_companion_cli_exe_in(tmp.path()).is_none());
        assert!(find_extra_recipes_dir_in(tmp.path()).is_none());

        fs::create_dir_all(tmp.path().join("resources")).expect("mkdir resources");
        let res_cli = tmp.path().join("resources").join("reclaim-cli.exe");
        fs::write(&res_cli, b"cli").expect("write res cli");
        assert_eq!(find_companion_cli_exe_in(tmp.path()), Some(res_cli));

        fs::create_dir_all(tmp.path().join("binaries")).expect("mkdir binaries");
        let bin_cli = tmp.path().join("binaries").join("reclaim-cli.exe");
        fs::write(&bin_cli, b"cli").expect("write bin cli");
        assert_eq!(find_companion_cli_exe_in(tmp.path()), Some(bin_cli));

        let direct_cli = tmp.path().join("reclaim-cli.exe");
        fs::write(&direct_cli, b"cli").expect("write direct cli");
        assert_eq!(find_companion_cli_exe_in(tmp.path()), Some(direct_cli));

        let recipes_dir = tmp.path().join("recipes");
        fs::create_dir_all(&recipes_dir).expect("mkdir recipes");
        assert_eq!(find_extra_recipes_dir_in(tmp.path()), Some(recipes_dir));
    }

    #[test]
    fn build_restore_dry_run_expands_windows_settings_and_preserves_os_compat() {
        use reclaim_win::{
            CapturedRegistryValue, EnvVarEntry, PortableServiceSpec, RegistryValueKind,
            ScheduledTaskExport,
        };

        let tmp = tempfile::tempdir().expect("tempdir");
        let appdata = tmp.path().join("AppData");
        fs::create_dir_all(&appdata).expect("mkdir");

        let manifest = Manifest {
            format_version: 1,
            backup_id: "bkp-ws-dry".to_string(),
            created_at: Utc::now(),
            source_os: sample_os(false),
            encrypted: false,
            user_note: None,
            entries: vec![ManifestEntry {
                id: "ws1".to_string(),
                item_id: "windows_settings_bundle".to_string(),
                item_name: "Windows Settings Bundle".to_string(),
                category: ItemCategory::WindowsSettings,
                relative_payload_path: "payload/01_system/windows_settings.json".to_string(),
                vault_file_id: None,
                source_path: String::new(),
                restore_target: "{LOCALAPPDATA}\\Reclaim\\RestoredMetadata\\windows_settings.json"
                    .to_string(),
                size_bytes: 512,
                sha256: "a".repeat(64),
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: true,
                restore_phase: 3,
                process_names: Vec::new(),
                is_directory: false,
            }],
            packages: Vec::new(),
            hardware_drivers: Vec::new(),
            skipped_files: Vec::new(),
            manual_checklist: Vec::new(),
            total_bytes: 512,
            total_files: 1,
        };

        let bundle = WindowsSettingsBundle {
            source_os: Some(sample_os(false)),
            license: None,
            registry_values: vec![
                CapturedRegistryValue {
                    module_id: "personalization".to_string(),
                    hive: "HKCU".to_string(),
                    subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize"
                        .to_string(),
                    value_name: "AppsUseLightTheme".to_string(),
                    kind: RegistryValueKind::Dword,
                    data: "0".to_string(),
                    os_compat: OsCompat::Common,
                    requires_admin: false,
                },
                CapturedRegistryValue {
                    module_id: "win10_taskbar".to_string(),
                    hive: "HKCU".to_string(),
                    subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
                        .to_string(),
                    value_name: "TaskbarSmallIcons".to_string(),
                    kind: RegistryValueKind::Dword,
                    data: "1".to_string(),
                    os_compat: OsCompat::Win10Only,
                    requires_admin: false,
                },
            ],
            displays: Vec::new(),
            hosts_content: Some("127.0.0.1 localhost".to_string()),
            env_vars: vec![EnvVarEntry {
                name: "MY_VAR".to_string(),
                value: "1".to_string(),
                scope: "user".to_string(),
                kind: RegistryValueKind::String,
                requires_admin: false,
            }],
            startup_entries: Vec::new(),
            portable_services: vec![PortableServiceSpec {
                service_name: "GoodbyeDPI".to_string(),
                display_name: "GoodbyeDPI".to_string(),
                binary_path: r"D:\Tools\goodbyedpi.exe".to_string(),
                arguments: None,
                start_type: "auto".to_string(),
                description: None,
                bundled_driver_files: Vec::new(),
            }],
            scheduled_tasks: vec![ScheduledTaskExport {
                task_name: "MyTask".to_string(),
                task_path: r"\MyTask".to_string(),
                xml_content: "<Task/>".to_string(),
                requires_admin: true,
            }],
            icc_profiles: Vec::new(),
        };

        let resolver = MapPathResolver::new().with_token("LOCALAPPDATA", &appdata);
        let win11 = sample_os(true);
        let default_dry = build_restore_dry_run_with_settings(
            &manifest,
            &win11,
            &["windows_settings_bundle".to_string()],
            &[],
            false,
            false,
            false,
            &[],
            &resolver,
            Some(&bundle),
        );
        assert!(!default_dry
            .report
            .items
            .iter()
            .any(|i| i.item_id == "portable_service_goodbyedpi"));
        assert!(!default_dry
            .report
            .items
            .iter()
            .any(|i| i.item_id == "windows_scheduled_tasks"));

        let opt_in = build_settings_apply_options(false, false, true, true, true, false, &[]);
        let dry = build_restore_dry_run_with_options(
            &manifest,
            &win11,
            &["windows_settings_bundle".to_string()],
            &[],
            false,
            &opt_in,
            &[],
            &resolver,
            Some(&bundle),
        );

        assert!(dry.cross_os);
        assert!(dry.requires_elevation);
        assert_eq!(dry.report.os_mismatch_count, 1);
        assert!(dry.report.items.iter().any(
            |i| i.os_compat == OsCompat::Win10Only && i.action == DryRunAction::SkipOsMismatch
        ));
        assert!(dry
            .report
            .items
            .iter()
            .any(|i| i.item_id == "portable_service_goodbyedpi" && i.restore_phase == 1));
        assert!(dry
            .report
            .items
            .iter()
            .any(|i| i.item_id == "windows_hosts" && i.requires_admin));
        assert!(dry
            .report
            .items
            .iter()
            .any(|i| i.item_id == "windows_scheduled_tasks" && i.requires_admin));
        assert!(!dry
            .report
            .items
            .iter()
            .any(|i| i.item_id == "windows_settings_bundle"));
    }

    #[test]
    fn build_restore_dry_run_reflects_selection_os_compat_admin_pending_and_processes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let appdata = tmp.path().join("AppData");
        fs::create_dir_all(appdata.join("Vencord")).expect("create appdata");
        let existing_file = appdata.join("Vencord").join("settings.json");
        fs::write(&existing_file, b"{}").expect("write existing");

        let manifest = Manifest {
            format_version: 1,
            backup_id: "bkp-dry-test".to_string(),
            created_at: Utc::now(),
            source_os: sample_os(false),
            encrypted: false,
            user_note: None,
            entries: vec![
                ManifestEntry {
                    id: "e1".to_string(),
                    item_id: "vencord".to_string(),
                    item_name: "Vencord".to_string(),
                    category: ItemCategory::AppSettingsMods,
                    relative_payload_path: "payload/03/settings.json".to_string(),
                    vault_file_id: None,
                    source_path: "C:\\src\\settings.json".to_string(),
                    restore_target: "{APPDATA}\\Vencord\\settings.json".to_string(),
                    size_bytes: 200,
                    sha256: "a".repeat(64),
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: false,
                    restore_phase: 3,
                    process_names: vec!["Discord.exe".to_string()],
                    is_directory: false,
                },
                ManifestEntry {
                    id: "e2".to_string(),
                    item_id: "taskbarx".to_string(),
                    item_name: "TaskbarX".to_string(),
                    category: ItemCategory::AppSettingsMods,
                    relative_payload_path: "payload/10/taskbarx.ini".to_string(),
                    vault_file_id: None,
                    source_path: "C:\\src\\taskbarx.ini".to_string(),
                    restore_target: "{APPDATA}\\TaskbarX\\taskbarx.ini".to_string(),
                    size_bytes: 100,
                    sha256: "b".repeat(64),
                    os_compat: OsCompat::Win10Only,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: false,
                    restore_phase: 3,
                    process_names: Vec::new(),
                    is_directory: false,
                },
                ManifestEntry {
                    id: "e3".to_string(),
                    item_id: "windhawk".to_string(),
                    item_name: "Windhawk".to_string(),
                    category: ItemCategory::AppSettingsMods,
                    relative_payload_path: "payload/10/windhawk.ini".to_string(),
                    vault_file_id: None,
                    source_path: "C:\\ProgramData\\Windhawk\\windhawk.ini".to_string(),
                    restore_target: "{APPDATA}\\Windhawk\\windhawk.ini".to_string(),
                    size_bytes: 300,
                    sha256: "c".repeat(64),
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: true,
                    restore_phase: 3,
                    process_names: Vec::new(),
                    is_directory: false,
                },
                ManifestEntry {
                    id: "e4".to_string(),
                    item_id: "cs2_cfg".to_string(),
                    item_name: "CS2 Config".to_string(),
                    category: ItemCategory::GameSaves,
                    relative_payload_path: "payload/09/autoexec.cfg".to_string(),
                    vault_file_id: None,
                    source_path: "D:\\Steam\\cs2\\autoexec.cfg".to_string(),
                    restore_target: "{STEAM_LIBRARY:730}\\autoexec.cfg".to_string(),
                    size_bytes: 50,
                    sha256: "d".repeat(64),
                    os_compat: OsCompat::Common,
                    sensitivity: Sensitivity::Normal,
                    requires_admin: false,
                    restore_phase: 4,
                    process_names: Vec::new(),
                    is_directory: false,
                },
            ],
            packages: vec![
                PackageEntry {
                    id: "Git.Git".to_string(),
                    name: "Git".to_string(),
                    version: Some("2.47".to_string()),
                    source: PackageSource::Winget,
                    selected: true,
                    requires_admin: false,
                },
                PackageEntry {
                    id: "Microsoft.PowerToys".to_string(),
                    name: "PowerToys".to_string(),
                    version: None,
                    source: PackageSource::Winget,
                    selected: true,
                    requires_admin: true,
                },
            ],
            hardware_drivers: Vec::new(),
            skipped_files: Vec::new(),
            manual_checklist: Vec::new(),
            total_bytes: 650,
            total_files: 4,
        };

        let resolver = MapPathResolver::new().with_token("APPDATA", &appdata);
        let win11 = sample_os(true);

        let full = build_restore_dry_run(
            &manifest,
            &win11,
            &[
                "vencord".to_string(),
                "taskbarx".to_string(),
                "windhawk".to_string(),
                "cs2_cfg".to_string(),
            ],
            &["Git.Git".to_string(), "Microsoft.PowerToys".to_string()],
            true,
            false,
            false,
            &["Discord.exe".to_string()],
            &resolver,
        );

        assert!(full.cross_os);
        assert_eq!(full.report.overwrite_count, 1);
        assert_eq!(full.report.create_count, 1);
        assert_eq!(full.report.os_mismatch_count, 1);
        assert_eq!(full.report.pending_count, 1);
        assert_eq!(full.report.admin_required_count, 1);
        assert_eq!(full.report.conflicting_processes, vec!["Discord.exe"]);
        assert_eq!(full.selected_package_count, 2);
        assert_eq!(full.admin_package_count, 1);
        assert!(full.requires_elevation);
        assert!(full.admin_items.contains(&"windhawk".to_string()));
        assert!(full
            .admin_items
            .contains(&"Microsoft.PowerToys".to_string()));
        assert!(full.admin_items.contains(&"essential_runtimes".to_string()));

        let skip_admin = build_restore_dry_run(
            &manifest,
            &win11,
            &["windhawk".to_string(), "taskbarx".to_string()],
            &["Git.Git".to_string()],
            false,
            true,
            true,
            &[],
            &resolver,
        );
        assert!(!skip_admin.requires_elevation);
        assert_eq!(skip_admin.report.os_mismatch_count, 0);
        assert_eq!(skip_admin.report.create_count, 1);
        assert!(skip_admin
            .report
            .items
            .iter()
            .any(|i| i.item_id == "windhawk" && i.action == DryRunAction::SkipAdminRequired));
    }

    #[test]
    fn normalize_absolute_path_handles_nonexistent_parent_traversal_drive_relative_and_loopback_unc(
    ) {
        let collapsed = normalize_absolute_path(Path::new(
            r"Z:\NonExistentRoot\SubDir\..\..\Backups\card.txt",
        ))
        .expect("normalize traversal");
        assert_eq!(collapsed, PathBuf::from(r"Z:\Backups\card.txt"));

        let drive_rel = normalize_absolute_path(Path::new("E:card.txt"));
        assert!(drive_rel.is_err());

        let drives = sample_drives();
        let drive_rel_val =
            validate_recovery_card_path_with_drives("E:card.txt", r"E:\Backups", &drives, "C:");
        assert!(!drive_rel_val.safe);
        assert_eq!(drive_rel_val.reason.as_deref(), Some("invalid_path"));

        let unc_localhost_c = validate_recovery_card_path_with_drives(
            r"\\localhost\C$\Users\tester\card.txt",
            r"E:\Backups",
            &drives,
            "C:",
        );
        assert!(!unc_localhost_c.safe);
        assert_eq!(unc_localhost_c.reason.as_deref(), Some("unc_path"));

        let unc_127_d = validate_recovery_card_path_with_drives(
            r"\\127.0.0.1\D$\Keys\card.txt",
            r"E:\Backups",
            &drives,
            "C:",
        );
        assert!(!unc_127_d.safe);
        assert_eq!(unc_127_d.reason.as_deref(), Some("unc_path"));

        let verbatim_c = validate_recovery_card_path_with_drives(
            r"\\?\C:\Keys\card.txt",
            r"E:\Backups",
            &drives,
            "C:",
        );
        assert!(!verbatim_c.safe);
        assert_eq!(verbatim_c.reason.as_deref(), Some("unc_path"));

        let nonexist_traversal_inside = validate_recovery_card_path_with_drives(
            r"E:\MissingA\MissingB\..\..\Backups\key.txt",
            r"E:\Backups",
            &drives,
            "C:",
        );
        assert!(!nonexist_traversal_inside.safe);
        assert_eq!(
            nonexist_traversal_inside.reason.as_deref(),
            Some("inside_backup_destination")
        );
    }

    #[test]
    fn app_state_enforces_single_active_operation_and_cancellation() {
        let state = AppState::default();
        assert!(!state.cancel_active());

        let (token, op_guard) = state.acquire_cancel_token().expect("first acquire");
        assert!(!token.load(Ordering::Relaxed));

        let second = state.acquire_cancel_token();
        assert!(second.is_err());
        let err_json: serde_json::Value =
            serde_json::from_str(&second.unwrap_err()).expect("valid error json");
        assert_eq!(err_json["code"], "operation_already_running");

        assert!(state.cancel_active());
        assert!(token.load(Ordering::Relaxed));

        drop(op_guard);
        assert!(!state.cancel_active());

        let (reacquired, reacquired_guard) = state
            .acquire_cancel_token()
            .expect("reacquire after guard drop");
        assert!(!reacquired.load(Ordering::Relaxed));
        drop(reacquired_guard);
        assert!(!state.cancel_active());
    }

    #[test]
    fn resolve_backup_recovery_key_requires_valid_key_when_encrypted() {
        assert!(resolve_backup_recovery_key(false, None)
            .expect("unencrypted")
            .is_none());

        let missing = resolve_backup_recovery_key(true, None);
        assert!(missing.is_err());
        let missing_json: serde_json::Value =
            serde_json::from_str(&missing.unwrap_err()).expect("valid error json");
        assert_eq!(missing_json["code"], "key_required");

        let blank_buf = Zeroizing::new("   ".to_string());
        let blank = resolve_backup_recovery_key(true, Some(&blank_buf));
        assert!(blank.is_err());
        let blank_json: serde_json::Value =
            serde_json::from_str(&blank.unwrap_err()).expect("valid error json");
        assert_eq!(blank_json["code"], "key_required");

        let bad_buf = Zeroizing::new("NOT-A-VALID-KEY".to_string());
        let invalid = resolve_backup_recovery_key(true, Some(&bad_buf));
        assert!(invalid.is_err());
        let invalid_json: serde_json::Value =
            serde_json::from_str(&invalid.unwrap_err()).expect("valid error json");
        assert_eq!(invalid_json["code"], "invalid_recovery_key");

        let generated = generate_recovery_key_pair();
        let good_buf = Zeroizing::new(generated.formatted.clone());
        let parsed = resolve_backup_recovery_key(true, Some(&good_buf))
            .expect("valid key")
            .expect("some key");
        assert_eq!(parsed.formatted(), generated.formatted);
    }

    #[test]
    fn filter_windows_settings_bundle_keeps_only_selected_and_recipe_keys() {
        use reclaim_win::{CapturedRegistryValue, PortableServiceSpec, RegistryValueKind};

        let bundle = WindowsSettingsBundle {
            source_os: Some(sample_os(false)),
            license: None,
            registry_values: vec![
                CapturedRegistryValue {
                    module_id: "explorer".to_string(),
                    hive: "HKCU".to_string(),
                    subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer".to_string(),
                    value_name: "Hidden".to_string(),
                    kind: RegistryValueKind::Dword,
                    data: "1".to_string(),
                    os_compat: OsCompat::Common,
                    requires_admin: false,
                },
                CapturedRegistryValue {
                    module_id: "win10_taskbar".to_string(),
                    hive: "HKCU".to_string(),
                    subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
                        .to_string(),
                    value_name: "TaskbarSmallIcons".to_string(),
                    kind: RegistryValueKind::Dword,
                    data: "1".to_string(),
                    os_compat: OsCompat::Win10Only,
                    requires_admin: false,
                },
                CapturedRegistryValue {
                    module_id: "windhawk".to_string(),
                    hive: "HKLM".to_string(),
                    subkey: r"SOFTWARE\Windhawk".to_string(),
                    value_name: "Storage".to_string(),
                    kind: RegistryValueKind::String,
                    data: "default".to_string(),
                    os_compat: OsCompat::Common,
                    requires_admin: true,
                },
            ],
            displays: Vec::new(),
            hosts_content: Some("127.0.0.1 localhost".to_string()),
            env_vars: Vec::new(),
            startup_entries: Vec::new(),
            portable_services: vec![PortableServiceSpec {
                service_name: "GoodbyeDPI".to_string(),
                display_name: "GoodbyeDPI".to_string(),
                binary_path: r"D:\Tools\goodbyedpi.exe".to_string(),
                arguments: None,
                start_type: "auto".to_string(),
                description: None,
                bundled_driver_files: Vec::new(),
            }],
            scheduled_tasks: Vec::new(),
            icc_profiles: Vec::new(),
        };

        let common_only: BTreeSet<&str> = ["windows_settings_common"].into_iter().collect();
        let filtered_common =
            filter_windows_settings_bundle(bundle.clone(), &common_only).expect("common bundle");
        assert_eq!(filtered_common.registry_values.len(), 1);
        assert_eq!(filtered_common.registry_values[0].module_id, "explorer");
        assert!(filtered_common.hosts_content.is_none());
        assert!(filtered_common.portable_services.is_empty());
        assert!(!windows_settings_bundle_requires_admin(&filtered_common));

        let windhawk_only: BTreeSet<&str> = ["windhawk"].into_iter().collect();
        let filtered_wh =
            filter_windows_settings_bundle(bundle.clone(), &windhawk_only).expect("windhawk");
        assert_eq!(filtered_wh.registry_values.len(), 1);
        assert_eq!(filtered_wh.registry_values[0].module_id, "windhawk");
        assert!(windows_settings_bundle_requires_admin(&filtered_wh));

        let service_only: BTreeSet<&str> = ["portable_service_goodbyedpi"].into_iter().collect();
        let filtered_svc =
            filter_windows_settings_bundle(bundle.clone(), &service_only).expect("service bundle");
        assert!(filtered_svc.registry_values.is_empty());
        assert!(filtered_svc.hosts_content.is_none());
        assert_eq!(filtered_svc.portable_services.len(), 1);
        assert!(windows_settings_bundle_requires_admin(&filtered_svc));

        let hosts_only: BTreeSet<&str> = ["windows_hosts"].into_iter().collect();
        let filtered_hosts =
            filter_windows_settings_bundle(bundle, &hosts_only).expect("hosts bundle");
        assert!(filtered_hosts.hosts_content.is_some());
        assert!(windows_settings_bundle_requires_admin(&filtered_hosts));
    }

    #[test]
    fn merge_rollback_modules_preserves_granular_module_ids() {
        let mut session = RollbackSession {
            session_id: "s1".to_string(),
            backup_id: "b1".to_string(),
            backup_dir: r"E:\Backup".to_string(),
            created_at: Utc::now(),
            modules: Vec::new(),
            original_file_attributes: BTreeMap::new(),
        };
        let incoming = vec![
            RollbackModuleRecord {
                module_id: "hosts".to_string(),
                module_name: "Hosts File".to_string(),
                phase: 3,
                requires_admin: true,
                applied_at: Utc::now(),
                undone: false,
                operations: vec![RollbackOperation::DeleteCreatedFile {
                    path: r"C:\Windows\System32\drivers\etc\hosts".to_string(),
                }],
            },
            RollbackModuleRecord {
                module_id: "service_GoodbyeDPI".to_string(),
                module_name: "GoodbyeDPI".to_string(),
                phase: 1,
                requires_admin: true,
                applied_at: Utc::now(),
                undone: false,
                operations: vec![RollbackOperation::DeleteCreatedService {
                    service_name: "GoodbyeDPI".to_string(),
                }],
            },
        ];
        merge_rollback_modules(
            &mut session,
            incoming,
            Vec::new(),
            "windows_settings_elevated",
            "Windows Settings (Elevated)",
            3,
        );
        assert_eq!(session.modules.len(), 2);
        assert_eq!(session.modules[0].module_id, "hosts");
        assert_eq!(session.modules[1].module_id, "service_GoodbyeDPI");
    }

    #[test]
    fn collect_chromium_extensions_and_obs_rewrite_work_end_to_end() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let prof_dir = tmp.path().join("Default");
        fs::create_dir_all(&prof_dir).expect("mkdir prof");
        let prefs = prof_dir.join("Preferences");
        fs::write(
            &prefs,
            r#"{
                "extensions": {
                    "settings": {
                        "cjpalhdlnbpafiamejdnhcphjbkeiagm": {
                            "location": 1,
                            "state": 1,
                            "manifest": { "name": "uBlock Origin", "version": "1.60.0" }
                        },
                        "unpacked_dev_ext": {
                            "location": 4,
                            "state": 1,
                            "path": "D:\\Dev\\my-ext",
                            "manifest": { "name": "My Dev Ext", "version": "0.1" }
                        }
                    }
                }
            }"#,
        )
        .expect("write prefs");

        let browser_item = DiscoveredItem {
            id: "browser_brave".to_string(),
            name: "Brave Browser".to_string(),
            category: ItemCategory::Browsers,
            source_paths: vec![prefs.to_string_lossy().into_owned()],
            restore_target: "{LOCALAPPDATA}\\BraveSoftware\\Brave-Browser\\User Data".to_string(),
            source_mappings: vec![SourceTargetMapping {
                source_path: prefs.to_string_lossy().into_owned(),
                restore_target:
                    "{LOCALAPPDATA}\\BraveSoftware\\Brave-Browser\\User Data\\Default\\Preferences"
                        .to_string(),
            }],
            size_bytes: 100,
            file_count: 1,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::DpapiWarning,
            requires_admin: false,
            selected_by_default: true,
            process_names: vec!["brave.exe".to_string()],
            registry_keys: Vec::new(),
            notes: None,
            restore_phase: 5,
        };

        let mut artifacts = Vec::new();
        let mut checklist = Vec::new();
        collect_chromium_artifacts(&[browser_item], &mut artifacts, &mut checklist);

        assert_eq!(artifacts.len(), 1);
        assert_eq!(artifacts[0].item_id, "browser_extensions_inventory");
        let parsed: Vec<ChromiumExtensionRecord> =
            serde_json::from_slice(&artifacts[0].bytes).expect("parse ext inventory");
        assert_eq!(parsed.len(), 2);
        assert!(parsed.iter().any(|e| {
            e.id == "cjpalhdlnbpafiamejdnhcphjbkeiagm"
                && e.store_url
                    .as_deref()
                    .is_some_and(|u| u.contains("cjpalhdlnbpafiamejdnhcphjbkeiagm"))
        }));
        assert!(parsed
            .iter()
            .any(|e| e.unpacked && e.unpacked_path.as_deref() == Some(r"D:\Dev\my-ext")));
        assert!(!checklist.is_empty());

        let obs_root = tmp.path().join("obs-studio");
        let scenes_dir = obs_root.join("basic").join("scenes");
        fs::create_dir_all(&scenes_dir).expect("mkdir scenes");
        let scene_file = scenes_dir.join("main.json");
        fs::write(
            &scene_file,
            r#"{"sources":[{"settings":{"file":"D:\\Assets\\overlay.png"}}]}"#,
        )
        .expect("write scene");

        let mut remap = BTreeMap::new();
        remap.insert(r"D:\Assets".to_string(), r"E:\StreamAssets".to_string());
        let rb_journal = RollbackJournal::new(tmp.path().join("rollbacks"));
        let mut rb_session = rb_journal
            .create_session("bkp-obs", tmp.path())
            .expect("create obs rollback session");
        let changed = rewrite_obs_scene_file_safely(
            &scene_file,
            &remap,
            Some((&rb_journal, &mut rb_session)),
        )
        .expect("rewrite scene safely");
        assert!(changed);
        assert!(rb_session
            .modules
            .iter()
            .any(|m| m.module_id == "obs-studio"));
        let updated = fs::read_to_string(&scene_file).expect("read rewritten scene");
        assert!(updated.contains(r"E:\\StreamAssets\\overlay.png"));
    }

    #[test]
    fn hash_and_verify_copied_self_binaries_detects_tampering_and_deletion() {
        use reclaim_core::checksum::{
            sha256_file, verify_copied_binaries_checksums_in_dir, BINARIES_CHECKSUMS_ENC_FILENAME,
            BINARIES_CHECKSUMS_FILENAME,
        };
        use reclaim_core::models::VerifyFailureKind;

        let tmp = tempfile::tempdir().expect("tempdir");
        let src_dir = tmp.path().join("src");
        let dest_root = tmp.path().join("backups");
        fs::create_dir_all(&src_dir).expect("mkdir src");
        fs::create_dir_all(&dest_root).expect("mkdir dest_root");
        fs::write(src_dir.join("data.txt"), b"sample").expect("write sample");

        let bin_src = tmp.path().join("reclaim-cli.exe");
        fs::write(&bin_src, b"original-binary-bytes").expect("write bin");

        let key = RecoveryKey::generate();
        let cancel = AtomicBool::new(false);
        let item = DiscoveredItem {
            id: "sample_app".to_string(),
            name: "Sample App".to_string(),
            category: ItemCategory::AppSettingsMods,
            source_paths: vec![src_dir.to_string_lossy().into_owned()],
            restore_target: r"{APPDATA}\SampleApp".to_string(),
            source_mappings: vec![SourceTargetMapping {
                source_path: src_dir.to_string_lossy().into_owned(),
                restore_target: r"{APPDATA}\SampleApp".to_string(),
            }],
            size_bytes: 6,
            file_count: 1,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            selected_by_default: true,
            process_names: Vec::new(),
            registry_keys: Vec::new(),
            notes: None,
            restore_phase: 3,
        };

        let backup = execute_backup(
            &BackupRequest {
                destination_root: dest_root,
                backup_folder_name: Some("ReclaimBackup_SelfBin".to_string()),
                source_os: sample_os(true),
                items: vec![item],
                packages: Vec::new(),
                hardware_drivers: Vec::new(),
                extra_artifacts: Vec::new(),
                manual_checklist: Vec::new(),
                user_note: None,
                exclusion_rules: ExclusionRules::default(),
                item_exclude_patterns: BTreeMap::new(),
                encrypt: true,
                recovery_key: Some(key.clone()),
                copy_binaries: vec![bin_src],
            },
            &cancel,
            &|_| false,
            &|_| {},
        )
        .expect("encrypted backup with copied binary");

        let crypto = unlock_vault_crypto(&backup.vault_header, &key).expect("unlock backup crypto");
        let backup_dir = &backup.backup_dir;
        let copied_bin = backup_dir.join("reclaim-cli.exe");
        assert!(copied_bin.is_file());
        assert!(backup_dir.join(BINARIES_CHECKSUMS_ENC_FILENAME).is_file());
        assert!(!backup_dir.join(BINARIES_CHECKSUMS_FILENAME).exists());

        let full_ok = verify_backup_integrity(backup_dir, &backup.checksums_path, Some(&crypto))
            .expect("verify integrity ok");
        assert!(full_ok.ok, "failures: {:?}", full_ok.failures);

        fs::write(&copied_bin, b"tampered-binary-bytes").expect("tamper");
        let fake_hash = sha256_file(&copied_bin).expect("hash tampered");
        fs::write(
            backup_dir.join(BINARIES_CHECKSUMS_FILENAME),
            format!("{fake_hash}  reclaim-cli.exe\n"),
        )
        .expect("spoof plaintext");

        let mut tampered_report = VerifyReport {
            ok: true,
            total_files: 1,
            verified_files: 1,
            failures: Vec::new(),
        };
        verify_copied_binaries_checksums_in_dir(
            backup_dir,
            true,
            Some(&crypto),
            &mut tampered_report,
        )
        .expect("verify tamper");
        assert!(!tampered_report.ok);
        assert!(tampered_report
            .failures
            .iter()
            .any(|f| f.kind == VerifyFailureKind::HashMismatch));

        let _ = fs::remove_file(backup_dir.join(BINARIES_CHECKSUMS_FILENAME));
        let mut enc_bytes =
            fs::read(backup_dir.join(BINARIES_CHECKSUMS_ENC_FILENAME)).expect("read enc");
        let last_idx = enc_bytes.len() - 1;
        enc_bytes[last_idx] ^= 0xFF;
        fs::write(backup_dir.join(BINARIES_CHECKSUMS_ENC_FILENAME), enc_bytes)
            .expect("corrupt enc");
        let mut corrupt_enc_report = VerifyReport {
            ok: true,
            total_files: 1,
            verified_files: 1,
            failures: Vec::new(),
        };
        verify_copied_binaries_checksums_in_dir(
            backup_dir,
            true,
            Some(&crypto),
            &mut corrupt_enc_report,
        )
        .expect("verify corrupt enc");
        assert!(!corrupt_enc_report.ok);
        assert_eq!(
            corrupt_enc_report.failures[0].kind,
            VerifyFailureKind::DecryptError
        );

        fs::remove_file(backup_dir.join(BINARIES_CHECKSUMS_ENC_FILENAME)).expect("delete enc");
        let mut missing_enc_report = VerifyReport {
            ok: true,
            total_files: 1,
            verified_files: 1,
            failures: Vec::new(),
        };
        verify_copied_binaries_checksums_in_dir(
            backup_dir,
            true,
            Some(&crypto),
            &mut missing_enc_report,
        )
        .expect("verify missing enc");
        assert!(!missing_enc_report.ok);
        assert_eq!(missing_enc_report.failures.len(), 1);
        assert_eq!(
            missing_enc_report.failures[0].kind,
            VerifyFailureKind::HashMismatch
        );
    }

    #[test]
    fn rollback_system_ops_keep_module_not_undone_until_explicitly_marked() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let journal = RollbackJournal::new(tmp.path());
        let mut session = journal
            .create_session("bkp-1", tmp.path())
            .expect("create session");
        journal.record_custom_op(
            &mut session,
            "goodbyedpi_service",
            "GoodbyeDPI",
            1,
            true,
            RollbackOperation::DeleteCreatedService {
                service_name: "GoodbyeDPI".to_string(),
            },
        );
        journal.save_session(&session).expect("save session");

        let report = journal
            .undo_module(&session.session_id, "goodbyedpi_service")
            .expect("undo module");
        assert!(report.undone_modules.is_empty());
        assert_eq!(report.pending_system_ops.len(), 1);
        assert!(
            !journal
                .load_session(&session.session_id)
                .expect("reload")
                .modules[0]
                .undone
        );

        journal
            .mark_module_undone(&session.session_id, "goodbyedpi_service")
            .expect("mark undone");
        assert!(
            journal
                .load_session(&session.session_id)
                .expect("reload after mark")
                .modules[0]
                .undone
        );
    }

    #[test]
    fn read_manifest_entry_bytes_roundtrips_encrypted_enc_and_unencrypted() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let plaintext = br#"{"hosts_content":null}"#;
        let expected_sha = sha256_bytes(plaintext);

        let payload_dir = tmp.path().join("payload").join("01_system");
        fs::create_dir_all(&payload_dir).expect("create payload dir");
        fs::write(payload_dir.join("windows_settings.json"), plaintext).expect("write payload");

        let plain_entry = ManifestEntry {
            id: "ws-plain".to_string(),
            item_id: "windows_settings_bundle".to_string(),
            item_name: "Windows Settings Bundle".to_string(),
            category: ItemCategory::WindowsSettings,
            relative_payload_path: "payload/01_system/windows_settings.json".to_string(),
            vault_file_id: None,
            source_path: String::new(),
            restore_target: "{LOCALAPPDATA}\\Reclaim\\RestoredMetadata\\windows_settings.json"
                .to_string(),
            size_bytes: plaintext.len() as u64,
            sha256: expected_sha.clone(),
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            restore_phase: 3,
            process_names: Vec::new(),
            is_directory: false,
        };
        let read_plain =
            read_manifest_entry_bytes(tmp.path(), false, &plain_entry, None).expect("read plain");
        assert_eq!(read_plain, plaintext);

        let key = RecoveryKey::generate();
        let salt = VaultCrypto::generate_salt();
        let crypto = VaultCrypto::new(&key, salt);
        let file_id = "11111111-2222-3333-4444-555555555555";
        let vault_dir = tmp.path().join("vault");
        fs::create_dir_all(&vault_dir).expect("create vault dir");
        let ciphertext = crypto
            .encrypt_bytes(plaintext, file_id)
            .expect("encrypt bytes");
        fs::write(vault_dir.join(format!("{file_id}.enc")), ciphertext).expect("write enc");

        let enc_entry = ManifestEntry {
            vault_file_id: Some(file_id.to_string()),
            ..plain_entry
        };
        let read_enc = read_manifest_entry_bytes(tmp.path(), true, &enc_entry, Some(&crypto))
            .expect("read enc");
        assert_eq!(read_enc, plaintext);
    }

    #[test]
    fn read_manifest_entry_bytes_rejects_traversal_and_checksum_mismatch() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let vault_dir = tmp.path().join("vault");
        let payload_dir = tmp.path().join("payload");
        fs::create_dir_all(&vault_dir).expect("create vault dir");
        fs::create_dir_all(&payload_dir).expect("create payload dir");
        fs::write(tmp.path().join("secret.txt"), b"outside").expect("write outside");
        fs::write(payload_dir.join("data.json"), b"actual-bytes").expect("write data");

        let key = RecoveryKey::generate();
        let crypto = VaultCrypto::new(&key, VaultCrypto::generate_salt());

        let base_entry = ManifestEntry {
            id: "e1".to_string(),
            item_id: "windows_settings_bundle".to_string(),
            item_name: "Windows Settings Bundle".to_string(),
            category: ItemCategory::WindowsSettings,
            relative_payload_path: "payload/data.json".to_string(),
            vault_file_id: None,
            source_path: String::new(),
            restore_target: "{LOCALAPPDATA}\\Reclaim\\RestoredMetadata\\windows_settings.json"
                .to_string(),
            size_bytes: 12,
            sha256: sha256_bytes(b"expected-different-bytes"),
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            restore_phase: 3,
            process_names: Vec::new(),
            is_directory: false,
        };

        for bad_id in ["../secret", "sub/id", r"sub\id", "C:evil", ".", ""] {
            let entry = ManifestEntry {
                vault_file_id: Some(bad_id.to_string()),
                ..base_entry.clone()
            };
            let err = read_manifest_entry_bytes(tmp.path(), true, &entry, Some(&crypto))
                .expect_err("must reject unsafe file_id");
            let v: serde_json::Value = serde_json::from_str(&err).expect("json error");
            assert_eq!(v["code"], "unsafe_payload_path");
        }

        for bad_rel in [
            "../secret.txt",
            "payload/../secret.txt",
            r"\Windows\win.ini",
            r"C:\Windows\win.ini",
            "payload/data.json:ads",
            "",
        ] {
            let entry = ManifestEntry {
                relative_payload_path: bad_rel.to_string(),
                ..base_entry.clone()
            };
            let err = read_manifest_entry_bytes(tmp.path(), false, &entry, None)
                .expect_err("must reject unsafe relative_payload_path");
            let v: serde_json::Value = serde_json::from_str(&err).expect("json error");
            assert_eq!(v["code"], "unsafe_payload_path");
        }

        let mismatch_plain = read_manifest_entry_bytes(tmp.path(), false, &base_entry, None)
            .expect_err("must reject plain checksum mismatch");
        let v_plain: serde_json::Value = serde_json::from_str(&mismatch_plain).expect("json error");
        assert_eq!(v_plain["code"], "checksum_mismatch");

        let file_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let ct = crypto
            .encrypt_bytes(b"actual-bytes", file_id)
            .expect("encrypt");
        fs::write(vault_dir.join(format!("{file_id}.enc")), ct).expect("write enc");
        let enc_mismatch_entry = ManifestEntry {
            vault_file_id: Some(file_id.to_string()),
            ..base_entry
        };
        let mismatch_enc =
            read_manifest_entry_bytes(tmp.path(), true, &enc_mismatch_entry, Some(&crypto))
                .expect_err("must reject encrypted checksum mismatch");
        let v_enc: serde_json::Value = serde_json::from_str(&mismatch_enc).expect("json error");
        assert_eq!(v_enc["code"], "checksum_mismatch");
    }

    #[test]
    fn open_folder_helpers_strip_verbatim_and_reject_invalid_paths() {
        assert_eq!(
            strip_windows_verbatim_prefix(Path::new(r"\\?\C:\Users\Test\Backups")),
            PathBuf::from(r"C:\Users\Test\Backups")
        );
        assert_eq!(
            strip_windows_verbatim_prefix(Path::new(r"\\?\UNC\server\share\dir")),
            PathBuf::from(r"\\server\share\dir")
        );
        assert_eq!(
            strip_windows_verbatim_prefix(Path::new(r"E:\ReclaimBackup")),
            PathBuf::from(r"E:\ReclaimBackup")
        );

        let empty_err = open_folder_in_explorer("   ".to_string()).expect_err("reject empty");
        let v_empty: serde_json::Value = serde_json::from_str(&empty_err).expect("json error");
        assert_eq!(v_empty["code"], "invalid_path");

        for unsafe_path in [
            r"\\server\share",
            "//server/share",
            r"\\?\UNC\server\share",
            r"\\.\PhysicalDrive0",
            r"\??\C:\Windows",
            r"relative\folder",
        ] {
            let err = open_folder_in_explorer(unsafe_path.to_string())
                .expect_err("must reject UNC, device, and relative paths");
            let v: serde_json::Value = serde_json::from_str(&err).expect("json error");
            assert_eq!(v["code"], "invalid_path");
        }

        let tmp = tempfile::tempdir().expect("tempdir");
        let file_path = tmp.path().join("sample.txt");
        fs::write(&file_path, b"hello").expect("write file");
        let file_err = open_folder_in_explorer(file_path.to_string_lossy().into_owned())
            .expect_err("reject file");
        let v_file: serde_json::Value = serde_json::from_str(&file_err).expect("json error");
        assert_eq!(v_file["code"], "not_a_directory");

        let missing = tmp.path().join("does_not_exist_dir");
        let missing_err = open_folder_in_explorer(missing.to_string_lossy().into_owned())
            .expect_err("reject missing");
        let v_missing: serde_json::Value = serde_json::from_str(&missing_err).expect("json error");
        assert_eq!(v_missing["code"], "invalid_path");
    }

    #[test]
    fn cli_settings_and_portable_services_bundles_interoperate_with_gui_loader_and_dry_run() {
        use reclaim_win::{CapturedRegistryValue, RegistryValueKind};

        let tmp = tempfile::tempdir().expect("tempdir");
        let sys_dir = tmp.path().join("payload").join("01_system");
        fs::create_dir_all(&sys_dir).expect("mkdir 01_system");

        let services = vec![PortableServiceSpec {
            service_name: "GoodbyeDPI".to_string(),
            display_name: "GoodbyeDPI".to_string(),
            binary_path: r"D:\Tools\goodbyedpi.exe".to_string(),
            arguments: Some("-5".to_string()),
            start_type: "auto".to_string(),
            description: None,
            bundled_driver_files: Vec::new(),
        }];
        let services_bytes = serde_json::to_vec_pretty(&services).expect("ser services");
        fs::write(sys_dir.join("portable_services.json"), &services_bytes).expect("write services");

        let win10_bundle = WindowsSettingsBundle {
            source_os: Some(sample_os(false)),
            registry_values: vec![CapturedRegistryValue {
                module_id: "taskbar_settings".to_string(),
                hive: "HKCU".to_string(),
                subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced".to_string(),
                value_name: "TaskbarSmallIcons".to_string(),
                kind: RegistryValueKind::Dword,
                data: "1".to_string(),
                os_compat: OsCompat::Win10Only,
                requires_admin: false,
            }],
            ..WindowsSettingsBundle::default()
        };
        let win10_bytes = serde_json::to_vec_pretty(&win10_bundle).expect("ser win10");
        fs::write(sys_dir.join("windows_settings_win10.json"), &win10_bytes).expect("write win10");

        let win11_bundle = WindowsSettingsBundle {
            source_os: Some(sample_os(true)),
            registry_values: vec![CapturedRegistryValue {
                module_id: "taskbar_settings".to_string(),
                hive: "HKCU".to_string(),
                subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced".to_string(),
                value_name: "TaskbarAl".to_string(),
                kind: RegistryValueKind::Dword,
                data: "0".to_string(),
                os_compat: OsCompat::Win11Only,
                requires_admin: false,
            }],
            ..WindowsSettingsBundle::default()
        };
        let win11_bytes = serde_json::to_vec_pretty(&win11_bundle).expect("ser win11");
        fs::write(sys_dir.join("windows_settings_win11.json"), &win11_bytes).expect("write win11");

        let entries = vec![
            ManifestEntry {
                id: "cli-svc".to_string(),
                item_id: "portable_services_bundle".to_string(),
                item_name: "Portable Services Definitions".to_string(),
                category: ItemCategory::WindowsSettings,
                relative_payload_path: "payload/01_system/portable_services.json".to_string(),
                vault_file_id: None,
                source_path: String::new(),
                restore_target: "{LOCALAPPDATA}\\Reclaim\\RestoredMetadata\\portable_services.json"
                    .to_string(),
                size_bytes: services_bytes.len() as u64,
                sha256: sha256_bytes(&services_bytes),
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: true,
                restore_phase: 1,
                process_names: Vec::new(),
                is_directory: false,
            },
            ManifestEntry {
                id: "cli-w10".to_string(),
                item_id: "windows_settings_win10".to_string(),
                item_name: "Windows 10 Taskbar & Shell Preferences".to_string(),
                category: ItemCategory::WindowsSettings,
                relative_payload_path: "payload/01_system/windows_settings_win10.json".to_string(),
                vault_file_id: None,
                source_path: String::new(),
                restore_target:
                    "{LOCALAPPDATA}\\Reclaim\\RestoredMetadata\\windows_settings_win10.json"
                        .to_string(),
                size_bytes: win10_bytes.len() as u64,
                sha256: sha256_bytes(&win10_bytes),
                os_compat: OsCompat::Win10Only,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                restore_phase: 3,
                process_names: Vec::new(),
                is_directory: false,
            },
            ManifestEntry {
                id: "cli-w11".to_string(),
                item_id: "windows_settings_win11".to_string(),
                item_name: "Windows 11 Taskbar & Explorer Preferences".to_string(),
                category: ItemCategory::WindowsSettings,
                relative_payload_path: "payload/01_system/windows_settings_win11.json".to_string(),
                vault_file_id: None,
                source_path: String::new(),
                restore_target:
                    "{LOCALAPPDATA}\\Reclaim\\RestoredMetadata\\windows_settings_win11.json"
                        .to_string(),
                size_bytes: win11_bytes.len() as u64,
                sha256: sha256_bytes(&win11_bytes),
                os_compat: OsCompat::Win11Only,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                restore_phase: 3,
                process_names: Vec::new(),
                is_directory: false,
            },
        ];
        let entry_refs: Vec<&ManifestEntry> = entries.iter().collect();
        let win11_os = sample_os(true);

        let (filtered_bundle, warnings) = load_combined_settings_bundle(
            tmp.path(),
            false,
            &entry_refs,
            None,
            &win11_os,
            false,
            &[],
            true,
        );
        assert!(warnings.is_empty());
        let filtered_bundle = filtered_bundle.expect("combined bundle for win11");
        assert_eq!(filtered_bundle.portable_services.len(), 1);
        assert_eq!(
            filtered_bundle.portable_services[0].service_name,
            "GoodbyeDPI"
        );
        assert_eq!(filtered_bundle.registry_values.len(), 1);
        assert_eq!(
            filtered_bundle.registry_values[0].os_compat,
            OsCompat::Win11Only
        );

        let (dry_bundle, dry_warnings) = load_combined_settings_bundle(
            tmp.path(),
            false,
            &entry_refs,
            None,
            &win11_os,
            false,
            &[],
            false,
        );
        assert!(dry_warnings.is_empty());
        let dry_bundle = dry_bundle.expect("dry run combined bundle");
        assert_eq!(dry_bundle.registry_values.len(), 2);

        let manifest = Manifest {
            format_version: 1,
            backup_id: "cli-interop-test".to_string(),
            created_at: Utc::now(),
            source_os: sample_os(false),
            encrypted: false,
            user_note: None,
            entries,
            packages: Vec::new(),
            hardware_drivers: Vec::new(),
            skipped_files: Vec::new(),
            manual_checklist: Vec::new(),
            total_bytes: 0,
            total_files: 3,
        };
        let appdata = tmp.path().join("LocalAppData");
        fs::create_dir_all(&appdata).expect("mkdir appdata");
        let resolver = MapPathResolver::new().with_token("LOCALAPPDATA", &appdata);

        let svc_options =
            build_settings_apply_options(false, false, false, false, true, false, &[]);
        let dry = build_restore_dry_run_with_options(
            &manifest,
            &win11_os,
            &[
                "portable_services_bundle".to_string(),
                "windows_settings_win10".to_string(),
                "windows_settings_win11".to_string(),
            ],
            &[],
            false,
            &svc_options,
            &[],
            &resolver,
            Some(&dry_bundle),
        );

        assert!(dry.requires_elevation);
        assert_eq!(dry.report.os_mismatch_count, 1);
        assert_eq!(dry.report.admin_required_count, 1);
        assert!(dry
            .report
            .items
            .iter()
            .any(|i| i.item_id == "portable_service_goodbyedpi" && i.restore_phase == 1));
        assert!(dry.report.items.iter().any(
            |i| i.os_compat == OsCompat::Win10Only && i.action == DryRunAction::SkipOsMismatch
        ));
        assert!(dry
            .report
            .items
            .iter()
            .any(|i| i.os_compat == OsCompat::Win11Only && i.action == DryRunAction::Overwrite));
        assert!(!dry.report.items.iter().any(|i| matches!(
            i.item_id.as_str(),
            "portable_services_bundle" | "windows_settings_win10" | "windows_settings_win11"
        )));

        let svc_skip_options =
            build_settings_apply_options(false, true, false, false, true, false, &[]);
        let dry_skip = build_restore_dry_run_with_options(
            &manifest,
            &win11_os,
            &[
                "portable_services_bundle".to_string(),
                "windows_settings_win10".to_string(),
                "windows_settings_win11".to_string(),
            ],
            &[],
            false,
            &svc_skip_options,
            &[],
            &resolver,
            Some(&dry_bundle),
        );
        assert!(!dry_skip.requires_elevation);
        assert_eq!(dry_skip.report.admin_required_count, 0);
        assert!(dry_skip.report.items.iter().any(|i| {
            i.item_id == "portable_service_goodbyedpi"
                && i.action == DryRunAction::SkipAdminRequired
        }));
    }

    #[test]
    fn select_backup_items_does_not_readd_unchecked_custom_folders() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let checked_dir = tmp.path().join("checked_custom");
        let unchecked_dir = tmp.path().join("unchecked_custom");
        let unscanned_dir = tmp.path().join("unscanned_custom");
        fs::create_dir_all(&checked_dir).expect("mkdir checked");
        fs::create_dir_all(&unchecked_dir).expect("mkdir unchecked");
        fs::create_dir_all(&unscanned_dir).expect("mkdir unscanned");
        fs::write(checked_dir.join("a.txt"), b"a").expect("write a");
        fs::write(unchecked_dir.join("b.txt"), b"b").expect("write b");
        fs::write(unscanned_dir.join("c.txt"), b"c").expect("write c");

        let rules = ExclusionRules::default();
        let checked_str = checked_dir.to_string_lossy().into_owned();
        let unchecked_str = unchecked_dir.to_string_lossy().into_owned();
        let unscanned_str = unscanned_dir.to_string_lossy().into_owned();

        let scan_items =
            build_custom_folder_items(&[checked_str.clone(), unchecked_str.clone()], &rules);
        assert_eq!(scan_items.len(), 2);
        assert_eq!(scan_items[0].id, "custom_folder_0");
        assert_eq!(scan_items[0].category, ItemCategory::PersonalCloud);
        assert_eq!(scan_items[0].restore_phase, 6);
        assert_eq!(scan_items[1].id, "custom_folder_1");
        assert_eq!(scan_items[1].category, ItemCategory::PersonalCloud);
        assert_eq!(scan_items[1].restore_phase, 6);

        let selected = select_backup_items(
            scan_items,
            &["custom_folder_0".to_string()],
            &[
                checked_str.clone(),
                unchecked_str.clone(),
                unscanned_str.clone(),
            ],
            &rules,
        );
        let selected_sources: Vec<&str> = selected
            .iter()
            .flat_map(|i| i.source_paths.iter().map(String::as_str))
            .collect();
        assert!(selected_sources.contains(&checked_str.as_str()));
        assert!(!selected_sources.contains(&unchecked_str.as_str()));
        assert!(selected_sources.contains(&unscanned_str.as_str()));
    }

    #[test]
    fn composite_package_ids_disambiguate_sources_and_preserve_bare_fallback() {
        let packages = vec![
            PackageEntry {
                id: "esbenp.prettier-vscode".to_string(),
                name: "Prettier (VS Code)".to_string(),
                version: None,
                source: PackageSource::VscodeExtension,
                selected: true,
                requires_admin: false,
            },
            PackageEntry {
                id: "esbenp.prettier-vscode".to_string(),
                name: "Prettier (Cursor)".to_string(),
                version: None,
                source: PackageSource::CursorExtension,
                selected: true,
                requires_admin: false,
            },
            PackageEntry {
                id: "ripgrep".to_string(),
                name: "ripgrep (Scoop)".to_string(),
                version: None,
                source: PackageSource::Scoop,
                selected: true,
                requires_admin: false,
            },
            PackageEntry {
                id: "ripgrep".to_string(),
                name: "ripgrep (Cargo)".to_string(),
                version: None,
                source: PackageSource::Cargo,
                selected: true,
                requires_admin: false,
            },
            PackageEntry {
                id: "Git.Git".to_string(),
                name: "Git".to_string(),
                version: None,
                source: PackageSource::Winget,
                selected: true,
                requires_admin: true,
            },
        ];

        let mut composite_only = BTreeSet::new();
        composite_only.insert("vscode_extension:esbenp.prettier-vscode");
        composite_only.insert("scoop:ripgrep");
        let matched: Vec<PackageSource> = packages
            .iter()
            .filter(|p| package_matches_selection(p, &composite_only))
            .map(|p| p.source)
            .collect();
        assert_eq!(
            matched,
            vec![PackageSource::VscodeExtension, PackageSource::Scoop]
        );

        let manifest = Manifest {
            format_version: 1,
            backup_id: "composite-pkg-test".to_string(),
            created_at: Utc::now(),
            source_os: sample_os(true),
            encrypted: false,
            user_note: None,
            entries: Vec::new(),
            packages,
            hardware_drivers: Vec::new(),
            skipped_files: Vec::new(),
            manual_checklist: Vec::new(),
            total_bytes: 0,
            total_files: 0,
        };
        let os = sample_os(true);
        let resolver = MapPathResolver::new();

        let dry = build_restore_dry_run_with_settings(
            &manifest,
            &os,
            &[],
            &[
                "vscode_extension:esbenp.prettier-vscode".to_string(),
                "Git.Git".to_string(),
            ],
            false,
            false,
            false,
            &[],
            &resolver,
            None,
        );
        assert_eq!(dry.selected_package_count, 2);
        assert_eq!(dry.admin_package_count, 1);
        assert!(dry.requires_elevation);
    }

    #[test]
    fn tokenize_external_asset_path_matches_deepest_user_token() {
        let resolver = MapPathResolver::new()
            .with_token("USERPROFILE", Path::new(r"C:\Users\Alice"))
            .with_token("PICTURES", Path::new(r"C:\Users\Alice\Pictures"));

        assert_eq!(
            tokenize_external_asset_path(r"C:\Users\Alice\Pictures\OBS\overlay.png", &resolver),
            r"{PICTURES}\OBS\overlay.png"
        );
        assert_eq!(
            tokenize_external_asset_path(r"C:\Users\Alice\Custom\bg.mp4", &resolver),
            r"{USERPROFILE}\Custom\bg.mp4"
        );
        assert_eq!(
            tokenize_external_asset_path(r"D:\StreamAssets\alert.webm", &resolver),
            r"D:\StreamAssets\alert.webm"
        );
    }

    #[test]
    fn resolve_steam_screenshot_cap_mb_honors_zero_and_defaults_none() {
        assert_eq!(
            resolve_steam_screenshot_cap_mb(None),
            DEFAULT_STEAM_SCREENSHOT_CAP_MB
        );
        assert_eq!(resolve_steam_screenshot_cap_mb(Some(0)), 0);
        assert_eq!(resolve_steam_screenshot_cap_mb(Some(25)), 25);
    }

    #[test]
    fn apply_pending_handles_mixed_encrypted_and_unencrypted_backup_groups() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src_plain = tmp.path().join("src_plain");
        let src_enc = tmp.path().join("src_enc");
        fs::create_dir_all(&src_plain).expect("mkdir src_plain");
        fs::create_dir_all(&src_enc).expect("mkdir src_enc");
        fs::write(src_plain.join("plain.txt"), b"plain-data").expect("write plain");
        fs::write(src_enc.join("secret.txt"), b"secret-data").expect("write secret");

        let dest_root = tmp.path().join("backups");
        fs::create_dir_all(&dest_root).expect("mkdir dest_root");
        let os = sample_os(true);
        let cancel = AtomicBool::new(false);
        let key = RecoveryKey::generate();

        let plain_item = DiscoveredItem {
            id: "plain_app".to_string(),
            name: "Plain App".to_string(),
            category: ItemCategory::AppSettingsMods,
            source_paths: vec![src_plain.to_string_lossy().into_owned()],
            restore_target: r"{APPDATA}\PlainApp".to_string(),
            source_mappings: vec![SourceTargetMapping {
                source_path: src_plain.to_string_lossy().into_owned(),
                restore_target: r"{APPDATA}\PlainApp".to_string(),
            }],
            size_bytes: 10,
            file_count: 1,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            selected_by_default: true,
            process_names: Vec::new(),
            registry_keys: Vec::new(),
            notes: None,
            restore_phase: 3,
        };
        let enc_item = DiscoveredItem {
            id: "enc_app".to_string(),
            name: "Enc App".to_string(),
            category: ItemCategory::AppSettingsMods,
            source_paths: vec![src_enc.to_string_lossy().into_owned()],
            restore_target: r"{APPDATA}\EncApp".to_string(),
            source_mappings: vec![SourceTargetMapping {
                source_path: src_enc.to_string_lossy().into_owned(),
                restore_target: r"{APPDATA}\EncApp".to_string(),
            }],
            size_bytes: 11,
            file_count: 1,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            selected_by_default: true,
            process_names: Vec::new(),
            registry_keys: Vec::new(),
            notes: None,
            restore_phase: 3,
        };

        let plain_res = execute_backup(
            &BackupRequest {
                destination_root: dest_root.clone(),
                backup_folder_name: Some("ReclaimBackup_Plain".to_string()),
                source_os: os.clone(),
                items: vec![plain_item],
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
            },
            &cancel,
            &|_| false,
            &|_| {},
        )
        .expect("plain backup");

        let enc_res = execute_backup(
            &BackupRequest {
                destination_root: dest_root.clone(),
                backup_folder_name: Some("ReclaimBackup_Enc".to_string()),
                source_os: os.clone(),
                items: vec![enc_item],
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
            },
            &cancel,
            &|_| false,
            &|_| {},
        )
        .expect("encrypted backup");

        let target_appdata = tmp.path().join("target_appdata");
        fs::create_dir_all(&target_appdata).expect("mkdir target_appdata");
        let resolver = MapPathResolver::new().with_token("APPDATA", &target_appdata);

        let pending_path = tmp.path().join("pending.json");
        let rollback_root = tmp.path().join("rollbacks");
        let mut queue = PendingQueue::load(&pending_path).expect("load queue");
        let plain_entry = &plain_res.manifest.entries[0];
        let enc_entry = &enc_res.manifest.entries[0];

        queue.enqueue(PendingEntry {
            id: "pending_plain".to_string(),
            backup_id: plain_res.manifest.backup_id.clone(),
            backup_dir: plain_res.backup_dir.to_string_lossy().into_owned(),
            entry_id: plain_entry.id.clone(),
            item_id: plain_entry.item_id.clone(),
            item_name: plain_entry.item_name.clone(),
            original_target_token: plain_entry.restore_target.clone(),
            resolved_target: None,
            remapped_target: None,
            reason: "app_not_installed".to_string(),
            ready: false,
            created_at: Utc::now(),
            encrypted: Some(false),
        });
        queue.enqueue(PendingEntry {
            id: "pending_enc".to_string(),
            backup_id: enc_res.manifest.backup_id.clone(),
            backup_dir: enc_res.backup_dir.to_string_lossy().into_owned(),
            entry_id: enc_entry.id.clone(),
            item_id: enc_entry.item_id.clone(),
            item_name: enc_entry.item_name.clone(),
            original_target_token: enc_entry.restore_target.clone(),
            resolved_target: None,
            remapped_target: None,
            reason: "app_not_installed".to_string(),
            ready: false,
            created_at: Utc::now(),
            encrypted: Some(true),
        });
        queue.save().expect("save queue");

        let ctx = PendingApplyContext {
            pending_path: &pending_path,
            rollback_root: &rollback_root,
            resolver: &resolver,
            current_os: &os,
            elevated: false,
            allow_os_mismatch: false,
            skip_admin: false,
            cli_exe: None,
        };
        let key_buf = Zeroizing::new(key.formatted());
        let summary = apply_pending_with_context(&ctx, Vec::new(), None, Some(&key_buf))
            .expect("apply mixed queue");

        assert!(summary.failed.is_empty(), "failures: {:?}", summary.failed);
        assert_eq!(summary.applied_ids.len(), 2);
        assert!(summary.applied_ids.contains(&"pending_plain".to_string()));
        assert!(summary.applied_ids.contains(&"pending_enc".to_string()));
        assert_eq!(summary.remaining_count, 0);
        assert_eq!(
            fs::read(target_appdata.join("PlainApp").join("plain.txt")).expect("read plain"),
            b"plain-data"
        );
        assert_eq!(
            fs::read(target_appdata.join("EncApp").join("secret.txt")).expect("read enc"),
            b"secret-data"
        );
    }

    #[test]
    fn apply_pending_fails_closed_on_encryption_downgrade() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src_plain = tmp.path().join("src_plain");
        fs::create_dir_all(&src_plain).expect("mkdir src_plain");
        fs::write(src_plain.join("downgraded.txt"), b"attacker-plaintext")
            .expect("write downgraded");

        let dest_root = tmp.path().join("backups");
        fs::create_dir_all(&dest_root).expect("mkdir dest_root");
        let os = sample_os(true);
        let cancel = AtomicBool::new(false);
        let key = RecoveryKey::generate();

        let item = DiscoveredItem {
            id: "downgrade_app".to_string(),
            name: "Downgrade App".to_string(),
            category: ItemCategory::AppSettingsMods,
            source_paths: vec![src_plain.to_string_lossy().into_owned()],
            restore_target: r"{APPDATA}\DowngradeApp".to_string(),
            source_mappings: vec![SourceTargetMapping {
                source_path: src_plain.to_string_lossy().into_owned(),
                restore_target: r"{APPDATA}\DowngradeApp".to_string(),
            }],
            size_bytes: 18,
            file_count: 1,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            selected_by_default: true,
            process_names: Vec::new(),
            registry_keys: Vec::new(),
            notes: None,
            restore_phase: 3,
        };

        let plain_res = execute_backup(
            &BackupRequest {
                destination_root: dest_root,
                backup_folder_name: Some("ReclaimBackup_Downgrade".to_string()),
                source_os: os.clone(),
                items: vec![item],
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
            },
            &cancel,
            &|_| false,
            &|_| {},
        )
        .expect("plain backup");

        let target_appdata = tmp.path().join("target_appdata");
        fs::create_dir_all(&target_appdata).expect("mkdir target_appdata");
        let resolver = MapPathResolver::new().with_token("APPDATA", &target_appdata);
        let rollback_root = tmp.path().join("rollbacks");
        let entry = &plain_res.manifest.entries[0];
        let key_buf = Zeroizing::new(key.formatted());

        for (case_name, entry_encrypted, supplied_key) in [
            ("expected_encrypted_with_key", Some(true), Some(&key_buf)),
            ("expected_encrypted_without_key", Some(true), None),
            ("legacy_unknown_with_key", None, Some(&key_buf)),
        ] {
            let pending_path = tmp.path().join(format!("pending_{case_name}.json"));
            let mut queue = PendingQueue::load(&pending_path).expect("load queue");
            queue.enqueue(PendingEntry {
                id: format!("pend_{case_name}"),
                backup_id: plain_res.manifest.backup_id.clone(),
                backup_dir: plain_res.backup_dir.to_string_lossy().into_owned(),
                entry_id: entry.id.clone(),
                item_id: entry.item_id.clone(),
                item_name: entry.item_name.clone(),
                original_target_token: entry.restore_target.clone(),
                resolved_target: None,
                remapped_target: None,
                reason: "app_not_installed".to_string(),
                ready: false,
                created_at: Utc::now(),
                encrypted: entry_encrypted,
            });
            queue.save().expect("save queue");

            let ctx = PendingApplyContext {
                pending_path: &pending_path,
                rollback_root: &rollback_root,
                resolver: &resolver,
                current_os: &os,
                elevated: false,
                allow_os_mismatch: false,
                skip_admin: false,
                cli_exe: None,
            };
            let summary = apply_pending_with_context(&ctx, Vec::new(), None, supplied_key)
                .expect("apply_pending_with_context");

            assert!(
                summary.applied_ids.is_empty(),
                "{case_name}: expected no applied entries"
            );
            assert_eq!(summary.failed.len(), 1, "{case_name}: expected 1 failure");
            assert!(
                !summary.failed[0].message.starts_with('{'),
                "{case_name}: expected plain message instead of raw JSON, got {}",
                summary.failed[0].message
            );
            assert!(
                summary.failed[0].message.contains("encrypted=false"),
                "{case_name}: unexpected message {}",
                summary.failed[0].message
            );
            assert_eq!(
                summary.remaining_count, 1,
                "{case_name}: expected entry to remain queued"
            );
            assert!(
                !target_appdata
                    .join("DowngradeApp")
                    .join("downgraded.txt")
                    .exists(),
                "{case_name}: plaintext file must not be written on downgrade"
            );
        }
    }

    #[test]
    fn ipc_err_from_restore_maps_cancelled_and_key_errors() {
        let cancelled = ipc_err_from_restore(RestoreError::Cancelled);
        assert!(
            cancelled.contains(r#""code":"cancelled""#),
            "expected cancelled code, got {cancelled}"
        );

        let key_req = ipc_err_from_restore(RestoreError::KeyRequired);
        assert!(
            key_req.contains(r#""code":"key_required""#),
            "expected key_required code, got {key_req}"
        );

        let invalid_key = ipc_err_from_restore(RestoreError::Crypto(CryptoError::InvalidChecksum));
        assert!(
            invalid_key.contains(r#""code":"invalid_recovery_key""#),
            "expected invalid_recovery_key code, got {invalid_key}"
        );

        let other = ipc_err_from_restore(RestoreError::MissingVaultFileId("e1".to_string()));
        assert!(
            other.contains(r#""code":"restore_error""#),
            "expected restore_error code, got {other}"
        );
    }

    #[test]
    fn primary_rollback_session_guard_persists_absorbs_and_cleans_empty_session() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let journal = RollbackJournal::new(tmp.path());
        let lock = Arc::new(Mutex::new(()));

        let empty_guard = PrimaryRollbackSessionGuard::create(
            journal.clone(),
            "bkp-empty",
            tmp.path(),
            Arc::clone(&lock),
        )
        .expect("create empty guard");
        let empty_id = empty_guard.session.session_id.clone();
        let mut warnings = Vec::new();
        assert_eq!(empty_guard.finish(&mut warnings), None);
        assert!(!journal.session_dir(&empty_id).exists());

        let mut drop_guard = PrimaryRollbackSessionGuard::create(
            journal.clone(),
            "bkp-drop",
            tmp.path(),
            Arc::clone(&lock),
        )
        .expect("create drop guard");
        let drop_id = drop_guard.session.session_id.clone();
        journal.record_created_file(
            &mut drop_guard.session,
            "mod_a",
            "Module A",
            3,
            false,
            Path::new(r"C:\Users\tester\AppData\Roaming\a.txt"),
        );
        drop(drop_guard);
        let persisted = journal
            .load_session(&drop_id)
            .expect("drop must persist non-empty session");
        assert_eq!(persisted.modules.len(), 1);
        assert_eq!(persisted.modules[0].module_id, "mod_a");

        let mut primary = PrimaryRollbackSessionGuard::create(
            journal.clone(),
            "bkp-absorb",
            tmp.path(),
            Arc::clone(&lock),
        )
        .expect("create primary");
        let mut sub = journal
            .create_session("bkp-absorb", tmp.path())
            .expect("create sub");
        let orig_target = tmp.path().join("orig.txt");
        fs::write(&orig_target, b"original").expect("write orig");
        journal
            .backup_before_overwrite(&mut sub, "mod_sub", "Sub Module", 1, false, &orig_target)
            .expect("backup overwrite");
        journal.save_session(&sub).expect("save sub");
        let sub_id = sub.session_id.clone();

        primary.absorb(&sub_id).expect("absorb subsession");
        assert!(!journal.session_dir(&sub_id).exists());
        let saved_id = primary
            .finish(&mut warnings)
            .expect("non-empty primary session id");
        let loaded = journal.load_session(&saved_id).expect("load primary");
        assert_eq!(loaded.modules.len(), 1);
        assert_eq!(loaded.modules[0].module_id, "mod_sub");
        match &loaded.modules[0].operations[0] {
            RollbackOperation::RestoreOverwrittenFile {
                backup_copy_path, ..
            } => {
                assert!(Path::new(backup_copy_path).is_file());
                assert!(backup_copy_path.contains(&saved_id));
            }
            other => panic!("unexpected op: {other:?}"),
        }
    }

    #[test]
    fn partial_undo_pruning_and_undone_markers_work_for_mixed_and_admin_sessions() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let user_root = tmp.path().join("user_rb");
        let user_journal = RollbackJournal::new(&user_root);

        let mut session = user_journal
            .create_session("bkp-prune", tmp.path())
            .expect("create session");
        let op1 = RollbackOperation::RestoreRegistryValue {
            key_path: r"HKCU\Software\WinRAR\General".to_string(),
            value_name: "A".to_string(),
            previous_data: None,
            previous_type: None,
        };
        let op2 = RollbackOperation::DeleteCreatedService {
            service_name: "GoodbyeDPI".to_string(),
        };
        user_journal.record_custom_op(&mut session, "mixed", "Mixed", 3, false, op1.clone());
        user_journal.record_custom_op(&mut session, "mixed", "Mixed", 3, true, op2.clone());
        user_journal.save_session(&session).expect("save session");

        assert!(module_requires_admin_effective(&session.modules[0]));

        prune_completed_ops_from_session(
            &user_journal,
            &session.session_id,
            "mixed",
            std::slice::from_ref(&op1),
        )
        .expect("prune op1");
        let reloaded = user_journal
            .load_session(&session.session_id)
            .expect("reload after prune");
        assert!(!reloaded.modules[0].undone);
        assert_eq!(reloaded.modules[0].operations, vec![op2.clone()]);

        prune_completed_ops_from_session(
            &user_journal,
            &session.session_id,
            "mixed",
            std::slice::from_ref(&op2),
        )
        .expect("prune op2");
        let done = user_journal
            .load_session(&session.session_id)
            .expect("reload after second prune");
        assert!(done.modules[0].undone);
        assert!(done.modules[0].operations.is_empty());

        let admin_stub = RollbackSession {
            session_id: "admin-only-session".to_string(),
            backup_id: "bkp-admin".to_string(),
            backup_dir: r"E:\Backup".to_string(),
            created_at: Utc::now(),
            modules: vec![RollbackModuleRecord {
                module_id: "hosts".to_string(),
                module_name: "Hosts".to_string(),
                phase: 3,
                requires_admin: true,
                applied_at: Utc::now(),
                undone: false,
                operations: vec![RollbackOperation::DeleteCreatedFile {
                    path: r"C:\Windows\System32\drivers\etc\hosts".to_string(),
                }],
            }],
            original_file_attributes: BTreeMap::new(),
        };
        record_undone_marker_in_user_journal(&user_journal, &admin_stub, "hosts");
        let merged =
            load_merged_rollback_sessions_from(&user_root, None).expect("load user merged");
        let marked = merged
            .iter()
            .find(|s| s.session_id == "admin-only-session")
            .expect("undone marker session");
        assert!(marked.modules[0].undone);
        assert!(module_requires_admin_effective(&marked.modules[0]));
    }

    #[test]
    fn apply_pending_rejects_unsafe_backup_dir_and_forwards_os_mismatch_and_skip_admin() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).expect("mkdir src");
        fs::write(src.join("win10.cfg"), b"cfg-data").expect("write cfg");

        let dest_root = tmp.path().join("backups");
        fs::create_dir_all(&dest_root).expect("mkdir dest_root");
        let win10 = sample_os(false);
        let win11 = sample_os(true);
        let cancel = AtomicBool::new(false);

        let win10_item = DiscoveredItem {
            id: "taskbarx".to_string(),
            name: "TaskbarX".to_string(),
            category: ItemCategory::AppSettingsMods,
            source_paths: vec![src.to_string_lossy().into_owned()],
            restore_target: r"{APPDATA}\TaskbarX".to_string(),
            source_mappings: vec![SourceTargetMapping {
                source_path: src.to_string_lossy().into_owned(),
                restore_target: r"{APPDATA}\TaskbarX".to_string(),
            }],
            size_bytes: 8,
            file_count: 1,
            os_compat: OsCompat::Win10Only,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            selected_by_default: true,
            process_names: Vec::new(),
            registry_keys: Vec::new(),
            notes: None,
            restore_phase: 3,
        };

        let backup = execute_backup(
            &BackupRequest {
                destination_root: dest_root,
                backup_folder_name: Some("ReclaimBackup_PendingOpts".to_string()),
                source_os: win10,
                items: vec![win10_item],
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
            },
            &cancel,
            &|_| false,
            &|_| {},
        )
        .expect("backup");

        let target_appdata = tmp.path().join("target_appdata");
        fs::create_dir_all(&target_appdata).expect("mkdir appdata");
        let resolver = MapPathResolver::new().with_token("APPDATA", &target_appdata);
        let pending_path = tmp.path().join("pending.json");
        let rollback_root = tmp.path().join("rollbacks");
        let entry = &backup.manifest.entries[0];

        let mut queue = PendingQueue::load(&pending_path).expect("load queue");
        queue.enqueue(PendingEntry {
            id: "pend_unc".to_string(),
            backup_id: "bkp-unc".to_string(),
            backup_dir: r"\\evil-server\share\backup".to_string(),
            entry_id: "e-unc".to_string(),
            item_id: "unc_item".to_string(),
            item_name: "UNC Item".to_string(),
            original_target_token: r"{APPDATA}\UncItem\a.txt".to_string(),
            resolved_target: None,
            remapped_target: None,
            reason: "app_not_installed".to_string(),
            ready: false,
            created_at: Utc::now(),
            encrypted: Some(false),
        });
        queue.enqueue(PendingEntry {
            id: "pend_win10".to_string(),
            backup_id: backup.manifest.backup_id.clone(),
            backup_dir: backup.backup_dir.to_string_lossy().into_owned(),
            entry_id: entry.id.clone(),
            item_id: entry.item_id.clone(),
            item_name: entry.item_name.clone(),
            original_target_token: entry.restore_target.clone(),
            resolved_target: None,
            remapped_target: None,
            reason: "app_not_installed".to_string(),
            ready: false,
            created_at: Utc::now(),
            encrypted: Some(false),
        });
        queue.save().expect("save queue");

        let ctx_strict = PendingApplyContext {
            pending_path: &pending_path,
            rollback_root: &rollback_root,
            resolver: &resolver,
            current_os: &win11,
            elevated: false,
            allow_os_mismatch: false,
            skip_admin: true,
            cli_exe: None,
        };

        let explicit_unc = apply_pending_with_context(
            &ctx_strict,
            vec!["pend_win10".to_string()],
            Some(r"\\attacker\share\bkp".to_string()),
            None,
        )
        .expect_err("explicit UNC backup_dir must fail immediately");
        let parsed_err: serde_json::Value =
            serde_json::from_str(&explicit_unc).expect("json error");
        assert_eq!(parsed_err["code"], "invalid_path");

        let strict_res = apply_pending_with_context(&ctx_strict, Vec::new(), None, None)
            .expect("strict pending apply");
        assert!(strict_res.applied_ids.is_empty());
        assert_eq!(strict_res.failed.len(), 2);
        assert!(strict_res
            .failed
            .iter()
            .any(|f| f.pending_id == "pend_unc" && f.message.contains("safe local path")));
        assert!(strict_res
            .failed
            .iter()
            .any(|f| f.pending_id == "pend_win10" && f.message.contains("os_compat_mismatch")));

        let ctx_override = PendingApplyContext {
            allow_os_mismatch: true,
            ..ctx_strict
        };
        let override_res =
            apply_pending_with_context(&ctx_override, vec!["pend_win10".to_string()], None, None)
                .expect("override pending apply");
        assert_eq!(override_res.applied_ids, vec!["pend_win10".to_string()]);
        assert!(override_res.failed.is_empty());
        assert_eq!(
            fs::read(target_appdata.join("TaskbarX").join("win10.cfg")).expect("read restored"),
            b"cfg-data"
        );
    }

    #[test]
    fn authorized_paths_and_remap_validation_enforce_local_safety() {
        let state = AppState::default();
        let backup = Path::new(r"E:\Backups\ReclaimBackup_2026");
        assert!(!state.is_backup_dir_authorized(backup));
        state.authorize_backup_dir(backup);
        assert!(state.is_backup_dir_authorized(Path::new(r"e:/backups/reclaimbackup_2026/")));
        assert!(!state.is_backup_dir_authorized(Path::new(r"E:\Backups\Other")));

        let mut ok_remaps = BTreeMap::new();
        ok_remaps.insert(
            "DOCUMENTS".to_string(),
            r"D:\Users\Foo\Documents".to_string(),
        );
        assert!(validate_restore_remaps(&ok_remaps).is_ok());

        for unsafe_target in [
            r"C:\Windows\System32\evil.dll",
            r"C:\Users\Foo\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\x.bat",
            r"\\server\share\dir",
            r"C:\",
        ] {
            let mut bad_remaps = BTreeMap::new();
            bad_remaps.insert("APPDATA".to_string(), unsafe_target.to_string());
            let err = validate_restore_remaps(&bad_remaps)
                .expect_err(&format!("must reject unsafe remap {unsafe_target}"));
            let parsed: serde_json::Value = serde_json::from_str(&err).expect("json error");
            assert_eq!(parsed["code"], "invalid_path");
        }
    }
}
