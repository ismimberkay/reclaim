use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;

use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use reclaim_core::backup::{
    execute_backup, inspect_backup, read_vault_header, unlock_vault_crypto, BackupArtifact,
    BackupError, BackupRequest, CHECKSUMS_ENC_FILENAME, CHECKSUMS_FILENAME,
};
use reclaim_core::checksum::{
    format_checksums, sha256_bytes, sha256_file, verify_backup_integrity, ChecksumEntry,
    BINARIES_CHECKSUMS_ENC_FILENAME, BINARIES_CHECKSUMS_FILENAME, BINARIES_CHECKSUMS_FILE_ID,
};
use reclaim_core::crypto::{RecoveryKey, VaultCrypto};
use reclaim_core::exclusions::{ExclusionRules, DEFAULT_STEAM_SCREENSHOT_CAP_MB};
use reclaim_core::leveldb::extract_localstorage_leveldb;
use reclaim_core::models::{
    BackupSelection, DiscoveredItem, DriveInfo, DryRunAction, DryRunItem, DryRunReport,
    HardwareDriverEntry, ItemCategory, Manifest, ManifestEntry, OsCompat, OsInfo, PackageEntry,
    PackageSource, PendingEntry, Recipe, RollbackOperation, RollbackSession, Sensitivity,
    SourceTargetMapping, VaultHeader, VerifyReport,
};
use reclaim_core::obs::{
    rewrite_obs_scene_paths, scan_obs_scene_assets, ObsAssetScan, DEFAULT_OBS_ASSET_MAX_BYTES,
};
use reclaim_core::path_safety::{
    atomic_write_bytes, is_drive_anchored_windows_path, is_symlink_or_reparse_dir,
    is_unc_or_device_path, is_windows_reserved_device_name, parse_safe_relative_components,
    read_bounded_bytes, read_bounded_string, validate_absolute_target_path,
    validate_safe_restore_target, verify_contained_path, verify_target_ancestors_safe,
    ContainedPathError, MAX_MANIFEST_BYTES, MAX_METADATA_ARTIFACT_BYTES,
};
use reclaim_core::pending::{
    PendingApplyFailure, PendingApplyOptions, PendingApplyResult, PendingError, PendingQueue,
};
use reclaim_core::recipes::{load_builtin_recipes, load_recipes_with_overrides};
use reclaim_core::restore::{
    compute_dry_run, execute_restore, PathTokenResolver, RestoreResult, RestoreSelection,
};
use reclaim_core::rollback::{RollbackJournal, UndoReport};
use reclaim_win::{
    apply_network_bundle, apply_rollback_system_op_with_session,
    apply_windows_settings_with_options, capture_network_profiles_for_backup,
    capture_recipe_registry_keys, capture_windows_settings, classify_system_disk_for_path,
    clean_lexical_path, current_user_sid, detect_os_info, essential_runtime_packages,
    extract_drive_letter_with_fallback, find_running_processes, format_comfyui_custom_nodes_txt,
    handle_worker_pipe_server, install_elevated_packages, install_selected_packages,
    is_admin_protected_path, is_admin_rollback_op, is_cloud_only_file, is_elevated,
    is_elevated_allowed_package_source, is_path_inside_dir, list_physical_drives,
    normalize_windows_absolute_path, owner_admin_sddl, register_portable_service_with_options,
    run_full_scan, strip_verbatim_prefix, write_file_exclusively_restricted, HardwareReport,
    NetworkApplyReport, NetworkBundle, PackageInstallFailure, PackageInventory,
    PackageRestoreReport, PortableServiceSpec, ScanConfig, SettingsApplyOptions,
    SettingsApplyReport, WindowsPathResolver, WindowsSettingsBundle,
};
use serde::Serialize;
use zeroize::Zeroizing;

const ALL_CATEGORIES: [ItemCategory; 9] = [
    ItemCategory::AppsToolchains,
    ItemCategory::Browsers,
    ItemCategory::GameSaves,
    ItemCategory::AppSettingsMods,
    ItemCategory::DevAi,
    ItemCategory::WindowsSettings,
    ItemCategory::NetworkVpn,
    ItemCategory::HardwareDrivers,
    ItemCategory::PersonalCloud,
];

/// Local-first Windows environment discovery, encrypted backup, verification, and phased restore CLI.
#[derive(Debug, Parser)]
#[command(
    name = "reclaim-cli",
    version,
    about = "Reclaim Windows Environment Backup & Restore CLI"
)]
struct Cli {
    #[arg(long, hide = true)]
    worker_pipe: Option<String>,

    #[arg(long, hide = true)]
    worker_token_file: Option<PathBuf>,

    /// Emit machine-readable JSON on stdout with empty stderr.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

/// Available Reclaim CLI subcommands.
#[derive(Debug, Subcommand)]
enum Commands {
    /// Discover installed apps, browsers, game saves, dotfiles, recipes, settings, and drives.
    Scan(ScanArgs),
    /// Create an optionally encrypted, SHA-256 checksummed backup in the target directory.
    Backup(BackupArgs),
    /// Inspect a backup's vault header, manifest, packages, hardware report, and OS compatibility.
    Inspect(InspectArgs),
    /// Verify SHA-256 integrity of all payload/vault files and copied binaries in a backup.
    Verify(VerifyArgs),
    /// Preview (--dry-run) or execute a phased restore from an existing backup.
    Restore(RestoreArgs),
    /// List, rescan, remap, or apply deferred pending restore entries.
    Pending(PendingArgs),
    /// List or undo recorded per-module/per-phase rollback sessions.
    Rollback(RollbackArgs),
}

#[derive(Debug, Args)]
struct KeyArgs {
    /// Name of the environment variable holding the 54-character Crockford Base32 recovery key.
    #[arg(long = "key-env", value_name = "VAR", conflicts_with = "key_stdin")]
    key_env: Option<String>,

    /// Read the 54-character Crockford Base32 recovery key from standard input.
    #[arg(long = "key-stdin", conflicts_with = "key_env")]
    key_stdin: bool,
}

#[derive(Debug, Args)]
struct ScanArgs {
    /// Directory containing additional or override JSON app/mod recipes.
    #[arg(long, value_name = "DIR")]
    recipes: Option<PathBuf>,

    /// Extra project root directory to scan for .env files (repeatable).
    #[arg(long = "env-root", value_name = "DIR")]
    env_roots: Vec<PathBuf>,

    /// Additional custom folder to include in discovery (repeatable).
    #[arg(long = "custom-folder", value_name = "DIR")]
    custom_folders: Vec<PathBuf>,

    /// Maximum Steam screenshot folder size in MB before skipping (default: 50).
    #[arg(long = "screenshot-cap-mb", value_name = "MB")]
    screenshot_cap_mb: Option<u64>,
}

#[derive(Debug, Args)]
struct BackupArgs {
    /// Root destination directory where a timestamped backup folder will be created.
    #[arg(long, value_name = "DIR")]
    dest: PathBuf,

    /// Path to a BackupSelection JSON file specifying item IDs, packages, custom folders, and options.
    #[arg(long, value_name = "FILE")]
    selection: Option<PathBuf>,

    /// Comma-separated list of discovered item IDs to back up.
    #[arg(long, value_delimiter = ',', value_name = "ID,...")]
    items: Vec<String>,

    /// Encrypt the backup vault with AES-256-GCM using a newly generated 54-character recovery key.
    #[arg(long)]
    encrypt: bool,

    /// Exclusively write the generated recovery key to this path outside the backup destination.
    #[arg(long = "key-out", value_name = "FILE")]
    key_out: Option<PathBuf>,

    /// Optional human-readable note stored inside manifest.json.
    #[arg(long, value_name = "TEXT")]
    note: Option<String>,

    /// Copy reclaim-cli.exe (and companion reclaim.exe if found) into the backup folder with SHA-256 hashes.
    #[arg(long = "copy-self")]
    copy_self: bool,

    /// Run full SHA-256 verification immediately after writing the backup.
    #[arg(long)]
    verify: bool,

    /// Directory containing additional or override JSON app/mod recipes.
    #[arg(long, value_name = "DIR")]
    recipes: Option<PathBuf>,

    /// Allow writing the backup or recovery key file to the system drive or same physical disk.
    #[arg(long = "allow-system-disk")]
    allow_system_disk: bool,
}

#[derive(Debug, Args)]
struct InspectArgs {
    /// Path to the backup folder containing vault_header.json.
    #[arg(value_name = "BACKUP_DIR")]
    backup_dir: PathBuf,

    #[command(flatten)]
    key: KeyArgs,
}

#[derive(Debug, Args)]
struct VerifyArgs {
    /// Path to the backup folder containing vault_header.json and checksums.
    #[arg(value_name = "BACKUP_DIR")]
    backup_dir: PathBuf,

    #[command(flatten)]
    key: KeyArgs,
}

/// Restore phase filter for `reclaim-cli restore --phase`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum RestorePhaseArg {
    /// Run all restore phases (1 through 6) in order.
    All,
    /// Phase 1: portable tools and custom Windows services.
    Services,
    /// Phase 2: package managers and CLI toolchains.
    Apps,
    /// Phase 2: official Microsoft VC++, DirectX, and .NET runtimes.
    Runtimes,
    /// Phase 3: Windows settings, registry keys, hosts, tasks, and network/VPN profiles.
    Settings,
    /// Phase 3: application configs, mods, OBS scenes, and developer/AI dotfiles.
    Appdata,
    /// Phase 4: Steam, Epic, Documents, AppData, and Unreal Engine game saves.
    Saves,
    /// Phase 5: Chromium and Gecko browser profiles and LocalStorage exports.
    Browsers,
    /// Phase 6: local personal folders (Documents, Pictures, Music, Videos, Desktop).
    Personal,
}

impl RestorePhaseArg {
    fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Services => "services",
            Self::Apps => "apps",
            Self::Runtimes => "runtimes",
            Self::Settings => "settings",
            Self::Appdata => "appdata",
            Self::Saves => "saves",
            Self::Browsers => "browsers",
            Self::Personal => "personal",
        }
    }

    fn matches_entry(self, entry: &ManifestEntry) -> bool {
        match self {
            Self::All => true,
            Self::Services => entry.restore_phase == 1,
            Self::Apps | Self::Runtimes => entry.restore_phase == 2,
            Self::Settings => {
                entry.restore_phase == 3
                    && matches!(
                        entry.category,
                        ItemCategory::WindowsSettings
                            | ItemCategory::NetworkVpn
                            | ItemCategory::HardwareDrivers
                    )
            }
            Self::Appdata => {
                entry.restore_phase == 3
                    && matches!(
                        entry.category,
                        ItemCategory::AppSettingsMods | ItemCategory::DevAi
                    )
            }
            Self::Saves => entry.restore_phase == 4,
            Self::Browsers => entry.restore_phase == 5,
            Self::Personal => entry.restore_phase == 6,
        }
    }
}

#[derive(Debug, Args)]
struct RestoreArgs {
    /// Path to the backup folder to restore from.
    #[arg(value_name = "BACKUP_DIR")]
    backup_dir: PathBuf,

    /// Limit restore to a specific phase (default: all).
    #[arg(long, value_enum, default_value_t = RestorePhaseArg::All)]
    phase: RestorePhaseArg,

    /// Comma-separated list of item or package IDs to restore.
    #[arg(long, value_delimiter = ',', value_name = "ID,...")]
    items: Vec<String>,

    /// Override a target path token using TOKEN=PATH (repeatable, e.g. APPDATA=D:\AppData).
    #[arg(long, value_name = "TOKEN=PATH")]
    remap: Vec<String>,

    /// Compute and display the restore plan without modifying files, registry, or services.
    #[arg(long = "dry-run")]
    dry_run: bool,

    /// Skip items that require Administrator privileges instead of failing with elevation_required.
    #[arg(long = "skip-admin")]
    skip_admin: bool,

    /// Allow restoring items tagged for a different Windows major version (e.g. Win10 -> Win11).
    #[arg(long = "allow-os-mismatch")]
    allow_os_mismatch: bool,

    #[arg(
        long = "allow-os-mismatch-item",
        value_delimiter = ',',
        value_name = "ID,...",
        help = "Allow OS mismatch only for specific item IDs (repeatable or comma-separated)."
    )]
    allow_os_mismatch_items: Vec<String>,

    #[arg(
        long = "allow-startup-entries",
        help = "Explicitly allow restoring Windows startup registry Run entries."
    )]
    allow_startup_entries: bool,

    #[arg(
        long = "allow-scheduled-tasks",
        help = "Explicitly allow importing captured Windows scheduled tasks."
    )]
    allow_scheduled_tasks: bool,

    #[arg(
        long = "allow-portable-services",
        help = "Explicitly allow registering portable Windows services."
    )]
    allow_portable_services: bool,

    #[arg(
        long = "allow-auto-start-services",
        help = "Allow registered portable Windows services to configure auto-start and start immediately."
    )]
    allow_auto_start_services: bool,

    /// Also install official Microsoft VC++, DirectX, and .NET runtimes during Phase 2.
    #[arg(long = "include-runtimes")]
    include_runtimes: bool,

    #[command(flatten)]
    key: KeyArgs,
}

#[derive(Debug, Args)]
struct PendingArgs {
    #[command(subcommand)]
    action: PendingAction,
}

/// Actions for managing the deferred pending restore queue.
#[derive(Debug, Subcommand)]
enum PendingAction {
    /// List queued pending restore entries and their readiness state.
    List {
        /// Filter pending entries by backup ID.
        #[arg(long = "backup-id", value_name = "ID")]
        backup_id: Option<String>,
    },
    /// Re-evaluate target tokens on disk and mark newly available entries as ready.
    Rescan,
    /// Assign an explicit target directory to a pending entry so it becomes ready.
    Remap {
        /// Pending entry ID to remap.
        #[arg(long, value_name = "ID")]
        id: String,

        /// Destination directory path for the remapped entry.
        #[arg(long, value_name = "DIR")]
        path: PathBuf,
    },
    /// Apply ready pending restore entries from their source backup.
    Apply {
        /// Apply only the specified pending entry ID.
        #[arg(long, value_name = "ID")]
        id: Option<String>,

        /// Apply ready entries belonging to the specified backup ID.
        #[arg(long = "backup-id", value_name = "ID")]
        backup_id: Option<String>,

        /// Preview which pending entries are ready without restoring files.
        #[arg(long = "dry-run")]
        dry_run: bool,

        /// Skip pending entries that require Administrator privileges.
        #[arg(long = "skip-admin")]
        skip_admin: bool,

        /// Allow restoring OS-mismatched pending entries.
        #[arg(long = "allow-os-mismatch")]
        allow_os_mismatch: bool,

        #[command(flatten)]
        key: KeyArgs,
    },
}

#[derive(Debug, Args)]
struct RollbackArgs {
    #[command(subcommand)]
    action: RollbackAction,
}

/// Actions for inspecting and undoing restore rollback journals.
#[derive(Debug, Subcommand)]
enum RollbackAction {
    /// List recorded restore rollback sessions.
    List,
    /// Undo restored files and system changes from a rollback session.
    Undo {
        /// Rollback session ID to undo.
        #[arg(long, value_name = "ID")]
        session: String,

        /// Undo only a single module/item ID within the session.
        #[arg(long, alias = "item", value_name = "ID", conflicts_with = "phase")]
        module: Option<String>,

        /// Undo all modules in a specific phase (1-6, phase name, or `all`).
        #[arg(long, value_name = "PHASE", conflicts_with = "module")]
        phase: Option<String>,

        /// Skip rollback modules and system operations requiring Administrator privileges.
        #[arg(long = "skip-admin")]
        skip_admin: bool,
    },
}

#[derive(Debug)]
struct CliError {
    code: &'static str,
    message: Option<String>,
    admin_items: Option<Vec<String>>,
}

impl CliError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: Some(message.into()),
            admin_items: None,
        }
    }

    fn elevation_required(admin_items: Vec<String>) -> Self {
        Self {
            code: "elevation_required",
            message: None,
            admin_items: Some(admin_items),
        }
    }

    fn from_backup_error(err: BackupError) -> Self {
        match err {
            BackupError::KeyRequired => Self::new("key_required", err.to_string()),
            BackupError::InvalidRecoveryKey => Self::new("invalid_recovery_key", err.to_string()),
            BackupError::DestinationExists(_) => Self::new("destination_exists", err.to_string()),
            BackupError::Cancelled => Self::new("cancelled", err.to_string()),
            BackupError::InvalidVaultHeader(_) => {
                Self::new("invalid_vault_header", err.to_string())
            }
            other => Self::new("backup_error", other.to_string()),
        }
    }
}

#[derive(Debug, Serialize)]
struct JsonErrorPayload<'a> {
    error: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    admin_items: Option<&'a [String]>,
}

#[derive(Debug, Serialize)]
struct CategorySummary {
    category: ItemCategory,
    item_count: usize,
    selected_count: usize,
    total_bytes: u64,
}

#[derive(Debug, Serialize)]
struct ScanOutput {
    os: OsInfo,
    drives: Vec<DriveInfo>,
    categories: Vec<CategorySummary>,
    items: Vec<DiscoveredItem>,
    packages: PackageInventory,
    hardware: HardwareReport,
    wsl_distros: Vec<String>,
    excluded_estimate_bytes: u64,
}

fn serialize_zeroizing_opt<S: serde::Serializer>(
    val: &Option<Zeroizing<String>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match val {
        Some(s) => serializer.serialize_str(s.as_str()),
        None => serializer.serialize_none(),
    }
}

#[derive(Debug, Serialize)]
struct CopiedBinaryHash {
    filename: String,
    sha256: String,
}

#[derive(Debug, Serialize)]
struct BackupOutput {
    backup_dir: String,
    backup_id: String,
    encrypted: bool,
    total_files: u64,
    total_bytes: u64,
    skipped_files: usize,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_zeroizing_opt"
    )]
    recovery_key: Option<Zeroizing<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_out_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_out_warning: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_last_four: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verify_report: Option<VerifyReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verify_error: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    copied_binaries: Vec<CopiedBinaryHash>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
struct OsCompatibilitySummary {
    source_os: OsInfo,
    current_os: OsInfo,
    cross_os: bool,
    compatible_entries: usize,
    incompatible_entries: usize,
    incompatible_item_ids: Vec<String>,
}

#[derive(Debug, Serialize)]
struct InspectOutput {
    backup_dir: String,
    vault_header: VaultHeader,
    manifest: Manifest,
    os_compatibility: OsCompatibilitySummary,
    hardware_drivers: Vec<HardwareDriverEntry>,
    user_note: Option<String>,
}

#[derive(Debug, Serialize)]
struct VerifyOutput {
    backup_dir: String,
    encrypted: bool,
    #[serde(flatten)]
    report: VerifyReport,
}

#[derive(Debug, Serialize)]
struct RestoreDryRunOutput {
    backup_dir: String,
    dry_run: bool,
    phase: String,
    os_compatibility: OsCompatibilitySummary,
    report: DryRunReport,
    selected_packages: usize,
    include_runtimes: bool,
}

#[derive(Debug, Serialize)]
struct RestoreExecuteOutput {
    backup_dir: String,
    dry_run: bool,
    phase: String,
    result: RestoreResult,
    #[serde(skip_serializing_if = "Option::is_none")]
    package_report: Option<PackageRestoreReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    settings_report: Option<SettingsApplyReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network_report: Option<NetworkApplyReport>,
    #[serde(skip_serializing_if = "is_zero_usize")]
    obs_rewritten_scenes: usize,
    skipped_admin_items: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
    pending_queue_path: String,
    rollback_root: String,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

#[derive(Debug, Serialize)]
struct PendingListOutput {
    path: String,
    total: usize,
    ready: usize,
    entries: Vec<PendingEntry>,
}

#[derive(Debug, Serialize)]
struct PendingApplyDryRunOutput {
    dry_run: bool,
    ready_entries: Vec<PendingEntry>,
    skipped_not_ready: usize,
}

#[derive(Debug, Serialize)]
struct RollbackListOutput {
    root: String,
    sessions: Vec<RollbackSession>,
}

#[derive(Debug, Serialize)]
struct RollbackUndoOutput {
    #[serde(flatten)]
    report: UndoReport,
    applied_system_ops: usize,
    skipped_admin_modules: Vec<String>,
    skipped_admin_ops: Vec<RollbackOperation>,
    system_op_errors: Vec<String>,
}

fn parse_cli_from<I, T>(args: I) -> Result<Cli, (ExitCode, Option<CliError>)>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let raw_args: Vec<std::ffi::OsString> = args.into_iter().map(Into::into).collect();
    let wants_json = raw_args.iter().any(|a| a == "--json");
    match Cli::try_parse_from(&raw_args) {
        Ok(cli) => Ok(cli),
        Err(err) => {
            if err.use_stderr() && wants_json {
                Err((
                    ExitCode::from(2),
                    Some(CliError::new(
                        "invalid_arguments",
                        err.to_string().trim().to_string(),
                    )),
                ))
            } else {
                let code = u8::try_from(err.exit_code()).unwrap_or(2);
                let _ = err.print();
                Err((ExitCode::from(code), None))
            }
        }
    }
}

fn main() -> ExitCode {
    let cli = match parse_cli_from(std::env::args_os()) {
        Ok(cli) => cli,
        Err((code, Some(err))) => {
            emit_error(&err, true);
            return code;
        }
        Err((code, None)) => return code,
    };

    if cli.worker_pipe.is_some() || cli.worker_token_file.is_some() {
        return match (cli.worker_pipe.as_deref(), cli.worker_token_file.as_deref()) {
            (Some(pipe), Some(token_file)) => match handle_worker_pipe_server(pipe, token_file) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("{err}");
                    ExitCode::FAILURE
                }
            },
            _ => {
                eprintln!("--worker-pipe and --worker-token-file must both be provided");
                ExitCode::FAILURE
            }
        };
    }

    let Some(command) = cli.command else {
        if cli.json {
            let err = CliError::new(
                "missing_command",
                "a subcommand is required (run with --help)",
            );
            emit_error(&err, true);
        } else {
            let _ = Cli::command().print_help();
            println!();
        }
        return ExitCode::FAILURE;
    };

    let json = cli.json;
    match run_command(command, json) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            emit_error(&err, json);
            ExitCode::FAILURE
        }
    }
}

fn emit_error(err: &CliError, json: bool) {
    if json {
        let payload = JsonErrorPayload {
            error: err.code,
            message: err.message.as_deref(),
            admin_items: err.admin_items.as_deref(),
        };
        if let Ok(text) = serde_json::to_string_pretty(&payload) {
            println!("{text}");
        }
    } else if let Some(items) = &err.admin_items {
        eprintln!(
            "error [{}]: administrator privileges required for: {}",
            err.code,
            items.join(", ")
        );
    } else if let Some(msg) = &err.message {
        eprintln!("error [{}]: {msg}", err.code);
    } else {
        eprintln!("error [{}]", err.code);
    }
}

fn print_json<T: Serialize>(value: &T) -> Result<(), CliError> {
    let text = Zeroizing::new(
        serde_json::to_string_pretty(value)
            .map_err(|e| CliError::new("serialization_error", e.to_string()))?,
    );
    println!("{}", text.as_str());
    Ok(())
}

fn run_command(command: Commands, json: bool) -> Result<bool, CliError> {
    match command {
        Commands::Scan(args) => cmd_scan(args, json).map(|()| true),
        Commands::Backup(args) => cmd_backup(args, json),
        Commands::Inspect(args) => cmd_inspect(args, json).map(|()| true),
        Commands::Verify(args) => cmd_verify(args, json),
        Commands::Restore(args) => cmd_restore(args, json),
        Commands::Pending(args) => cmd_pending(args, json),
        Commands::Rollback(args) => cmd_rollback(args, json),
    }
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

fn load_recovery_key(key_args: &KeyArgs) -> Result<Option<RecoveryKey>, CliError> {
    if let Some(var_name) = &key_args.key_env {
        let raw = Zeroizing::new(std::env::var(var_name).map_err(|_| {
            CliError::new(
                "key_env_missing",
                format!("environment variable '{var_name}' is not set"),
            )
        })?);
        let trimmed = raw.trim_start_matches('\u{feff}').trim();
        if trimmed.is_empty() {
            return Err(CliError::new(
                "key_env_missing",
                format!("environment variable '{var_name}' is empty"),
            ));
        }
        let parsed = RecoveryKey::parse(trimmed)
            .map_err(|e| CliError::new("invalid_recovery_key", e.to_string()))?;
        return Ok(Some(parsed));
    }

    if key_args.key_stdin {
        let mut raw = Zeroizing::new(String::new());
        io::stdin().read_to_string(&mut raw).map_err(|e| {
            CliError::new("io_error", format!("failed to read key from stdin: {e}"))
        })?;
        let trimmed = raw.trim_start_matches('\u{feff}').trim();
        if trimmed.is_empty() {
            return Err(CliError::new(
                "key_stdin_empty",
                "no recovery key was provided on stdin",
            ));
        }
        let parsed = RecoveryKey::parse(trimmed)
            .map_err(|e| CliError::new("invalid_recovery_key", e.to_string()))?;
        return Ok(Some(parsed));
    }

    Ok(None)
}

fn system_drive_fallback() -> String {
    std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string())
}

fn has_reserved_or_ads_component(path: &Path) -> bool {
    for comp in path.components() {
        if let Component::Normal(part) = comp {
            let s = part.to_string_lossy();
            if s.contains(':') || is_windows_reserved_device_name(&s) {
                return true;
            }
        }
    }
    false
}

fn check_destination_disk_safety(
    dest: &Path,
    allow_system_disk: bool,
    drives: &[DriveInfo],
) -> Result<PathBuf, CliError> {
    let norm = normalize_windows_absolute_path(dest)
        .map_err(|e| CliError::new("invalid_destination", e))?;

    if allow_system_disk {
        return Ok(norm);
    }

    let sys_drive = system_drive_fallback();
    if classify_system_disk_for_path(&norm, drives, &sys_drive).is_some() {
        let drive_letter =
            extract_drive_letter_with_fallback(&norm, &sys_drive).unwrap_or(sys_drive);
        return Err(CliError::new(
            "system_disk_blocked",
            format!(
                "refusing to write backup to '{drive_letter}' (system drive or same physical disk as system drive); pass --allow-system-disk to override"
            ),
        ));
    }

    Ok(norm)
}

fn validate_key_out_path(
    key_out: &Path,
    dest: &Path,
    allow_system_disk: bool,
    drives: &[DriveInfo],
) -> Result<(PathBuf, Option<String>), CliError> {
    let sys_drive = system_drive_fallback();
    let raw_key_out = key_out.to_string_lossy();
    let trimmed_key_out = raw_key_out.trim();
    if is_unc_or_device_path(trimmed_key_out) {
        let lex = clean_lexical_path(&strip_verbatim_prefix(Path::new(trimmed_key_out)));
        if !allow_system_disk && classify_system_disk_for_path(&lex, drives, &sys_drive).is_some() {
            let drive_letter =
                extract_drive_letter_with_fallback(&lex, &sys_drive).unwrap_or(sys_drive);
            return Err(CliError::new(
                "key_out_system_disk_blocked",
                format!(
                    "refusing to write recovery key to '{drive_letter}' (system drive or same physical disk as system drive); pass --allow-system-disk to override"
                ),
            ));
        }
        return Err(CliError::new(
            "invalid_key_out",
            format!(
                "--key-out path '{trimmed_key_out}' must be a local drive path (UNC and device paths are rejected)"
            ),
        ));
    }

    let norm_dest = normalize_windows_absolute_path(dest)
        .map_err(|e| CliError::new("invalid_destination", e))?;
    let norm_key_out = normalize_windows_absolute_path(key_out)
        .map_err(|e| CliError::new("invalid_key_out", e))?;

    let norm_key_str = norm_key_out.to_string_lossy();
    if is_unc_or_device_path(&norm_key_str)
        || !is_drive_anchored_windows_path(&norm_key_str)
        || validate_absolute_target_path(&norm_key_str).is_err()
    {
        return Err(CliError::new(
            "invalid_key_out",
            format!(
                "--key-out path '{}' must be a safe local drive path",
                norm_key_out.display()
            ),
        ));
    }

    if has_reserved_or_ads_component(&norm_key_out) {
        return Err(CliError::new(
            "invalid_key_out",
            format!(
                "--key-out path '{}' contains a reserved device name or alternate data stream",
                norm_key_out.display()
            ),
        ));
    }

    if is_path_inside_dir(&norm_key_out, &norm_dest) {
        return Err(CliError::new(
            "invalid_key_out",
            format!(
                "--key-out path '{}' must be outside backup destination '{}'",
                norm_key_out.display(),
                norm_dest.display()
            ),
        ));
    }

    let warning = if classify_system_disk_for_path(&norm_key_out, drives, &sys_drive).is_some() {
        let drive_letter =
            extract_drive_letter_with_fallback(&norm_key_out, &sys_drive).unwrap_or(sys_drive);
        if !allow_system_disk {
            return Err(CliError::new(
                "key_out_system_disk_blocked",
                format!(
                    "refusing to write recovery key to '{drive_letter}' (system drive or same physical disk as system drive); pass --allow-system-disk to override"
                ),
            ));
        }
        Some(format!(
            "recovery key path '{}' is on system disk '{drive_letter}' and may be lost during OS reinstall",
            norm_key_out.display()
        ))
    } else {
        None
    };

    Ok((norm_key_out, warning))
}

fn write_key_file_exclusively(
    norm_key_out: &Path,
    recovery_key: &RecoveryKey,
) -> Result<PathBuf, CliError> {
    verify_target_ancestors_safe(norm_key_out).map_err(|e| CliError::new("invalid_key_out", e))?;

    if let Some(parent) = norm_key_out.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| CliError::new("io_error", format!("failed to create key dir: {e}")))?;
        }
    }

    let formatted = Zeroizing::new(recovery_key.formatted());
    let content = Zeroizing::new(format!("{}\n", formatted.as_str()));
    let user_sid = current_user_sid();
    let sddl = owner_admin_sddl(user_sid.as_deref());
    write_file_exclusively_restricted(norm_key_out, content.as_bytes(), &sddl).map_err(|e| {
        CliError::new(
            "key_out_failed",
            format!(
                "failed to exclusively create key file '{}': {e}",
                norm_key_out.display()
            ),
        )
    })?;

    Ok(norm_key_out.to_path_buf())
}

fn summarize_categories(items: &[DiscoveredItem]) -> Vec<CategorySummary> {
    ALL_CATEGORIES
        .iter()
        .map(|&cat| {
            let mut item_count = 0usize;
            let mut selected_count = 0usize;
            let mut total_bytes = 0u64;
            for item in items.iter().filter(|i| i.category == cat) {
                item_count += 1;
                if item.selected_by_default {
                    selected_count += 1;
                }
                total_bytes = total_bytes.saturating_add(item.size_bytes);
            }
            CategorySummary {
                category: cat,
                item_count,
                selected_count,
                total_bytes,
            }
        })
        .collect()
}

fn compute_os_compatibility(manifest: &Manifest, current_os: &OsInfo) -> OsCompatibilitySummary {
    let mut compatible_entries = 0usize;
    let mut incompatible_entries = 0usize;
    let mut incompatible_ids = BTreeSet::new();

    for entry in &manifest.entries {
        if entry.os_compat.is_compatible_with(current_os) {
            compatible_entries += 1;
        } else {
            incompatible_entries += 1;
            incompatible_ids.insert(entry.item_id.clone());
        }
    }

    OsCompatibilitySummary {
        source_os: manifest.source_os.clone(),
        current_os: current_os.clone(),
        cross_os: manifest.source_os.is_win11() != current_os.is_win11(),
        compatible_entries,
        incompatible_entries,
        incompatible_item_ids: incompatible_ids.into_iter().collect(),
    }
}

fn resolve_recipes_dir_for(explicit: Option<&Path>, exe: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = explicit {
        return Some(dir.to_path_buf());
    }
    if let Some(parent) = exe.and_then(Path::parent) {
        let sibling = parent.join("recipes");
        if sibling.is_dir() {
            return Some(sibling);
        }
        if let Some(grandparent) = parent.parent() {
            let parent_recipes = grandparent.join("recipes");
            if parent_recipes.is_dir() {
                return Some(parent_recipes);
            }
        }
    }
    None
}

fn resolve_recipes_dir(explicit: Option<&Path>) -> Option<PathBuf> {
    let exe = std::env::current_exe().ok();
    resolve_recipes_dir_for(explicit, exe.as_deref())
}

fn load_recipes_resilient(
    extra_recipes_dir: Option<&Path>,
    warnings: &mut Vec<String>,
    json: bool,
) -> Vec<Recipe> {
    match load_recipes_with_overrides(extra_recipes_dir) {
        Ok(recipes) => recipes,
        Err(err) => {
            let msg = format!(
                "failed to load recipe overrides ({err}); falling back to built-in recipes"
            );
            if !json {
                eprintln!("warning: {msg}");
            }
            warnings.push(msg);
            load_builtin_recipes()
        }
    }
}

fn cmd_scan(args: ScanArgs, json: bool) -> Result<(), CliError> {
    let recipes_dir = resolve_recipes_dir(args.recipes.as_deref());
    let config = ScanConfig {
        extra_env_roots: args.env_roots,
        custom_folders: args.custom_folders,
        steam_screenshot_cap_mb: args
            .screenshot_cap_mb
            .unwrap_or(DEFAULT_STEAM_SCREENSHOT_CAP_MB),
        extra_recipes_dir: recipes_dir,
    };

    let result = run_full_scan(&config);
    let categories = summarize_categories(&result.items);
    let output = ScanOutput {
        os: result.os,
        drives: result.drives,
        categories,
        items: result.items,
        packages: result.packages,
        hardware: result.hardware,
        wsl_distros: result.wsl_distros,
        excluded_estimate_bytes: result.excluded_estimate_bytes,
    };

    if json {
        print_json(&output)?;
    } else {
        println!("OS: {}", output.os.summary());
        println!("Drives: {}", output.drives.len());
        for d in &output.drives {
            let tag = if d.is_system_drive {
                " [SYSTEM]"
            } else if d.same_physical_disk_as_system {
                " [SAME_PHYSICAL_DISK_AS_SYSTEM]"
            } else {
                ""
            };
            println!(
                "  {} ({}) {} free bytes{}",
                d.drive_letter, d.file_system, d.free_bytes, tag
            );
        }
        println!("Discovered items: {}", output.items.len());
        println!("Packages: {}", output.packages.entries.len());
        println!("3rd-party drivers: {}", output.hardware.drivers.len());
    }

    Ok(())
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

fn normalize_prefix_path(path: &Path) -> PathBuf {
    normalize_windows_absolute_path(path).unwrap_or_else(|_| clean_lexical_path(path))
}

fn item_matches_extra_env_roots(item: &DiscoveredItem, norm_roots: &[PathBuf]) -> bool {
    if norm_roots.is_empty() {
        return false;
    }
    let path_in_roots = |raw: &str| {
        let norm = normalize_prefix_path(Path::new(raw));
        norm_roots
            .iter()
            .any(|root| is_path_inside_dir(&norm, root))
    };
    item.source_paths.iter().any(|p| path_in_roots(p))
        || item
            .source_mappings
            .iter()
            .any(|m| path_in_roots(&m.source_path))
}

fn select_cli_backup_items(
    scan_items: Vec<DiscoveredItem>,
    has_explicit_selection: bool,
    requested_ids: &[String],
    custom_folders: &[String],
    extra_env_roots: &[PathBuf],
) -> Vec<DiscoveredItem> {
    if !has_explicit_selection {
        return scan_items
            .into_iter()
            .filter(|item| item.selected_by_default)
            .collect();
    }

    let id_set: BTreeSet<&str> = requested_ids.iter().map(String::as_str).collect();
    let keep_custom = !custom_folders.is_empty();
    let norm_env_roots: Vec<PathBuf> = extra_env_roots
        .iter()
        .map(|root| normalize_prefix_path(root))
        .collect();
    let keep_extra_env = !norm_env_roots.is_empty();
    scan_items
        .into_iter()
        .filter(|item| {
            id_set.contains(item.id.as_str())
                || (keep_custom && item.id.starts_with("custom_folder_"))
                || (keep_extra_env
                    && (item.id.starts_with("dotenv_") || item.id.starts_with("ai_comfyui"))
                    && item_matches_extra_env_roots(item, &norm_env_roots))
        })
        .collect()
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

fn collect_copy_self_binaries_for(exe: &Path) -> Vec<PathBuf> {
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

    if exe.is_file() {
        if let Some(dir) = exe.parent() {
            let sibling_gui = dir.join("reclaim.exe");
            if sibling_gui.is_file() && sibling_gui != exe {
                push_unique(sibling_gui);
            }
            let in_companion_subdir = dir.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                n.eq_ignore_ascii_case("binaries") || n.eq_ignore_ascii_case("resources")
            });
            if in_companion_subdir {
                if let Some(parent) = dir.parent() {
                    let parent_gui = parent.join("reclaim.exe");
                    if parent_gui.is_file() && parent_gui != exe {
                        push_unique(parent_gui);
                    }
                }
            }
        }
        push_unique(exe.to_path_buf());
    }
    binaries
}

fn collect_copy_self_binaries() -> Vec<PathBuf> {
    match std::env::current_exe() {
        Ok(exe) => collect_copy_self_binaries_for(&exe),
        Err(_) => Vec::new(),
    }
}

fn sanitize_artifact_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-') {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "item".to_string()
    } else {
        trimmed.to_string()
    }
}

fn unique_profile_slug(raw: &str) -> String {
    let base = sanitize_artifact_segment(raw);
    let digest = sha256_bytes(raw.as_bytes());
    let suffix = &digest[..8];
    format!("{base}_{suffix}")
}

fn normalize_source_key(raw: &str) -> String {
    raw.trim()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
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

fn is_curated_windows_module(module_id: &str) -> bool {
    matches!(
        module_id,
        "personalization"
            | "explorer_advanced"
            | "taskbar_settings"
            | "start_menu"
            | "task_manager"
            | "notifications"
            | "power_plan"
            | "mouse_keyboard"
            | "keyboard_layouts"
    )
}

fn windows_settings_bundle_requires_admin(bundle: &WindowsSettingsBundle) -> bool {
    bundle.hosts_content.is_some()
        || !bundle.portable_services.is_empty()
        || bundle.scheduled_tasks.iter().any(|t| t.requires_admin)
        || bundle.registry_values.iter().any(|v| {
            v.requires_admin || is_admin_protected_path(&format!("{}\\{}", v.hive, v.subkey))
        })
        || bundle
            .env_vars
            .iter()
            .any(|e| e.requires_admin || e.scope.eq_ignore_ascii_case("machine"))
        || bundle.startup_entries.iter().any(|s| s.requires_admin)
}

fn has_any_settings_data(bundle: &WindowsSettingsBundle) -> bool {
    !bundle.registry_values.is_empty()
        || !bundle.displays.is_empty()
        || bundle.hosts_content.is_some()
        || !bundle.env_vars.is_empty()
        || !bundle.startup_entries.is_empty()
        || !bundle.portable_services.is_empty()
        || !bundle.scheduled_tasks.is_empty()
        || !bundle.icc_profiles.is_empty()
}

fn build_filtered_windows_settings_artifacts(
    selected_ids: &BTreeSet<&str>,
    selected_recipes: &[Recipe],
) -> Vec<BackupArtifact> {
    let include_common = selected_ids.contains("windows_settings_common");
    let include_win10 = selected_ids.contains("windows_settings_win10");
    let include_win11 = selected_ids.contains("windows_settings_win11");
    let include_hosts = selected_ids.contains("windows_hosts");
    let include_tasks = selected_ids.contains("windows_scheduled_tasks");
    let include_icc = selected_ids.contains("windows_icc_profiles");
    let has_selected_services = selected_ids
        .iter()
        .any(|id| id.starts_with("portable_service_"));
    let has_recipe_reg_keys = selected_recipes.iter().any(|r| !r.registry_keys.is_empty());

    if !include_common
        && !include_win10
        && !include_win11
        && !include_hosts
        && !include_tasks
        && !include_icc
        && !has_selected_services
        && !has_recipe_reg_keys
    {
        return Vec::new();
    }

    let raw = if include_common
        || include_win10
        || include_win11
        || include_hosts
        || include_tasks
        || include_icc
        || has_selected_services
    {
        capture_windows_settings()
    } else {
        WindowsSettingsBundle {
            source_os: Some(detect_os_info()),
            ..WindowsSettingsBundle::default()
        }
    };

    let mut common_reg = Vec::new();
    let mut win10_reg = Vec::new();
    let mut win11_reg = Vec::new();
    let mut seen_reg: BTreeSet<(String, String, String)> = BTreeSet::new();

    for val in raw.registry_values {
        if !is_curated_windows_module(&val.module_id) {
            continue;
        }
        let key = (
            val.hive.to_ascii_uppercase(),
            val.subkey.to_ascii_lowercase(),
            val.value_name.to_ascii_lowercase(),
        );
        let target = match val.os_compat {
            OsCompat::Common if include_common => Some(&mut common_reg),
            OsCompat::Win10Only if include_win10 => Some(&mut win10_reg),
            OsCompat::Win11Only if include_win11 => Some(&mut win11_reg),
            _ => None,
        };
        if let Some(bucket) = target {
            if seen_reg.insert(key) {
                bucket.push(val);
            }
        }
    }

    if has_recipe_reg_keys {
        for val in capture_recipe_registry_keys(selected_recipes) {
            let key = (
                val.hive.to_ascii_uppercase(),
                val.subkey.to_ascii_lowercase(),
                val.value_name.to_ascii_lowercase(),
            );
            if !seen_reg.insert(key) {
                continue;
            }
            match val.os_compat {
                OsCompat::Common => common_reg.push(val),
                OsCompat::Win10Only => win10_reg.push(val),
                OsCompat::Win11Only => win11_reg.push(val),
            }
        }
    }

    let selected_services: Vec<PortableServiceSpec> = raw
        .portable_services
        .into_iter()
        .filter(|svc| {
            let id = format!("portable_service_{}", svc.service_name.to_ascii_lowercase());
            selected_ids.contains(id.as_str())
        })
        .collect();

    let mut artifacts = Vec::new();

    if !selected_services.is_empty() {
        if let Ok(bytes) = serde_json::to_vec_pretty(&selected_services) {
            artifacts.push(BackupArtifact {
                item_id: "portable_services_bundle".to_string(),
                item_name: "Portable Services Definitions".to_string(),
                category: ItemCategory::WindowsSettings,
                relative_payload_path: "payload/01_system/portable_services.json".to_string(),
                restore_target: "{LOCALAPPDATA}\\Reclaim\\RestoredMetadata\\portable_services.json"
                    .to_string(),
                bytes,
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: true,
                restore_phase: 1,
            });
        }
    }

    let common_bundle = WindowsSettingsBundle {
        source_os: raw.source_os.clone(),
        license: if include_common { raw.license } else { None },
        registry_values: common_reg,
        displays: if include_common {
            raw.displays
        } else {
            Vec::new()
        },
        hosts_content: if include_hosts {
            raw.hosts_content
        } else {
            None
        },
        env_vars: if include_common {
            raw.env_vars
        } else {
            Vec::new()
        },
        startup_entries: if include_common {
            raw.startup_entries
        } else {
            Vec::new()
        },
        portable_services: Vec::new(),
        scheduled_tasks: if include_tasks {
            raw.scheduled_tasks
        } else {
            Vec::new()
        },
        icc_profiles: if include_icc {
            raw.icc_profiles
        } else {
            Vec::new()
        },
    };

    if has_any_settings_data(&common_bundle) {
        let requires_admin = windows_settings_bundle_requires_admin(&common_bundle);
        if let Ok(bytes) = serde_json::to_vec_pretty(&common_bundle) {
            artifacts.push(BackupArtifact {
                item_id: "windows_settings_bundle".to_string(),
                item_name: "Windows Settings Bundle".to_string(),
                category: ItemCategory::WindowsSettings,
                relative_payload_path: "payload/01_system/windows_settings.json".to_string(),
                restore_target: "{LOCALAPPDATA}\\Reclaim\\RestoredMetadata\\windows_settings.json"
                    .to_string(),
                bytes,
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin,
                restore_phase: 3,
            });
        }
    }

    if !win10_reg.is_empty() {
        let win10_bundle = WindowsSettingsBundle {
            source_os: raw.source_os.clone(),
            registry_values: win10_reg,
            ..WindowsSettingsBundle::default()
        };
        let requires_admin = windows_settings_bundle_requires_admin(&win10_bundle);
        if let Ok(bytes) = serde_json::to_vec_pretty(&win10_bundle) {
            artifacts.push(BackupArtifact {
                item_id: "windows_settings_win10".to_string(),
                item_name: "Windows 10 Taskbar & Shell Preferences".to_string(),
                category: ItemCategory::WindowsSettings,
                relative_payload_path: "payload/01_system/windows_settings_win10.json".to_string(),
                restore_target:
                    "{LOCALAPPDATA}\\Reclaim\\RestoredMetadata\\windows_settings_win10.json"
                        .to_string(),
                bytes,
                os_compat: OsCompat::Win10Only,
                sensitivity: Sensitivity::Normal,
                requires_admin,
                restore_phase: 3,
            });
        }
    }

    if !win11_reg.is_empty() {
        let win11_bundle = WindowsSettingsBundle {
            source_os: raw.source_os,
            registry_values: win11_reg,
            ..WindowsSettingsBundle::default()
        };
        let requires_admin = windows_settings_bundle_requires_admin(&win11_bundle);
        if let Ok(bytes) = serde_json::to_vec_pretty(&win11_bundle) {
            artifacts.push(BackupArtifact {
                item_id: "windows_settings_win11".to_string(),
                item_name: "Windows 11 Taskbar & Explorer Preferences".to_string(),
                category: ItemCategory::WindowsSettings,
                relative_payload_path: "payload/01_system/windows_settings_win11.json".to_string(),
                restore_target:
                    "{LOCALAPPDATA}\\Reclaim\\RestoredMetadata\\windows_settings_win11.json"
                        .to_string(),
                bytes,
                os_compat: OsCompat::Win11Only,
                sensitivity: Sensitivity::Normal,
                requires_admin,
                restore_phase: 3,
            });
        }
    }

    artifacts
}

#[derive(Debug, Clone, Serialize)]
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

fn collect_chromium_localstorage_artifacts(
    items: &[DiscoveredItem],
    warnings: &mut Vec<String>,
    manual_checklist: &mut Vec<String>,
) -> Vec<BackupArtifact> {
    let mut artifacts = Vec::new();
    let mut all_extensions = Vec::new();
    let mut seen_rel: BTreeSet<String> = BTreeSet::new();
    let mut seen_prefs: BTreeSet<String> = BTreeSet::new();

    for item in items {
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

        for src in paths {
            let norm = src.replace('/', "\\").to_ascii_lowercase();
            let src_path = Path::new(src);
            if norm.ends_with("\\local storage\\leveldb") && src_path.is_dir() {
                let profile_name = src_path
                    .parent()
                    .and_then(Path::parent)
                    .and_then(Path::file_name)
                    .and_then(|n| n.to_str())
                    .unwrap_or("Default");

                match extract_localstorage_leveldb(src_path) {
                    Ok(origins) if !origins.is_empty() => {
                        let safe_browser = sanitize_artifact_segment(&item.id);
                        let safe_profile = unique_profile_slug(profile_name);
                        let rel_path = format!(
                            "payload/04_browsers/{safe_browser}/{safe_profile}/localstorage_export.json"
                        );
                        if !seen_rel.insert(rel_path.clone()) {
                            continue;
                        }
                        let payload_val = serde_json::json!({
                            "browser_id": item.id,
                            "browser_name": item.name,
                            "profile": profile_name,
                            "source_dir": src,
                            "origins": origins,
                        });
                        if let Ok(bytes) = serde_json::to_vec_pretty(&payload_val) {
                            artifacts.push(BackupArtifact {
                                item_id: item.id.clone(),
                                item_name: format!("{} LocalStorage ({profile_name})", item.name),
                                category: ItemCategory::Browsers,
                                relative_payload_path: rel_path,
                                restore_target: format!(
                                    "{{LOCALAPPDATA}}\\Reclaim\\RestoredMetadata\\browsers\\{safe_browser}\\{safe_profile}\\localstorage_export.json"
                                ),
                                bytes,
                                os_compat: OsCompat::Common,
                                sensitivity: Sensitivity::Normal,
                                requires_admin: false,
                                restore_phase: 5,
                            });
                        }
                    }
                    Ok(_) => {}
                    Err(err) => warnings.push(format!(
                        "failed to extract Chromium LocalStorage from '{}': {err}",
                        src_path.display()
                    )),
                }
            } else if norm.ends_with("\\preferences") && src_path.is_file() {
                if !seen_prefs.insert(norm) {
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
            artifacts.push(BackupArtifact {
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

    artifacts
}

fn tokenize_external_asset_path(raw: &str, resolver: &WindowsPathResolver) -> String {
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

fn collect_obs_assets_and_artifacts(
    items: &mut [DiscoveredItem],
    warnings: &mut Vec<String>,
) -> Vec<BackupArtifact> {
    let mut artifacts = Vec::new();
    let resolver = WindowsPathResolver::detect();

    for item in items.iter_mut() {
        if !item.id.eq_ignore_ascii_case("obs-studio") {
            continue;
        }
        let mut combined_scan = ObsAssetScan {
            assets: Vec::new(),
            skipped_over_cap: Vec::new(),
            missing_references: Vec::new(),
            total_bytes: 0,
            max_total_bytes: DEFAULT_OBS_ASSET_MAX_BYTES,
        };
        let mut seen_assets: BTreeSet<String> = BTreeSet::new();
        let existing_roots: Vec<PathBuf> = item
            .source_paths
            .iter()
            .map(|p| {
                normalize_windows_absolute_path(Path::new(p)).unwrap_or_else(|_| PathBuf::from(p))
            })
            .collect();

        for src in item.source_paths.clone() {
            let obs_dir = Path::new(&src);
            if !obs_dir.is_dir() {
                continue;
            }
            match scan_obs_scene_assets(obs_dir, DEFAULT_OBS_ASSET_MAX_BYTES) {
                Ok(scan) => {
                    for asset in scan.assets {
                        let key = asset.original_path.replace('/', "\\").to_ascii_lowercase();
                        if !seen_assets.insert(key) {
                            continue;
                        }
                        let asset_path = Path::new(&asset.original_path);
                        let norm_asset = normalize_windows_absolute_path(asset_path)
                            .unwrap_or_else(|_| PathBuf::from(&asset.original_path));
                        let inside_obs = existing_roots
                            .iter()
                            .any(|root| is_path_inside_dir(&norm_asset, root));
                        if !inside_obs && asset_path.is_file() && !is_cloud_only_file(asset_path) {
                            if item.source_mappings.is_empty() {
                                for existing in &item.source_paths {
                                    item.source_mappings.push(SourceTargetMapping {
                                        source_path: existing.clone(),
                                        restore_target: item.restore_target.clone(),
                                    });
                                }
                            }
                            let tokenized =
                                tokenize_external_asset_path(&asset.original_path, &resolver);
                            item.source_mappings.push(SourceTargetMapping {
                                source_path: asset.original_path.clone(),
                                restore_target: tokenized,
                            });
                            item.source_paths.push(asset.original_path.clone());
                            item.file_count = item.file_count.saturating_add(1);
                            item.size_bytes = item.size_bytes.saturating_add(asset.size_bytes);
                        }
                        combined_scan.total_bytes =
                            combined_scan.total_bytes.saturating_add(asset.size_bytes);
                        combined_scan.assets.push(asset);
                    }
                    combined_scan.skipped_over_cap.extend(scan.skipped_over_cap);
                    combined_scan
                        .missing_references
                        .extend(scan.missing_references);
                }
                Err(err) => warnings.push(format!(
                    "failed to scan OBS scene assets in '{}': {err}",
                    obs_dir.display()
                )),
            }
        }

        if !combined_scan.assets.is_empty()
            || !combined_scan.skipped_over_cap.is_empty()
            || !combined_scan.missing_references.is_empty()
        {
            if let Ok(bytes) = serde_json::to_vec_pretty(&combined_scan) {
                artifacts.push(BackupArtifact {
                    item_id: item.id.clone(),
                    item_name: "OBS Scene External Asset Inventory".to_string(),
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

    artifacts
}

fn record_copied_binary_hashes(
    backup_dir: &Path,
    encrypted: bool,
    crypto_opt: Option<&VaultCrypto>,
    copy_binaries: &[PathBuf],
    warnings: &mut Vec<String>,
) -> Vec<CopiedBinaryHash> {
    let mut hashes = Vec::new();
    let mut seen_names = BTreeSet::new();

    for bin in copy_binaries {
        let Some(name) = bin.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !seen_names.insert(name.to_ascii_lowercase()) {
            continue;
        }
        let copied_path = backup_dir.join(name);
        if !copied_path.is_file() {
            continue;
        }
        match sha256_file(&copied_path) {
            Ok(sha256) => hashes.push(CopiedBinaryHash {
                filename: name.to_string(),
                sha256,
            }),
            Err(err) => warnings.push(format!("failed to hash copied binary '{name}': {err}")),
        }
    }

    if !hashes.is_empty() {
        let bin_entries: Vec<ChecksumEntry> = hashes
            .iter()
            .map(|h| ChecksumEntry {
                sha256: h.sha256.clone(),
                relative_path: h.filename.clone(),
            })
            .collect();
        let bin_content = format_checksums(&bin_entries);

        if encrypted {
            let enc_path = backup_dir.join(BINARIES_CHECKSUMS_ENC_FILENAME);
            if !enc_path.is_file() {
                if let Some(crypto) = crypto_opt {
                    match crypto.encrypt_bytes(bin_content.as_bytes(), BINARIES_CHECKSUMS_FILE_ID) {
                        Ok(ciphertext) => {
                            if let Err(err) = atomic_write_bytes(&enc_path, &ciphertext) {
                                warnings.push(format!(
                                    "failed to write {BINARIES_CHECKSUMS_ENC_FILENAME}: {err}"
                                ));
                            }
                        }
                        Err(err) => warnings.push(format!(
                            "failed to encrypt {BINARIES_CHECKSUMS_ENC_FILENAME}: {err}"
                        )),
                    }
                } else {
                    warnings.push(format!(
                        "missing vault crypto when writing {BINARIES_CHECKSUMS_ENC_FILENAME}"
                    ));
                }
            }
        } else {
            let plain_bin_path = backup_dir.join(BINARIES_CHECKSUMS_FILENAME);
            if !plain_bin_path.is_file() {
                if let Err(err) = atomic_write_bytes(&plain_bin_path, bin_content.as_bytes()) {
                    warnings.push(format!(
                        "failed to write {BINARIES_CHECKSUMS_FILENAME}: {err}"
                    ));
                }
            }
        }
    }

    hashes
}

fn cmd_backup(args: BackupArgs, json: bool) -> Result<bool, CliError> {
    if !args.encrypt && args.key_out.is_some() {
        return Err(CliError::new(
            "invalid_arguments",
            "--key-out requires --encrypt",
        ));
    }

    let drives = list_physical_drives();
    let validated_key_out = if let Some(key_out) = &args.key_out {
        Some(validate_key_out_path(
            key_out,
            &args.dest,
            args.allow_system_disk,
            &drives,
        )?)
    } else {
        None
    };

    let norm_dest = check_destination_disk_safety(&args.dest, args.allow_system_disk, &drives)?;

    let selection: Option<BackupSelection> = if let Some(sel_path) = &args.selection {
        let raw = read_bounded_string(sel_path, MAX_MANIFEST_BYTES).map_err(|e| {
            CliError::new(
                "selection_read_failed",
                format!("failed to read selection '{}': {e}", sel_path.display()),
            )
        })?;
        let trimmed = raw.trim_start_matches('\u{feff}');
        let parsed: BackupSelection = serde_json::from_str(trimmed).map_err(|e| {
            CliError::new(
                "selection_parse_failed",
                format!("failed to parse selection '{}': {e}", sel_path.display()),
            )
        })?;
        Some(parsed)
    } else {
        None
    };

    let screenshot_cap_mb = selection
        .as_ref()
        .and_then(|s| s.steam_screenshot_cap_mb)
        .unwrap_or(DEFAULT_STEAM_SCREENSHOT_CAP_MB);
    let rules = ExclusionRules::with_screenshot_cap_mb(screenshot_cap_mb);

    let mut requested_ids: Vec<String> = Vec::new();
    if let Some(sel) = &selection {
        requested_ids.extend(sel.item_ids.iter().cloned());
    }
    requested_ids.extend(args.items.iter().cloned());

    let custom_folders: Vec<String> = selection
        .as_ref()
        .map(|s| s.custom_folders.clone())
        .unwrap_or_default();
    let extra_env_roots: Vec<PathBuf> = selection
        .as_ref()
        .map(|s| s.extra_env_roots.iter().map(PathBuf::from).collect())
        .unwrap_or_default();
    let user_note = args
        .note
        .clone()
        .or_else(|| selection.as_ref().and_then(|s| s.user_note.clone()));

    let fast_custom_only = selection.is_some()
        && requested_ids.is_empty()
        && !custom_folders.is_empty()
        && selection
            .as_ref()
            .is_none_or(|s| s.package_ids.is_empty() && !s.include_essential_runtimes)
        && extra_env_roots.is_empty();

    let mut warnings = Vec::new();

    let (
        source_os,
        mut selected_items,
        selected_packages,
        hardware_drivers,
        mut extra_artifacts,
        manual_checklist,
        item_exclude_patterns,
    ) = if fast_custom_only {
        let items = build_custom_folder_items(&custom_folders, &rules);
        if items.is_empty() {
            return Err(CliError::new(
                "no_matching_items",
                "no existing custom folders were found to back up",
            ));
        }
        (
            detect_os_info(),
            items,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            BTreeMap::new(),
        )
    } else {
        let recipes_dir = resolve_recipes_dir(args.recipes.as_deref());
        let scan_config = ScanConfig {
            extra_env_roots,
            custom_folders: custom_folders.iter().map(PathBuf::from).collect(),
            steam_screenshot_cap_mb: screenshot_cap_mb,
            extra_recipes_dir: recipes_dir.clone(),
        };
        let scan = run_full_scan(&scan_config);

        let recipes = load_recipes_resilient(recipes_dir.as_deref(), &mut warnings, json);
        let mut exclude_map = scan.item_exclude_patterns;
        for r in &recipes {
            if !r.exclude.is_empty() {
                let entry = exclude_map.entry(r.id.clone()).or_default();
                for pat in &r.exclude {
                    if !entry.contains(pat) {
                        entry.push(pat.clone());
                    }
                }
            }
        }

        let has_explicit_selection = selection.is_some() || !args.items.is_empty();
        let mut items: Vec<DiscoveredItem> = select_cli_backup_items(
            scan.items,
            has_explicit_selection,
            &requested_ids,
            &custom_folders,
            &scan_config.extra_env_roots,
        );

        let selected_id_set: BTreeSet<&str> = items.iter().map(|i| i.id.as_str()).collect();
        let include_all_selected_pkgs = selected_id_set.contains("apps_packages_inventory");
        let explicit_pkg_ids: Option<BTreeSet<&str>> = selection
            .as_ref()
            .filter(|sel| !sel.package_ids.is_empty())
            .map(|sel| sel.package_ids.iter().map(String::as_str).collect());

        let mut pkgs: Vec<PackageEntry> = if let Some(pkg_set) = explicit_pkg_ids {
            scan.packages
                .entries
                .into_iter()
                .filter(|p| package_matches_selection(p, &pkg_set))
                .map(|mut p| {
                    p.selected = true;
                    p
                })
                .collect()
        } else if include_all_selected_pkgs {
            scan.packages
                .entries
                .into_iter()
                .filter(|p| p.selected)
                .collect()
        } else {
            Vec::new()
        };

        if selection
            .as_ref()
            .is_some_and(|s| s.include_essential_runtimes)
        {
            for rt in essential_runtime_packages() {
                if !pkgs.iter().any(|p| p.id.eq_ignore_ascii_case(&rt.id)) {
                    pkgs.push(rt);
                }
            }
        }

        if items.is_empty() && pkgs.is_empty() {
            return Err(CliError::new(
                "no_matching_items",
                "no discovered items matched the backup selection",
            ));
        }

        let selected_recipes: Vec<Recipe> = recipes
            .into_iter()
            .filter(|r| selected_id_set.contains(r.id.as_str()))
            .collect();

        let mut artifacts =
            build_filtered_windows_settings_artifacts(&selected_id_set, &selected_recipes);

        if selected_id_set.contains("network_vpn_profiles") {
            let network = capture_network_profiles_for_backup();
            if let Ok(bytes) = serde_json::to_vec_pretty(&network) {
                artifacts.push(BackupArtifact {
                    item_id: "network_vpn_profiles".to_string(),
                    item_name: "Network & VPN Profiles".to_string(),
                    category: ItemCategory::NetworkVpn,
                    relative_payload_path: "payload/08_network_and_hardware/network_profiles.json"
                        .to_string(),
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

        if selected_id_set.contains("hardware_driver_report") {
            if let Ok(bytes) = serde_json::to_vec_pretty(&scan.hardware) {
                artifacts.push(BackupArtifact {
                    item_id: "hardware_driver_report".to_string(),
                    item_name: "Hardware & Driver Inventory".to_string(),
                    category: ItemCategory::HardwareDrivers,
                    relative_payload_path: "payload/08_network_and_hardware/hardware_drivers.json"
                        .to_string(),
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

        if !scan.comfyui_custom_nodes.is_empty()
            && items.iter().any(|i| i.id.starts_with("ai_comfyui"))
        {
            let txt = format_comfyui_custom_nodes_txt(&scan.comfyui_custom_nodes);
            artifacts.push(BackupArtifact {
                item_id: "ai_comfyui".to_string(),
                item_name: "ComfyUI Custom Nodes List".to_string(),
                category: ItemCategory::DevAi,
                relative_payload_path: "payload/06_dev_and_ai/comfyui_custom_nodes.txt".to_string(),
                restore_target:
                    "{LOCALAPPDATA}\\Reclaim\\RestoredMetadata\\comfyui_custom_nodes.txt"
                        .to_string(),
                bytes: txt.into_bytes(),
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                restore_phase: 3,
            });
        }

        let mut checklist = Vec::new();
        artifacts.extend(collect_chromium_localstorage_artifacts(
            &items,
            &mut warnings,
            &mut checklist,
        ));
        artifacts.extend(collect_obs_assets_and_artifacts(&mut items, &mut warnings));

        if items.iter().any(|i| i.category == ItemCategory::Browsers) {
            checklist.push(
                "Export or sync Chromium passwords and cookies manually (Windows DPAPI cannot be transferred across reinstalls)."
                    .to_string(),
            );
        }

        (
            scan.os,
            items,
            pkgs,
            scan.hardware.drivers,
            artifacts,
            checklist,
            exclude_map,
        )
    };

    let (generated_key, written_key_path, key_out_warning) = if args.encrypt {
        let key = RecoveryKey::generate();
        let (written, warning) = if let Some((norm_key_out, warn)) = validated_key_out {
            let path = write_key_file_exclusively(&norm_key_out, &key)?;
            if let Some(msg) = &warn {
                if !json {
                    eprintln!("warning: {msg}");
                }
                warnings.push(msg.clone());
            }
            (Some(path), warn)
        } else {
            (None, None)
        };
        (Some(key), written, warning)
    } else {
        (None, None, None)
    };

    deduplicate_backup_restore_targets(&mut selected_items, &mut extra_artifacts);

    let copy_binaries = if args.copy_self {
        collect_copy_self_binaries()
    } else {
        Vec::new()
    };

    let request = BackupRequest {
        destination_root: norm_dest,
        backup_folder_name: None,
        source_os,
        items: selected_items,
        packages: selected_packages,
        hardware_drivers,
        extra_artifacts,
        manual_checklist,
        user_note,
        exclusion_rules: rules,
        item_exclude_patterns,
        encrypt: args.encrypt,
        recovery_key: generated_key.clone(),
        copy_binaries: copy_binaries.clone(),
    };

    let cancel = AtomicBool::new(false);
    let result = match execute_backup(&request, &cancel, &is_cloud_only_file, &|_| {}) {
        Ok(res) => res,
        Err(err) => {
            if let Some(key_path) = &written_key_path {
                let _ = fs::remove_file(key_path);
            }
            return Err(CliError::from_backup_error(err));
        }
    };

    let key_last_four = result.recovery_key.as_ref().map(RecoveryKey::last_four);
    let recovery_key_out = if written_key_path.is_some() {
        None
    } else {
        result
            .recovery_key
            .as_ref()
            .map(|k| Zeroizing::new(k.formatted()))
    };

    let backup_crypto = if result.vault_header.encrypted {
        match result.recovery_key.as_ref() {
            Some(key) => match unlock_vault_crypto(&result.vault_header, key) {
                Ok(c) => Some(c),
                Err(err) => {
                    warnings.push(format!("failed to unlock vault crypto: {err}"));
                    None
                }
            },
            None => None,
        }
    } else {
        None
    };

    let copied_binaries = if !copy_binaries.is_empty() {
        record_copied_binary_hashes(
            &result.backup_dir,
            result.vault_header.encrypted,
            backup_crypto.as_ref(),
            &copy_binaries,
            &mut warnings,
        )
    } else {
        Vec::new()
    };

    let (verify_report, verify_error) = if args.verify {
        let verify_res: Result<VerifyReport, String> = (|| {
            let crypto = if result.vault_header.encrypted {
                if backup_crypto.is_none() {
                    return Err("missing recovery key for verify".to_string());
                }
                backup_crypto.as_ref()
            } else {
                None
            };
            verify_backup_integrity(&result.backup_dir, &result.checksums_path, crypto)
                .map_err(|e| e.to_string())
        })();
        match verify_res {
            Ok(report) => (Some(report), None),
            Err(err_msg) => {
                warnings.push(format!("verification error: {err_msg}"));
                (None, Some(err_msg))
            }
        }
    } else {
        (None, None)
    };

    let verify_ok = verify_error.is_none() && verify_report.as_ref().is_none_or(|r| r.ok);

    let output = BackupOutput {
        backup_dir: result.backup_dir.to_string_lossy().into_owned(),
        backup_id: result.manifest.backup_id.clone(),
        encrypted: result.vault_header.encrypted,
        total_files: result.manifest.total_files,
        total_bytes: result.manifest.total_bytes,
        skipped_files: result.manifest.skipped_files.len(),
        recovery_key: recovery_key_out,
        key_out_path: written_key_path.map(|p| p.to_string_lossy().into_owned()),
        key_out_warning,
        key_last_four,
        verify_report,
        verify_error,
        copied_binaries,
        warnings,
    };

    if json {
        print_json(&output)?;
    } else {
        println!("Backup created: {}", output.backup_dir);
        println!("Backup ID: {}", output.backup_id);
        println!(
            "Files: {}, Bytes: {}, Skipped: {}",
            output.total_files, output.total_bytes, output.skipped_files
        );
        if let Some(kp) = &output.key_out_path {
            println!("Recovery key written to: {kp}");
        } else if let Some(rk) = &output.recovery_key {
            println!("Recovery key: {}", rk.as_str());
        }
        if let Some(vr) = &output.verify_report {
            println!(
                "Verification: {} ({}/{})",
                if vr.ok { "OK" } else { "FAILED" },
                vr.verified_files,
                vr.total_files
            );
        } else if let Some(ve) = &output.verify_error {
            eprintln!("error [verify_error]: {ve}");
        }
    }

    Ok(verify_ok)
}

fn cmd_inspect(args: InspectArgs, json: bool) -> Result<(), CliError> {
    let key = load_recovery_key(&args.key)?;
    let inspection =
        inspect_backup(&args.backup_dir, key.as_ref()).map_err(CliError::from_backup_error)?;
    let current_os = detect_os_info();
    let os_compatibility = compute_os_compatibility(&inspection.manifest, &current_os);

    let output = InspectOutput {
        backup_dir: inspection.backup_dir.to_string_lossy().into_owned(),
        vault_header: inspection.vault_header,
        hardware_drivers: inspection.manifest.hardware_drivers.clone(),
        user_note: inspection.manifest.user_note.clone(),
        manifest: inspection.manifest,
        os_compatibility,
    };

    if json {
        print_json(&output)?;
    } else {
        println!("Backup: {}", output.backup_dir);
        println!("Backup ID: {}", output.manifest.backup_id);
        println!("Encrypted: {}", output.vault_header.encrypted);
        println!("Source OS: {}", output.os_compatibility.source_os.summary());
        println!(
            "Current OS: {} (cross-OS: {})",
            output.os_compatibility.current_os.summary(),
            output.os_compatibility.cross_os
        );
        println!(
            "Entries: {} ({} compatible, {} OS-mismatched)",
            output.manifest.entries.len(),
            output.os_compatibility.compatible_entries,
            output.os_compatibility.incompatible_entries
        );
        println!("Packages: {}", output.manifest.packages.len());
        println!("Hardware drivers: {}", output.hardware_drivers.len());
        if let Some(note) = &output.user_note {
            println!("Note: {note}");
        }
    }

    Ok(())
}

fn cmd_verify(args: VerifyArgs, json: bool) -> Result<bool, CliError> {
    let header = read_vault_header(&args.backup_dir).map_err(CliError::from_backup_error)?;
    let key = load_recovery_key(&args.key)?;

    let (crypto, checksums_path) = if header.encrypted {
        let k = key.as_ref().ok_or_else(|| {
            CliError::new(
                "key_required",
                "recovery key required to verify encrypted backup (pass --key-env or --key-stdin)",
            )
        })?;
        let c = unlock_vault_crypto(&header, k).map_err(CliError::from_backup_error)?;
        (Some(c), args.backup_dir.join(CHECKSUMS_ENC_FILENAME))
    } else {
        if key.is_some() {
            return Err(CliError::new(
                "invalid_vault_header",
                "recovery key provided for backup reporting encrypted=false",
            ));
        }
        (None, args.backup_dir.join(CHECKSUMS_FILENAME))
    };

    let report = verify_backup_integrity(&args.backup_dir, &checksums_path, crypto.as_ref())
        .map_err(|e| CliError::new("verify_error", e.to_string()))?;
    let ok = report.ok;

    let output = VerifyOutput {
        backup_dir: args.backup_dir.to_string_lossy().into_owned(),
        encrypted: header.encrypted,
        report,
    };

    if json {
        print_json(&output)?;
    } else {
        println!(
            "Verify {}: {} ({}/{} files verified, {} failure(s))",
            output.backup_dir,
            if output.report.ok { "OK" } else { "FAILED" },
            output.report.verified_files,
            output.report.total_files,
            output.report.failures.len()
        );
        for f in &output.report.failures {
            println!("  FAIL {}: {:?} ({})", f.path, f.kind, f.message);
        }
    }

    Ok(ok)
}

fn parse_remap_arg(raw: &str) -> Result<(String, PathBuf), CliError> {
    let Some((token, path)) = raw.split_once('=') else {
        return Err(CliError::new(
            "invalid_remap",
            format!("invalid --remap '{raw}': expected TOKEN=PATH"),
        ));
    };
    let tok = token.trim();
    let dst = path.trim();
    if tok.is_empty() || dst.is_empty() {
        return Err(CliError::new(
            "invalid_remap",
            format!("invalid --remap '{raw}': token and path must both be non-empty"),
        ));
    }
    let validated = validate_absolute_target_path(dst)
        .map_err(|e| CliError::new("invalid_remap", format!("invalid --remap '{raw}': {e}")))?;
    validate_safe_restore_target(&validated)
        .map_err(|e| CliError::new("invalid_remap", format!("invalid --remap '{raw}': {e}")))?;
    Ok((tok.to_string(), validated))
}

fn is_network_profiles_metadata_entry(entry: &ManifestEntry) -> bool {
    entry
        .relative_payload_path
        .replace('\\', "/")
        .eq_ignore_ascii_case("payload/08_network_and_hardware/network_profiles.json")
        || entry
            .restore_target
            .replace('/', "\\")
            .to_ascii_lowercase()
            .ends_with("\\restoredmetadata\\network_profiles.json")
}

fn is_portable_services_metadata_entry(entry: &ManifestEntry) -> bool {
    entry.item_id == "portable_services_bundle"
        || entry
            .relative_payload_path
            .replace('\\', "/")
            .eq_ignore_ascii_case("payload/01_system/portable_services.json")
}

fn is_windows_settings_metadata_entry(entry: &ManifestEntry) -> bool {
    matches!(
        entry.item_id.as_str(),
        "windows_settings_bundle" | "windows_settings_win10" | "windows_settings_win11"
    )
}

fn is_obs_scene_assets_metadata_entry(entry: &ManifestEntry) -> bool {
    let rel = entry.relative_payload_path.replace('\\', "/");
    rel.eq_ignore_ascii_case("payload/03_appdata_roaming/obs-studio/obs_scene_assets.json")
        || rel.eq_ignore_ascii_case("payload/05_app_settings/obs_scene_assets.json")
}

fn read_manifest_entry_bytes(
    backup_dir: &Path,
    encrypted: bool,
    entry: &ManifestEntry,
    crypto_opt: Option<&VaultCrypto>,
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let canonical_root = fs::canonicalize(backup_dir).map_err(|e| {
        CliError::new(
            "io_error",
            format!("failed to canonicalize backup dir: {e}"),
        )
    })?;

    let bytes = if encrypted {
        let crypto = crypto_opt.ok_or_else(|| {
            CliError::new(
                "key_required",
                "recovery key required to read encrypted manifest entry",
            )
        })?;
        let file_id = entry.vault_file_id.as_deref().ok_or_else(|| {
            CliError::new(
                "restore_error",
                format!("missing vault_file_id for encrypted entry '{}'", entry.id),
            )
        })?;
        if parse_safe_relative_components(file_id).is_none_or(|c| c.len() != 1) {
            return Err(CliError::new(
                "restore_error",
                format!("unsafe vault_file_id '{file_id}'"),
            ));
        }
        let rel_components = vec!["vault".to_string(), format!("{file_id}.enc")];
        let safe_path = match verify_contained_path(backup_dir, &canonical_root, &rel_components) {
            Ok(p) => p,
            Err(ContainedPathError::Missing) => {
                return Err(CliError::new(
                    "restore_error",
                    format!("encrypted entry missing: vault/{file_id}.enc"),
                ));
            }
            Err(ContainedPathError::Unsafe(msg)) => {
                return Err(CliError::new("restore_error", msg));
            }
            Err(ContainedPathError::Io(err)) => {
                return Err(CliError::new("io_error", err.to_string()));
            }
        };
        let enc_bytes =
            read_bounded_bytes(&safe_path, MAX_METADATA_ARTIFACT_BYTES).map_err(|e| {
                CliError::new(
                    "io_error",
                    format!("failed to read '{}': {e}", safe_path.display()),
                )
            })?;
        let plain = crypto
            .decrypt_bytes(&enc_bytes, file_id)
            .map_err(|e| CliError::new("restore_error", e.to_string()))?;
        Zeroizing::new(plain)
    } else {
        let Some(rel_components) = parse_safe_relative_components(&entry.relative_payload_path)
        else {
            return Err(CliError::new(
                "restore_error",
                format!("unsafe payload path '{}'", entry.relative_payload_path),
            ));
        };
        let safe_path = match verify_contained_path(backup_dir, &canonical_root, &rel_components) {
            Ok(p) => p,
            Err(ContainedPathError::Missing) => {
                return Err(CliError::new(
                    "restore_error",
                    format!("payload file missing: {}", entry.relative_payload_path),
                ));
            }
            Err(ContainedPathError::Unsafe(msg)) => {
                return Err(CliError::new("restore_error", msg));
            }
            Err(ContainedPathError::Io(err)) => {
                return Err(CliError::new("io_error", err.to_string()));
            }
        };
        let plain = read_bounded_bytes(&safe_path, MAX_METADATA_ARTIFACT_BYTES).map_err(|e| {
            CliError::new(
                "io_error",
                format!("failed to read '{}': {e}", safe_path.display()),
            )
        })?;
        Zeroizing::new(plain)
    };

    let actual_sha = sha256_bytes(&bytes);
    if !actual_sha.eq_ignore_ascii_case(&entry.sha256) {
        return Err(CliError::new(
            "checksum_mismatch",
            format!(
                "SHA-256 mismatch for '{}': expected {}, got {actual_sha}",
                entry.item_id, entry.sha256
            ),
        ));
    }

    Ok(bytes)
}

fn merge_rollback_sessions(
    journal: &RollbackJournal,
    primary_session_id: &str,
    secondary_session_id: &str,
) -> Result<(), CliError> {
    if primary_session_id == secondary_session_id {
        return Ok(());
    }
    let mut primary = journal
        .load_session(primary_session_id)
        .map_err(|e| CliError::new("rollback_error", e.to_string()))?;
    let mut secondary = journal
        .load_session(secondary_session_id)
        .map_err(|e| CliError::new("rollback_error", e.to_string()))?;

    let primary_originals = journal.session_dir(primary_session_id).join("originals");
    let secondary_originals = journal.session_dir(secondary_session_id).join("originals");
    fs::create_dir_all(&primary_originals).map_err(|e| CliError::new("io_error", e.to_string()))?;

    for module in &mut secondary.modules {
        for op in &mut module.operations {
            if let RollbackOperation::RestoreOverwrittenFile {
                backup_copy_path, ..
            } = op
            {
                let old_path = PathBuf::from(&*backup_copy_path);
                if let Some(fname) = old_path.file_name() {
                    let new_path = primary_originals.join(fname);
                    if old_path.is_file() {
                        if fs::rename(&old_path, &new_path).is_err() {
                            fs::copy(&old_path, &new_path)
                                .map_err(|e| CliError::new("io_error", e.to_string()))?;
                            let _ = fs::remove_file(&old_path);
                        }
                        *backup_copy_path = new_path.to_string_lossy().into_owned();
                    }
                }
            }
        }
    }

    primary.modules.extend(secondary.modules);
    journal
        .save_session(&primary)
        .map_err(|e| CliError::new("rollback_error", e.to_string()))?;
    if secondary_originals.exists() {
        let _ = fs::remove_dir_all(&secondary_originals);
    }
    let _ = fs::remove_dir_all(journal.session_dir(secondary_session_id));
    Ok(())
}

fn merge_settings_report(dst: &mut SettingsApplyReport, src: SettingsApplyReport) {
    dst.applied_registry += src.applied_registry;
    dst.skipped_os_mismatch.extend(src.skipped_os_mismatch);
    dst.skipped_admin.extend(src.skipped_admin);
    dst.applied_env_vars += src.applied_env_vars;
    dst.applied_startup_entries += src.applied_startup_entries;
    dst.applied_hosts |= src.applied_hosts;
    dst.registered_services.extend(src.registered_services);
    dst.imported_tasks.extend(src.imported_tasks);
    dst.warnings.extend(src.warnings);
    dst.errors.extend(src.errors);
}

fn extract_token_prefix_from_target(
    source_path: &str,
    restore_target: &str,
    resolver: &WindowsPathResolver,
) -> Option<(String, String)> {
    let target_norm = restore_target.replace('/', "\\");
    if !target_norm.starts_with('{') {
        return None;
    }
    let close_idx = target_norm.find('}')?;
    let token = &target_norm[1..close_idx];
    let suffix = &target_norm[close_idx + 1..];
    if suffix.is_empty() {
        return None;
    }
    let src_norm = source_path.replace('/', "\\");
    let src_lower = src_norm.to_lowercase();
    let suffix_lower = suffix.to_lowercase();
    if !src_lower.ends_with(&suffix_lower) {
        return None;
    }
    let prefix_len = src_norm.len().checked_sub(suffix.len())?;
    if !src_norm.is_char_boundary(prefix_len) {
        return None;
    }
    let old_prefix = src_norm[..prefix_len].trim_end_matches('\\').to_string();
    if old_prefix.is_empty() {
        return None;
    }
    let new_prefix = resolver
        .resolve_token(token)?
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_string();
    if new_prefix.is_empty() || old_prefix.eq_ignore_ascii_case(&new_prefix) {
        return None;
    }
    Some((old_prefix, new_prefix))
}

fn rewrite_restored_obs_scenes(
    backup_dir: &Path,
    encrypted: bool,
    restored_entries: &[&ManifestEntry],
    resolver: &WindowsPathResolver,
    crypto_opt: Option<&VaultCrypto>,
    warnings: &mut Vec<String>,
) -> usize {
    let obs_entries: Vec<&ManifestEntry> = restored_entries
        .iter()
        .copied()
        .filter(|e| e.item_id.eq_ignore_ascii_case("obs-studio"))
        .collect();
    if obs_entries.is_empty() {
        return 0;
    }

    let mut path_map: BTreeMap<String, String> = BTreeMap::new();
    for entry in restored_entries {
        if entry.source_path.is_empty() {
            continue;
        }
        if let Some((old_prefix, new_prefix)) =
            extract_token_prefix_from_target(&entry.source_path, &entry.restore_target, resolver)
        {
            path_map.entry(old_prefix).or_insert(new_prefix);
        }
        if let Ok(Some(resolved)) = resolver.resolve_target(&entry.restore_target) {
            let resolved_str = resolved.to_string_lossy().into_owned();
            let src_cmp = entry.source_path.replace('/', "\\");
            let dst_cmp = resolved_str.replace('/', "\\");
            if !src_cmp.eq_ignore_ascii_case(&dst_cmp) {
                path_map.insert(entry.source_path.clone(), resolved_str);
            }
        }
    }

    if let Some(meta_entry) = obs_entries
        .iter()
        .copied()
        .find(|e| is_obs_scene_assets_metadata_entry(e))
    {
        if let Ok(raw_bytes) =
            read_manifest_entry_bytes(backup_dir, encrypted, meta_entry, crypto_opt)
        {
            let scans: Vec<ObsAssetScan> = serde_json::from_slice::<ObsAssetScan>(&raw_bytes)
                .map(|s| vec![s])
                .or_else(|_| serde_json::from_slice::<Vec<ObsAssetScan>>(&raw_bytes))
                .unwrap_or_default();
            for scan in &scans {
                for asset in &scan.assets {
                    if let Some(mapped_entry) = obs_entries.iter().find(|e| {
                        !e.source_path.is_empty()
                            && e.source_path
                                .replace('/', "\\")
                                .eq_ignore_ascii_case(&asset.original_path.replace('/', "\\"))
                    }) {
                        if let Ok(Some(resolved)) =
                            resolver.resolve_target(&mapped_entry.restore_target)
                        {
                            let resolved_str = resolved.to_string_lossy().into_owned();
                            if !asset
                                .original_path
                                .replace('/', "\\")
                                .eq_ignore_ascii_case(&resolved_str.replace('/', "\\"))
                            {
                                path_map.insert(asset.original_path.clone(), resolved_str);
                            }
                        }
                    }
                }
            }
        }
    }

    if path_map.is_empty() {
        return 0;
    }

    let mut rewritten_count = 0usize;
    for entry in obs_entries {
        let Ok(Some(scene_path)) = resolver.resolve_target(&entry.restore_target) else {
            continue;
        };
        let norm_lower = scene_path
            .to_string_lossy()
            .replace('/', "\\")
            .to_lowercase();
        if !norm_lower.contains("\\basic\\scenes\\") || !norm_lower.ends_with(".json") {
            continue;
        }
        if !scene_path.is_file() {
            continue;
        }
        let Ok(raw) = read_bounded_string(&scene_path, MAX_METADATA_ARTIFACT_BYTES) else {
            continue;
        };
        match rewrite_obs_scene_paths(&raw, &path_map) {
            Ok(updated) if updated != raw => {
                if let Err(err) = atomic_write_bytes(&scene_path, updated.as_bytes()) {
                    warnings.push(format!(
                        "failed to write rewritten OBS scene '{}': {err}",
                        scene_path.display()
                    ));
                } else {
                    rewritten_count += 1;
                }
            }
            Ok(_) => {}
            Err(err) => warnings.push(format!(
                "failed to rewrite OBS scene '{}': {err}",
                scene_path.display()
            )),
        }
    }

    rewritten_count
}

fn collect_matched_portable_services(
    backup_dir: &Path,
    manifest: &Manifest,
    phase: RestorePhaseArg,
    item_filter: &BTreeSet<&str>,
    crypto_opt: Option<&VaultCrypto>,
    warnings: &mut Vec<String>,
) -> Vec<PortableServiceSpec> {
    if !matches!(phase, RestorePhaseArg::All | RestorePhaseArg::Services) {
        return Vec::new();
    }

    let mut matched = Vec::new();
    let mut seen_svc: BTreeSet<String> = BTreeSet::new();
    let matches_filter = |parent_item_id: &str, svc_id: &str| {
        item_filter.is_empty()
            || item_filter.contains(parent_item_id)
            || item_filter.iter().any(|f| f.eq_ignore_ascii_case(svc_id))
    };

    for entry in manifest
        .entries
        .iter()
        .filter(|e| is_portable_services_metadata_entry(e))
    {
        match read_manifest_entry_bytes(backup_dir, manifest.encrypted, entry, crypto_opt) {
            Ok(raw) => match serde_json::from_slice::<Vec<PortableServiceSpec>>(&raw) {
                Ok(specs) => {
                    for spec in specs {
                        let lower_name = spec.service_name.to_ascii_lowercase();
                        let svc_id = format!("portable_service_{lower_name}");
                        if !matches_filter(entry.item_id.as_str(), &svc_id)
                            && !item_filter.contains("portable_services_bundle")
                        {
                            continue;
                        }
                        if seen_svc.insert(lower_name) {
                            matched.push(spec);
                        }
                    }
                }
                Err(err) => {
                    warnings.push(format!("failed to parse portable services metadata: {err}"))
                }
            },
            Err(err) => warnings.push(
                err.message
                    .unwrap_or_else(|| "failed to read portable services metadata".to_string()),
            ),
        }
    }

    for entry in manifest
        .entries
        .iter()
        .filter(|e| is_windows_settings_metadata_entry(e))
    {
        if let Ok(raw) =
            read_manifest_entry_bytes(backup_dir, manifest.encrypted, entry, crypto_opt)
        {
            if let Ok(bundle) = serde_json::from_slice::<WindowsSettingsBundle>(&raw) {
                for spec in bundle.portable_services {
                    let lower_name = spec.service_name.to_ascii_lowercase();
                    let svc_id = format!("portable_service_{lower_name}");
                    if !matches_filter(entry.item_id.as_str(), &svc_id) {
                        continue;
                    }
                    if seen_svc.insert(lower_name) {
                        matched.push(spec);
                    }
                }
            }
        }
    }

    matched
}

fn build_settings_apply_options(args: &RestoreArgs) -> SettingsApplyOptions {
    SettingsApplyOptions {
        allow_os_mismatch: args.allow_os_mismatch,
        skip_admin: args.skip_admin,
        allow_startup_entries: args.allow_startup_entries,
        allow_portable_services: args.allow_portable_services,
        allow_auto_start_services: args.allow_auto_start_services,
        allow_scheduled_tasks: args.allow_scheduled_tasks,
        allow_hosts: None,
        allow_os_mismatch_item_ids: args.allow_os_mismatch_items.clone(),
    }
}

fn allows_os_mismatch_for_entry(options: &SettingsApplyOptions, entry: &ManifestEntry) -> bool {
    if !options.allow_os_mismatch_item_ids.is_empty() {
        return options
            .allow_os_mismatch_item_ids
            .iter()
            .any(|id| id.eq_ignore_ascii_case(&entry.item_id))
            || options.allows_os_mismatch_for(&entry.item_id, entry.os_compat);
    }
    options.allow_os_mismatch
}

fn build_restore_resolver(remaps: &[(String, PathBuf)]) -> WindowsPathResolver {
    let mut resolver = WindowsPathResolver::detect();
    for (tok, path) in remaps {
        resolver = resolver.with_remap(tok.clone(), path.clone());
    }
    resolver
}

fn merge_dry_run_reports(dst: &mut DryRunReport, src: DryRunReport) {
    dst.items.extend(src.items);
    dst.create_count += src.create_count;
    dst.overwrite_count += src.overwrite_count;
    dst.pending_count += src.pending_count;
    dst.os_mismatch_count += src.os_mismatch_count;
    dst.admin_required_count += src.admin_required_count;
    dst.total_bytes = dst.total_bytes.saturating_add(src.total_bytes);
    for proc_name in src.conflicting_processes {
        if !dst
            .conflicting_processes
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&proc_name))
        {
            dst.conflicting_processes.push(proc_name);
        }
    }
}

fn compute_dry_run_with_options(
    manifest: &Manifest,
    matching_entries: &[&ManifestEntry],
    current_os: &OsInfo,
    options: &SettingsApplyOptions,
    running_processes: &[String],
    resolver: &WindowsPathResolver,
) -> DryRunReport {
    if options.allow_os_mismatch_item_ids.is_empty() {
        let entry_ids = if matching_entries.is_empty() {
            vec!["__reclaim_no_match__".to_string()]
        } else {
            matching_entries.iter().map(|e| e.id.clone()).collect()
        };
        let selection = RestoreSelection {
            phases: Vec::new(),
            item_ids: Vec::new(),
            entry_ids,
            skip_admin: options.skip_admin,
            running_processes: running_processes.to_vec(),
        };
        return compute_dry_run(
            manifest,
            current_os,
            &selection,
            options.allow_os_mismatch,
            resolver,
        );
    }

    let mut allowed_mismatch_ids = Vec::new();
    let mut standard_ids = Vec::new();
    for entry in matching_entries {
        if !entry.os_compat.is_compatible_with(current_os)
            && allows_os_mismatch_for_entry(options, entry)
        {
            allowed_mismatch_ids.push(entry.id.clone());
        } else {
            standard_ids.push(entry.id.clone());
        }
    }

    let mut combined = DryRunReport::default();
    if !standard_ids.is_empty() {
        let sel = RestoreSelection {
            phases: Vec::new(),
            item_ids: Vec::new(),
            entry_ids: standard_ids,
            skip_admin: options.skip_admin,
            running_processes: running_processes.to_vec(),
        };
        merge_dry_run_reports(
            &mut combined,
            compute_dry_run(manifest, current_os, &sel, false, resolver),
        );
    }
    if !allowed_mismatch_ids.is_empty() {
        let sel = RestoreSelection {
            phases: Vec::new(),
            item_ids: Vec::new(),
            entry_ids: allowed_mismatch_ids,
            skip_admin: options.skip_admin,
            running_processes: running_processes.to_vec(),
        };
        merge_dry_run_reports(
            &mut combined,
            compute_dry_run(manifest, current_os, &sel, true, resolver),
        );
    }
    combined
}

#[allow(clippy::too_many_arguments)]
fn execute_restore_entries_with_options(
    backup_dir: &Path,
    manifest: &Manifest,
    entries: &[&ManifestEntry],
    phases: &[u8],
    current_os: &OsInfo,
    crypto_opt: Option<&VaultCrypto>,
    options: &SettingsApplyOptions,
    running_processes: &[String],
    resolver: &WindowsPathResolver,
    pending_queue: &mut PendingQueue,
    rollback_journal: &RollbackJournal,
    cancel: &AtomicBool,
    combined_result: &mut RestoreResult,
    primary_session_id: &mut Option<String>,
) -> Result<(), CliError> {
    if entries.is_empty() {
        return Ok(());
    }

    let batches: Vec<(Vec<String>, bool)> = if options.allow_os_mismatch_item_ids.is_empty() {
        vec![(
            entries.iter().map(|e| e.id.clone()).collect(),
            options.allow_os_mismatch,
        )]
    } else {
        let mut standard_ids = Vec::new();
        let mut allowed_mismatch_ids = Vec::new();
        for entry in entries {
            if !entry.os_compat.is_compatible_with(current_os)
                && allows_os_mismatch_for_entry(options, entry)
            {
                allowed_mismatch_ids.push(entry.id.clone());
            } else {
                standard_ids.push(entry.id.clone());
            }
        }
        let mut out = Vec::new();
        if !standard_ids.is_empty() {
            out.push((standard_ids, false));
        }
        if !allowed_mismatch_ids.is_empty() {
            out.push((allowed_mismatch_ids, true));
        }
        out
    };

    for (entry_ids, batch_allow_os_mismatch) in batches {
        let sel = RestoreSelection {
            phases: phases.to_vec(),
            item_ids: Vec::new(),
            entry_ids,
            skip_admin: options.skip_admin,
            running_processes: running_processes.to_vec(),
        };
        let res = execute_restore(
            backup_dir,
            manifest,
            current_os,
            crypto_opt,
            &sel,
            batch_allow_os_mismatch,
            resolver,
            pending_queue,
            rollback_journal,
            cancel,
            &|_| {},
        )
        .map_err(|e| CliError::new("restore_error", e.to_string()))?;

        combined_result.created_files += res.created_files;
        combined_result.overwritten_files += res.overwritten_files;
        combined_result.enqueued_pending += res.enqueued_pending;
        combined_result.skipped_os_mismatch += res.skipped_os_mismatch;
        combined_result.skipped_admin += res.skipped_admin;
        combined_result.bytes_restored = combined_result
            .bytes_restored
            .saturating_add(res.bytes_restored);

        if let Some(existing_sid) = primary_session_id.as_deref() {
            merge_rollback_sessions(rollback_journal, existing_sid, &res.session_id)?;
        } else {
            *primary_session_id = Some(res.session_id);
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn collect_restore_admin_items(
    args: &RestoreArgs,
    options: &SettingsApplyOptions,
    matching_entries: &[&ManifestEntry],
    matched_portable_services: &[PortableServiceSpec],
    selected_packages: &[PackageEntry],
    current_os: &OsInfo,
    resolver: &WindowsPathResolver,
    will_install_runtimes: bool,
) -> Vec<String> {
    let mut admin_items = BTreeSet::new();

    for entry in matching_entries {
        if !entry.os_compat.is_compatible_with(current_os)
            && !allows_os_mismatch_for_entry(options, entry)
        {
            continue;
        }
        let target_is_admin = resolver
            .resolve_target(&entry.restore_target)
            .ok()
            .flatten()
            .is_some_and(|p| is_admin_protected_path(&p.to_string_lossy()));
        if entry.requires_admin || target_is_admin {
            admin_items.insert(entry.item_id.clone());
        }
    }

    if options.allow_portable_services {
        for spec in matched_portable_services {
            admin_items.insert(format!(
                "portable_service_{}",
                spec.service_name.to_ascii_lowercase()
            ));
        }
    }

    for pkg in selected_packages {
        if pkg.requires_admin {
            admin_items.insert(pkg.id.clone());
        }
    }

    if will_install_runtimes {
        admin_items.insert("essential_runtimes".to_string());
    }

    if args.phase == RestorePhaseArg::Services && admin_items.is_empty() {
        admin_items.insert("windows_services".to_string());
    }

    admin_items.into_iter().collect()
}

#[allow(clippy::too_many_arguments)]
fn append_embedded_portable_services_to_dry_run(
    report: &mut DryRunReport,
    backup_dir: &Path,
    manifest: &Manifest,
    matching_entries: &[&ManifestEntry],
    matched_portable_services: &[PortableServiceSpec],
    crypto_opt: Option<&VaultCrypto>,
    allow_portable_services: bool,
    skip_admin: bool,
) {
    if !allow_portable_services {
        return;
    }

    let mut covered_by_bundle: BTreeSet<String> = BTreeSet::new();

    for entry in matching_entries
        .iter()
        .copied()
        .filter(|e| is_portable_services_metadata_entry(e))
    {
        if let Ok(raw) =
            read_manifest_entry_bytes(backup_dir, manifest.encrypted, entry, crypto_opt)
        {
            if let Ok(specs) = serde_json::from_slice::<Vec<PortableServiceSpec>>(&raw) {
                for spec in specs {
                    covered_by_bundle.insert(spec.service_name.to_ascii_lowercase());
                }
            }
        }
    }

    for spec in matched_portable_services {
        let lower_name = spec.service_name.to_ascii_lowercase();
        if covered_by_bundle.contains(&lower_name) {
            continue;
        }
        let svc_id = format!("portable_service_{lower_name}");
        let (action, reason) = if skip_admin {
            (
                DryRunAction::SkipAdminRequired,
                Some("requires_admin".to_string()),
            )
        } else {
            report.admin_required_count += 1;
            report.create_count += 1;
            (DryRunAction::Create, None)
        };
        report.items.push(DryRunItem {
            entry_id: format!("ws_svc_{lower_name}"),
            item_id: svc_id,
            item_name: format!(
                "Portable Service: {} ({})",
                spec.display_name, spec.service_name
            ),
            category: ItemCategory::WindowsSettings,
            restore_phase: 1,
            resolved_target: spec.binary_path.clone(),
            action,
            requires_admin: true,
            os_compat: OsCompat::Common,
            size_bytes: 0,
            reason,
        });
    }
}

fn cmd_restore(args: RestoreArgs, json: bool) -> Result<bool, CliError> {
    let key = load_recovery_key(&args.key)?;
    let inspection =
        inspect_backup(&args.backup_dir, key.as_ref()).map_err(CliError::from_backup_error)?;
    let crypto = if inspection.vault_header.encrypted {
        let k = key.as_ref().ok_or_else(|| {
            CliError::new(
                "key_required",
                "recovery key required to restore encrypted backup",
            )
        })?;
        Some(
            unlock_vault_crypto(&inspection.vault_header, k)
                .map_err(CliError::from_backup_error)?,
        )
    } else {
        None
    };

    let current_os = detect_os_info();
    let os_compatibility = compute_os_compatibility(&inspection.manifest, &current_os);
    let settings_options = build_settings_apply_options(&args);

    let mut validated_remaps = Vec::with_capacity(args.remap.len());
    for raw_remap in &args.remap {
        validated_remaps.push(parse_remap_arg(raw_remap)?);
    }
    let mut resolver = build_restore_resolver(&validated_remaps);

    let mut warnings = Vec::new();
    let item_filter: BTreeSet<&str> = args.items.iter().map(String::as_str).collect();
    let matched_portable_services = collect_matched_portable_services(
        &inspection.backup_dir,
        &inspection.manifest,
        args.phase,
        &item_filter,
        crypto.as_ref(),
        &mut warnings,
    );
    let matching_entries: Vec<&ManifestEntry> = inspection
        .manifest
        .entries
        .iter()
        .filter(|e| args.phase.matches_entry(e))
        .filter(|e| item_filter.is_empty() || item_filter.contains(e.item_id.as_str()))
        .collect();

    let include_packages = matches!(args.phase, RestorePhaseArg::All | RestorePhaseArg::Apps);
    let selected_packages: Vec<PackageEntry> = if include_packages {
        inspection
            .manifest
            .packages
            .iter()
            .filter(|p| p.selected)
            .filter(|p| item_filter.is_empty() || package_matches_selection(p, &item_filter))
            .cloned()
            .collect()
    } else {
        Vec::new()
    };

    let will_install_runtimes = args.phase == RestorePhaseArg::Runtimes
        || (args.include_runtimes
            && matches!(
                args.phase,
                RestorePhaseArg::All | RestorePhaseArg::Apps | RestorePhaseArg::Runtimes
            ));

    let proc_queries: Vec<String> = matching_entries
        .iter()
        .flat_map(|e| e.process_names.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let running_processes: Vec<String> = find_running_processes(&proc_queries)
        .into_iter()
        .map(|p| p.name)
        .collect();

    if args.dry_run {
        let mut report = compute_dry_run_with_options(
            &inspection.manifest,
            &matching_entries,
            &current_os,
            &settings_options,
            &running_processes,
            &resolver,
        );
        if args.allow_portable_services
            && matches!(args.phase, RestorePhaseArg::All | RestorePhaseArg::Services)
        {
            append_embedded_portable_services_to_dry_run(
                &mut report,
                &inspection.backup_dir,
                &inspection.manifest,
                &matching_entries,
                &matched_portable_services,
                crypto.as_ref(),
                args.allow_portable_services,
                args.skip_admin,
            );
        }
        let output = RestoreDryRunOutput {
            backup_dir: inspection.backup_dir.to_string_lossy().into_owned(),
            dry_run: true,
            phase: args.phase.as_str().to_string(),
            os_compatibility,
            report,
            selected_packages: selected_packages.len(),
            include_runtimes: will_install_runtimes,
        };

        if json {
            print_json(&output)?;
        } else {
            println!(
                "Dry-run restore ({}, phase={}): create={}, overwrite={}, pending={}, os_mismatch={}, admin_required={}",
                output.backup_dir,
                output.phase,
                output.report.create_count,
                output.report.overwrite_count,
                output.report.pending_count,
                output.report.os_mismatch_count,
                output.report.admin_required_count
            );
            if !output.report.conflicting_processes.is_empty() {
                println!(
                    "Conflicting running processes: {}",
                    output.report.conflicting_processes.join(", ")
                );
            }
        }
        return Ok(true);
    }

    let admin_items = collect_restore_admin_items(
        &args,
        &settings_options,
        &matching_entries,
        &matched_portable_services,
        &selected_packages,
        &current_os,
        &resolver,
        will_install_runtimes,
    );

    let elevated = is_elevated();
    if !args.skip_admin && !admin_items.is_empty() && !elevated {
        return Err(CliError::elevation_required(admin_items));
    }

    let p_path = pending_queue_path();
    let rb_root = rollback_root_dir();
    let mut pending_queue = PendingQueue::load(&p_path)
        .map_err(|e| CliError::new("pending_load_failed", e.to_string()))?;
    let rollback_journal = RollbackJournal::new(&rb_root);
    let cancel = AtomicBool::new(false);

    let mut combined_result = RestoreResult {
        session_id: String::new(),
        created_files: 0,
        overwritten_files: 0,
        enqueued_pending: 0,
        skipped_os_mismatch: 0,
        skipped_admin: 0,
        bytes_restored: 0,
    };
    let mut primary_session_id: Option<String> = None;
    let mut settings_report_acc: Option<SettingsApplyReport> = None;

    let phase1_file_entries: Vec<&ManifestEntry> = matching_entries
        .iter()
        .copied()
        .filter(|e| e.restore_phase == 1 && !is_portable_services_metadata_entry(e))
        .collect();

    execute_restore_entries_with_options(
        &inspection.backup_dir,
        &inspection.manifest,
        &phase1_file_entries,
        &[1],
        &current_os,
        crypto.as_ref(),
        &settings_options,
        &running_processes,
        &resolver,
        &mut pending_queue,
        &rollback_journal,
        &cancel,
        &mut combined_result,
        &mut primary_session_id,
    )?;

    if !matched_portable_services.is_empty() {
        let mut svc_report = SettingsApplyReport::default();
        if !args.allow_portable_services {
            svc_report.warnings.push(format!(
                "Skipped {} portable service(s); pass --allow-portable-services to register Windows services.",
                matched_portable_services.len()
            ));
        } else if args.skip_admin {
            for spec in &matched_portable_services {
                svc_report
                    .skipped_admin
                    .push(format!("service:{}", spec.service_name));
            }
        } else {
            let sid = match &primary_session_id {
                Some(existing) => existing.clone(),
                None => {
                    let created = rollback_journal
                        .create_session(&inspection.manifest.backup_id, &inspection.backup_dir)
                        .map_err(|e| CliError::new("rollback_error", e.to_string()))?;
                    primary_session_id = Some(created.session_id.clone());
                    created.session_id
                }
            };
            let mut session = rollback_journal
                .load_session(&sid)
                .map_err(|e| CliError::new("rollback_error", e.to_string()))?;
            for spec in &matched_portable_services {
                match register_portable_service_with_options(
                    spec,
                    args.allow_auto_start_services,
                    Some((&rollback_journal, &mut session)),
                ) {
                    Ok(warn) => {
                        svc_report
                            .registered_services
                            .push(spec.service_name.clone());
                        if let Some(w) = warn {
                            svc_report.warnings.push(w);
                        }
                    }
                    Err(err) => svc_report.errors.push(err.to_string()),
                }
            }
            rollback_journal
                .save_session(&session)
                .map_err(|e| CliError::new("rollback_error", e.to_string()))?;
        }
        merge_settings_report(
            settings_report_acc.get_or_insert_with(SettingsApplyReport::default),
            svc_report,
        );
    }

    let packages_to_install: Vec<PackageEntry> = selected_packages
        .into_iter()
        .filter(|p| !(args.skip_admin && p.requires_admin))
        .collect();
    let run_runtimes = will_install_runtimes && !args.skip_admin;

    let mut did_install_phase2 = false;
    let package_report = if !packages_to_install.is_empty() || run_runtimes {
        if elevated {
            let mut elevated_allowed = Vec::new();
            let mut skipped_user_scoped = Vec::new();
            for pkg in packages_to_install {
                if is_elevated_allowed_package_source(pkg.source) {
                    elevated_allowed.push(pkg);
                } else {
                    warnings.push(format!(
                        "Skipped user-scoped package '{}' ({}) while running elevated; re-run unelevated to install user packages.",
                        pkg.id,
                        package_source_key(pkg.source)
                    ));
                    skipped_user_scoped.push(pkg.id);
                }
            }
            let mut rep = if !elevated_allowed.is_empty() || run_runtimes {
                did_install_phase2 = true;
                match install_elevated_packages(&elevated_allowed, run_runtimes, &|_| {}) {
                    Ok(r) => r,
                    Err(err) => PackageRestoreReport {
                        installed: Vec::new(),
                        skipped: Vec::new(),
                        failed: vec![PackageInstallFailure {
                            id: "elevated_packages".to_string(),
                            source: PackageSource::Winget,
                            error: err,
                        }],
                    },
                }
            } else {
                PackageRestoreReport::default()
            };
            rep.skipped.extend(skipped_user_scoped);
            Some(rep)
        } else {
            did_install_phase2 = true;
            Some(install_selected_packages(
                &packages_to_install,
                run_runtimes,
                &|_| {},
            ))
        }
    } else {
        None
    };

    if did_install_phase2 {
        resolver = build_restore_resolver(&validated_remaps);
    }

    let phase3_to_6_file_entries: Vec<&ManifestEntry> = matching_entries
        .iter()
        .copied()
        .filter(|e| {
            e.restore_phase >= 3
                && !is_network_profiles_metadata_entry(e)
                && !is_windows_settings_metadata_entry(e)
        })
        .collect();

    let hosts_file_restored = phase3_to_6_file_entries.iter().any(|e| {
        e.item_id == "windows_hosts"
            && (e.os_compat.is_compatible_with(&current_os)
                || allows_os_mismatch_for_entry(&settings_options, e))
            && !(args.skip_admin && e.requires_admin)
    });

    execute_restore_entries_with_options(
        &inspection.backup_dir,
        &inspection.manifest,
        &phase3_to_6_file_entries,
        &[3, 4, 5, 6],
        &current_os,
        crypto.as_ref(),
        &settings_options,
        &running_processes,
        &resolver,
        &mut pending_queue,
        &rollback_journal,
        &cancel,
        &mut combined_result,
        &mut primary_session_id,
    )?;

    let settings_entries: Vec<&ManifestEntry> = matching_entries
        .iter()
        .copied()
        .filter(|e| is_windows_settings_metadata_entry(e))
        .filter(|e| {
            e.os_compat.is_compatible_with(&current_os)
                || allows_os_mismatch_for_entry(&settings_options, e)
        })
        .collect();

    for ws_entry in settings_entries {
        match read_manifest_entry_bytes(
            &inspection.backup_dir,
            inspection.manifest.encrypted,
            ws_entry,
            crypto.as_ref(),
        ) {
            Ok(raw_bytes) => match serde_json::from_slice::<WindowsSettingsBundle>(&raw_bytes) {
                Ok(mut bundle) => {
                    bundle.portable_services.clear();
                    if hosts_file_restored {
                        bundle.hosts_content = None;
                    }
                    let sid = match &primary_session_id {
                        Some(existing) => existing.clone(),
                        None => {
                            let created = rollback_journal
                                .create_session(
                                    &inspection.manifest.backup_id,
                                    &inspection.backup_dir,
                                )
                                .map_err(|e| CliError::new("rollback_error", e.to_string()))?;
                            primary_session_id = Some(created.session_id.clone());
                            created.session_id
                        }
                    };
                    let mut session = rollback_journal
                        .load_session(&sid)
                        .map_err(|e| CliError::new("rollback_error", e.to_string()))?;
                    let report = apply_windows_settings_with_options(
                        &bundle,
                        &current_os,
                        settings_options.clone(),
                        None,
                        Some((&rollback_journal, &mut session)),
                    );
                    rollback_journal
                        .save_session(&session)
                        .map_err(|e| CliError::new("rollback_error", e.to_string()))?;
                    merge_settings_report(
                        settings_report_acc.get_or_insert_with(SettingsApplyReport::default),
                        report,
                    );
                }
                Err(err) => warnings.push(format!(
                    "failed to parse windows settings bundle '{}': {err}",
                    ws_entry.item_id
                )),
            },
            Err(err) => warnings.push(
                err.message
                    .unwrap_or_else(|| format!("failed to read '{}'", ws_entry.item_id)),
            ),
        }
    }

    let mut network_report: Option<NetworkApplyReport> = None;
    let net_entries: Vec<&ManifestEntry> = matching_entries
        .iter()
        .copied()
        .filter(|e| is_network_profiles_metadata_entry(e))
        .filter(|e| {
            e.os_compat.is_compatible_with(&current_os)
                || allows_os_mismatch_for_entry(&settings_options, e)
        })
        .collect();

    for net_entry in net_entries {
        if args.skip_admin && net_entry.requires_admin {
            combined_result.skipped_admin += 1;
            continue;
        }
        match read_manifest_entry_bytes(
            &inspection.backup_dir,
            inspection.manifest.encrypted,
            net_entry,
            crypto.as_ref(),
        ) {
            Ok(raw_bytes) => match serde_json::from_slice::<NetworkBundle>(&raw_bytes) {
                Ok(bundle) => {
                    let sid = match &primary_session_id {
                        Some(existing) => existing.clone(),
                        None => {
                            let created = rollback_journal
                                .create_session(
                                    &inspection.manifest.backup_id,
                                    &inspection.backup_dir,
                                )
                                .map_err(|e| CliError::new("rollback_error", e.to_string()))?;
                            primary_session_id = Some(created.session_id.clone());
                            created.session_id
                        }
                    };
                    let mut session = rollback_journal
                        .load_session(&sid)
                        .map_err(|e| CliError::new("rollback_error", e.to_string()))?;
                    let rep = apply_network_bundle(
                        &bundle,
                        args.skip_admin,
                        Some((&rollback_journal, &mut session)),
                    );
                    rollback_journal
                        .save_session(&session)
                        .map_err(|e| CliError::new("rollback_error", e.to_string()))?;
                    network_report = Some(rep);
                }
                Err(err) => warnings.push(format!("failed to parse network bundle: {err}")),
            },
            Err(err) => warnings.push(
                err.message
                    .unwrap_or_else(|| "failed to read network bundle".to_string()),
            ),
        }
    }

    let obs_rewritten_scenes = rewrite_restored_obs_scenes(
        &inspection.backup_dir,
        inspection.manifest.encrypted,
        &phase3_to_6_file_entries,
        &resolver,
        crypto.as_ref(),
        &mut warnings,
    );

    combined_result.session_id = primary_session_id.unwrap_or_default();

    let skipped_admin_items = if args.skip_admin {
        admin_items
    } else {
        Vec::new()
    };

    let had_errors = package_report
        .as_ref()
        .is_some_and(|r| !r.failed.is_empty())
        || settings_report_acc
            .as_ref()
            .is_some_and(|r| !r.errors.is_empty())
        || network_report
            .as_ref()
            .is_some_and(|r| !r.errors.is_empty());

    let output = RestoreExecuteOutput {
        backup_dir: inspection.backup_dir.to_string_lossy().into_owned(),
        dry_run: false,
        phase: args.phase.as_str().to_string(),
        result: combined_result,
        package_report,
        settings_report: settings_report_acc,
        network_report,
        obs_rewritten_scenes,
        skipped_admin_items,
        warnings,
        pending_queue_path: p_path.to_string_lossy().into_owned(),
        rollback_root: rb_root.to_string_lossy().into_owned(),
    };

    if json {
        print_json(&output)?;
    } else {
        println!(
            "Restore complete (session={}): created={}, overwritten={}, pending={}, skipped_os={}, skipped_admin={}",
            output.result.session_id,
            output.result.created_files,
            output.result.overwritten_files,
            output.result.enqueued_pending,
            output.result.skipped_os_mismatch,
            output.result.skipped_admin
        );
    }

    Ok(!had_errors)
}

fn cmd_pending(args: PendingArgs, json: bool) -> Result<bool, CliError> {
    let p_path = pending_queue_path();

    match args.action {
        PendingAction::List { backup_id } => {
            let queue = PendingQueue::load(&p_path)
                .map_err(|e| CliError::new("pending_error", e.to_string()))?;
            let entries: Vec<PendingEntry> = queue
                .entries()
                .iter()
                .filter(|e| backup_id.as_deref().is_none_or(|bid| e.backup_id == bid))
                .cloned()
                .collect();
            let ready = entries.iter().filter(|e| e.ready).count();
            let output = PendingListOutput {
                path: p_path.to_string_lossy().into_owned(),
                total: entries.len(),
                ready,
                entries,
            };
            if json {
                print_json(&output)?;
            } else {
                println!(
                    "Pending restores ({}): {} total, {} ready",
                    output.path, output.total, output.ready
                );
                for e in &output.entries {
                    println!(
                        "  [{}] {} -> {} (ready={})",
                        e.id, e.item_name, e.original_target_token, e.ready
                    );
                }
            }
            Ok(true)
        }
        PendingAction::Rescan => {
            let mut queue = PendingQueue::load(&p_path)
                .map_err(|e| CliError::new("pending_error", e.to_string()))?;
            let resolver = WindowsPathResolver::detect();
            let ready = queue.rescan(&resolver);
            queue
                .save()
                .map_err(|e| CliError::new("pending_error", e.to_string()))?;
            let output = PendingListOutput {
                path: p_path.to_string_lossy().into_owned(),
                total: queue.len(),
                ready,
                entries: queue.entries().to_vec(),
            };
            if json {
                print_json(&output)?;
            } else {
                println!(
                    "Rescanned pending queue: {} total, {} ready",
                    output.total, output.ready
                );
            }
            Ok(true)
        }
        PendingAction::Remap { id, path } => {
            let mut queue = PendingQueue::load(&p_path)
                .map_err(|e| CliError::new("pending_error", e.to_string()))?;
            let updated = queue
                .remap(&id, path.to_string_lossy().into_owned())
                .map_err(|e| match e {
                    PendingError::NotFound(_) => CliError::new("pending_not_found", e.to_string()),
                    other => CliError::new("invalid_remap", other.to_string()),
                })?
                .clone();
            queue
                .save()
                .map_err(|e| CliError::new("pending_error", e.to_string()))?;
            if json {
                print_json(&updated)?;
            } else {
                println!(
                    "Remapped pending '{}' -> {}",
                    updated.id,
                    updated.remapped_target.as_deref().unwrap_or("")
                );
            }
            Ok(true)
        }
        PendingAction::Apply {
            id,
            backup_id,
            dry_run,
            skip_admin,
            allow_os_mismatch,
            key,
        } => {
            if dry_run {
                let mut queue = PendingQueue::load(&p_path)
                    .map_err(|e| CliError::new("pending_error", e.to_string()))?;
                let resolver = WindowsPathResolver::detect();
                queue.rescan(&resolver);

                let matching: Vec<PendingEntry> = queue
                    .entries()
                    .iter()
                    .filter(|e| id.as_deref().is_none_or(|target| e.id == target))
                    .filter(|e| backup_id.as_deref().is_none_or(|bid| e.backup_id == bid))
                    .cloned()
                    .collect();

                if let Some(target_id) = &id {
                    if matching.is_empty() {
                        return Err(CliError::new(
                            "pending_not_found",
                            format!("pending entry '{target_id}' not found"),
                        ));
                    }
                }

                let ready_entries: Vec<PendingEntry> =
                    matching.iter().filter(|e| e.ready).cloned().collect();
                let not_ready_count = matching.len().saturating_sub(ready_entries.len());

                let output = PendingApplyDryRunOutput {
                    dry_run: true,
                    ready_entries,
                    skipped_not_ready: not_ready_count,
                };
                if json {
                    print_json(&output)?;
                } else {
                    println!(
                        "Pending apply dry-run: {} ready, {} not ready",
                        output.ready_entries.len(),
                        output.skipped_not_ready
                    );
                }
                return Ok(true);
            }

            let recovery_key = load_recovery_key(&key)?;
            let current_os = detect_os_info();
            let elevated = is_elevated();
            let rb_root = rollback_root_dir();
            let resolver = WindowsPathResolver::detect();
            let ctx = CliPendingApplyContext {
                pending_path: &p_path,
                rollback_root: &rb_root,
                resolver: &resolver,
                current_os: &current_os,
                elevated,
            };
            let req = CliPendingApplyRequest {
                id: id.as_deref(),
                backup_id: backup_id.as_deref(),
                skip_admin,
                allow_os_mismatch,
                recovery_key: recovery_key.as_ref(),
            };
            let aggregated = apply_pending_with_context(&ctx, &req)?;
            let ok = aggregated.failed.is_empty();

            if json {
                print_json(&aggregated)?;
            } else {
                println!(
                    "Pending apply: {} applied, {} skipped (not ready), {} failed",
                    aggregated.applied_ids.len(),
                    aggregated.skipped_not_ready,
                    aggregated.failed.len()
                );
            }
            Ok(ok)
        }
    }
}

struct CliPendingApplyContext<'a> {
    pending_path: &'a Path,
    rollback_root: &'a Path,
    resolver: &'a dyn PathTokenResolver,
    current_os: &'a OsInfo,
    elevated: bool,
}

struct CliPendingApplyRequest<'a> {
    id: Option<&'a str>,
    backup_id: Option<&'a str>,
    skip_admin: bool,
    allow_os_mismatch: bool,
    recovery_key: Option<&'a RecoveryKey>,
}

fn push_group_failures(
    failed: &mut Vec<PendingApplyFailure>,
    entries: &[PendingEntry],
    message: &str,
) {
    for entry in entries {
        failed.push(PendingApplyFailure {
            pending_id: entry.id.clone(),
            item_id: entry.item_id.clone(),
            message: message.to_string(),
        });
    }
}

fn apply_pending_with_context(
    ctx: &CliPendingApplyContext<'_>,
    req: &CliPendingApplyRequest<'_>,
) -> Result<PendingApplyResult, CliError> {
    let mut queue = PendingQueue::load(ctx.pending_path)
        .map_err(|e| CliError::new("pending_error", e.to_string()))?;
    queue.rescan(ctx.resolver);

    let matching: Vec<PendingEntry> = queue
        .entries()
        .iter()
        .filter(|e| req.id.is_none_or(|target| e.id == target))
        .filter(|e| req.backup_id.is_none_or(|bid| e.backup_id == bid))
        .cloned()
        .collect();

    if let Some(target_id) = req.id {
        if matching.is_empty() {
            return Err(CliError::new(
                "pending_not_found",
                format!("pending entry '{target_id}' not found"),
            ));
        }
    }

    let ready_entries: Vec<PendingEntry> = matching.iter().filter(|e| e.ready).cloned().collect();
    let not_ready_count = matching.len().saturating_sub(ready_entries.len());

    let journal = RollbackJournal::new(ctx.rollback_root);
    let mut aggregated = PendingApplyResult {
        applied_ids: Vec::new(),
        skipped_not_ready: not_ready_count,
        failed: Vec::new(),
    };

    let mut grouped: BTreeMap<(String, PathBuf), Vec<PendingEntry>> = BTreeMap::new();
    for entry in ready_entries {
        grouped
            .entry((entry.backup_id.clone(), PathBuf::from(&entry.backup_dir)))
            .or_default()
            .push(entry);
    }

    let mut prepared = Vec::new();
    let mut admin_items: BTreeSet<String> = BTreeSet::new();

    for ((_bid, bdir), entries) in grouped {
        let header = match read_vault_header(&bdir) {
            Ok(h) => h,
            Err(err) => {
                if req.id.is_some() {
                    return Err(CliError::from_backup_error(err));
                }
                push_group_failures(&mut aggregated.failed, &entries, &err.to_string());
                continue;
            }
        };

        let group_key = if header.encrypted {
            req.recovery_key
        } else {
            let any_expected_encrypted = entries.iter().any(|e| e.encrypted == Some(true));
            let all_explicitly_plaintext =
                !entries.is_empty() && entries.iter().all(|e| e.encrypted == Some(false));

            if any_expected_encrypted {
                let msg =
                    "pending entry expects an encrypted backup, but the backup reports encrypted=false";
                if req.id.is_some() {
                    return Err(CliError::new("encryption_downgrade", msg));
                }
                push_group_failures(&mut aggregated.failed, &entries, msg);
                continue;
            }

            if all_explicitly_plaintext {
                None
            } else if req.recovery_key.is_some() {
                let msg = "recovery key was provided for a backup reporting encrypted=false";
                if req.id.is_some() {
                    return Err(CliError::new("encryption_downgrade", msg));
                }
                push_group_failures(&mut aggregated.failed, &entries, msg);
                continue;
            } else {
                None
            }
        };

        let inspection = match inspect_backup(&bdir, group_key) {
            Ok(i) => i,
            Err(err) => {
                if req.id.is_some() {
                    return Err(CliError::from_backup_error(err));
                }
                push_group_failures(&mut aggregated.failed, &entries, &err.to_string());
                continue;
            }
        };
        let crypto = match unlock_if_needed(&inspection.vault_header, group_key) {
            Ok(c) => c,
            Err(err) => {
                if req.id.is_some() {
                    return Err(err);
                }
                let msg = err.message.unwrap_or_else(|| err.code.to_string());
                push_group_failures(&mut aggregated.failed, &entries, &msg);
                continue;
            }
        };

        let mut entry_ids_for_group = Vec::new();
        for pe in &entries {
            let is_admin_entry = inspection
                .manifest
                .entries
                .iter()
                .find(|me| me.id == pe.entry_id)
                .is_some_and(|me| {
                    let os_ok =
                        me.os_compat.is_compatible_with(ctx.current_os) || req.allow_os_mismatch;
                    let target_admin = pe
                        .remapped_target
                        .as_deref()
                        .or(pe.resolved_target.as_deref())
                        .is_some_and(is_admin_protected_path);
                    os_ok && (me.requires_admin || target_admin)
                });
            if is_admin_entry {
                admin_items.insert(pe.item_id.clone());
                if req.skip_admin {
                    continue;
                }
            }
            entry_ids_for_group.push(pe.id.clone());
        }

        prepared.push((bdir, inspection, crypto, entry_ids_for_group));
    }

    if !req.skip_admin && !admin_items.is_empty() && !ctx.elevated {
        return Err(CliError::elevation_required(
            admin_items.into_iter().collect(),
        ));
    }

    for (bdir, inspection, crypto, only_ids) in prepared {
        if only_ids.is_empty() {
            continue;
        }
        let mut session = journal
            .create_session(&inspection.manifest.backup_id, &bdir)
            .map_err(|e| CliError::new("rollback_error", e.to_string()))?;
        let options = PendingApplyOptions {
            current_os: Some(ctx.current_os),
            allow_os_mismatch: req.allow_os_mismatch,
            is_elevated: ctx.elevated && !req.skip_admin,
            only_ids: Some(&only_ids),
        };
        let res = queue
            .apply_ready_with_options(
                &bdir,
                &inspection.manifest,
                crypto.as_ref(),
                Some(&journal),
                Some(&mut session),
                &options,
            )
            .map_err(|e| CliError::new("pending_apply_error", e.to_string()))?;

        if !session.modules.is_empty() {
            journal
                .save_session(&session)
                .map_err(|e| CliError::new("rollback_error", e.to_string()))?;
        } else {
            let _ = fs::remove_dir_all(journal.session_dir(&session.session_id));
        }

        aggregated.applied_ids.extend(res.applied_ids);
        aggregated.failed.extend(res.failed);
    }

    Ok(aggregated)
}

fn unlock_if_needed(
    header: &VaultHeader,
    key: Option<&RecoveryKey>,
) -> Result<Option<VaultCrypto>, CliError> {
    if !header.encrypted {
        if key.is_some() {
            return Err(CliError::new(
                "invalid_vault_header",
                "recovery key provided for backup reporting encrypted=false",
            ));
        }
        return Ok(None);
    }
    let k = key.ok_or_else(|| {
        CliError::new("key_required", "recovery key required for encrypted backup")
    })?;
    let crypto = unlock_vault_crypto(header, k).map_err(CliError::from_backup_error)?;
    Ok(Some(crypto))
}

enum RollbackPhaseFilter {
    All,
    Phase(u8),
}

fn parse_rollback_phase(raw: &str) -> Result<RollbackPhaseFilter, CliError> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("all") {
        return Ok(RollbackPhaseFilter::All);
    }
    if let Ok(num) = trimmed.parse::<u8>() {
        if (1..=6).contains(&num) {
            return Ok(RollbackPhaseFilter::Phase(num));
        }
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "services" => Ok(RollbackPhaseFilter::Phase(1)),
        "apps" | "runtimes" => Ok(RollbackPhaseFilter::Phase(2)),
        "settings" | "appdata" => Ok(RollbackPhaseFilter::Phase(3)),
        "saves" => Ok(RollbackPhaseFilter::Phase(4)),
        "browsers" => Ok(RollbackPhaseFilter::Phase(5)),
        "personal" => Ok(RollbackPhaseFilter::Phase(6)),
        _ => Err(CliError::new(
            "invalid_phase",
            format!("invalid rollback phase '{raw}' (expected all, 1-6, or phase name)"),
        )),
    }
}

fn prune_completed_system_ops(
    journal: &RollbackJournal,
    session_id: &str,
    module_id: &str,
    succeeded_ops: &[RollbackOperation],
    mark_undone: bool,
) -> Result<(), CliError> {
    if succeeded_ops.is_empty() && !mark_undone {
        return Ok(());
    }
    let mut session = journal
        .load_session(session_id)
        .map_err(|e| CliError::new("rollback_error", e.to_string()))?;
    let Some(module) = session
        .modules
        .iter_mut()
        .find(|m| m.module_id == module_id)
    else {
        return Ok(());
    };
    for done_op in succeeded_ops {
        if let Some(pos) = module.operations.iter().rposition(|op| op == done_op) {
            module.operations.remove(pos);
        }
    }
    if mark_undone {
        module.undone = true;
    }
    journal
        .save_session(&session)
        .map_err(|e| CliError::new("rollback_error", e.to_string()))
}

fn cmd_rollback(args: RollbackArgs, json: bool) -> Result<bool, CliError> {
    let rb_root = rollback_root_dir();
    let journal = RollbackJournal::new(&rb_root);

    match args.action {
        RollbackAction::List => {
            let sessions = journal
                .load_sessions()
                .map_err(|e| CliError::new("rollback_error", e.to_string()))?;
            let output = RollbackListOutput {
                root: rb_root.to_string_lossy().into_owned(),
                sessions,
            };
            if json {
                print_json(&output)?;
            } else {
                println!(
                    "Rollback sessions ({}): {}",
                    output.root,
                    output.sessions.len()
                );
                for s in &output.sessions {
                    println!(
                        "  {} (backup={}, modules={})",
                        s.session_id,
                        s.backup_id,
                        s.modules.len()
                    );
                }
            }
            Ok(true)
        }
        RollbackAction::Undo {
            session,
            module,
            phase,
            skip_admin,
        } => {
            let phase_filter = match phase.as_deref() {
                Some(raw) => Some(parse_rollback_phase(raw)?),
                None => None,
            };

            let loaded = journal
                .load_session(&session)
                .map_err(|e| CliError::new("rollback_not_found", e.to_string()))?;

            if let Some(mod_id) = &module {
                if !loaded.modules.iter().any(|m| m.module_id == *mod_id) {
                    return Err(CliError::new(
                        "rollback_error",
                        format!("rollback module '{mod_id}' not found in session '{session}'"),
                    ));
                }
            }

            let ordered_targets: Vec<_> = loaded
                .modules
                .iter()
                .rev()
                .filter(|m| {
                    if let Some(mod_id) = &module {
                        m.module_id == *mod_id
                    } else if let Some(RollbackPhaseFilter::Phase(p)) = &phase_filter {
                        m.phase == *p
                    } else {
                        true
                    }
                })
                .collect();

            let admin_modules: BTreeSet<String> = ordered_targets
                .iter()
                .filter(|m| !m.undone && m.phase != 2)
                .filter(|m| m.requires_admin || m.operations.iter().any(is_admin_rollback_op))
                .map(|m| m.module_id.clone())
                .collect();

            if !skip_admin && !admin_modules.is_empty() && !is_elevated() {
                return Err(CliError::elevation_required(
                    admin_modules.into_iter().collect(),
                ));
            }

            let session_dir = journal.session_dir(&session);
            let allowed_user_sid = current_user_sid();

            let mut combined = UndoReport {
                session_id: session.clone(),
                ..UndoReport::default()
            };
            let mut skipped_admin_modules = Vec::new();
            let mut applied_system_ops = 0usize;
            let mut skipped_admin_ops = Vec::new();
            let mut system_op_errors = Vec::new();

            for m in ordered_targets {
                if m.undone {
                    continue;
                }
                if skip_admin && admin_modules.contains(&m.module_id) {
                    skipped_admin_modules.push(m.module_id.clone());
                    continue;
                }

                let sub = journal
                    .undo_module(&session, &m.module_id)
                    .map_err(|e| CliError::new("rollback_error", e.to_string()))?;

                let sub_had_file_errors = !sub.errors.is_empty();
                let had_pending_sys_ops = !sub.pending_system_ops.is_empty();

                combined.undone_modules.extend(sub.undone_modules);
                combined
                    .skipped_phase2_modules
                    .extend(sub.skipped_phase2_modules);
                combined.restored_files.extend(sub.restored_files);
                combined.deleted_files.extend(sub.deleted_files);
                combined.deleted_dirs.extend(sub.deleted_dirs);
                combined.errors.extend(sub.errors);

                if had_pending_sys_ops {
                    let mut module_sys_failed = false;
                    let mut module_sys_skipped = false;
                    let mut succeeded_sys_ops = Vec::new();
                    let mut remaining_sys_ops = Vec::new();
                    for op in sub.pending_system_ops {
                        if skip_admin && is_admin_rollback_op(&op) {
                            skipped_admin_ops.push(op.clone());
                            remaining_sys_ops.push(op);
                            module_sys_skipped = true;
                            continue;
                        }
                        match apply_rollback_system_op_with_session(
                            &op,
                            allowed_user_sid.as_deref(),
                            Some(&session_dir),
                        ) {
                            Ok(()) => {
                                applied_system_ops += 1;
                                succeeded_sys_ops.push(op);
                            }
                            Err(err) => {
                                system_op_errors.push(err.to_string());
                                remaining_sys_ops.push(op);
                                module_sys_failed = true;
                            }
                        }
                    }
                    combined.pending_system_ops.extend(remaining_sys_ops);

                    let mark_undone =
                        !sub_had_file_errors && !module_sys_failed && !module_sys_skipped;
                    prune_completed_system_ops(
                        &journal,
                        &session,
                        &m.module_id,
                        &succeeded_sys_ops,
                        mark_undone,
                    )?;
                    if mark_undone {
                        combined.undone_modules.push(m.module_id.clone());
                    }
                }
            }

            let ok = combined.errors.is_empty() && system_op_errors.is_empty();
            let output = RollbackUndoOutput {
                report: combined,
                applied_system_ops,
                skipped_admin_modules,
                skipped_admin_ops,
                system_op_errors,
            };

            if json {
                print_json(&output)?;
            } else {
                println!(
                    "Rollback undo (session={}): undone={}, restored_files={}, deleted_files={}, system_ops_applied={}",
                    output.report.session_id,
                    output.report.undone_modules.len(),
                    output.report.restored_files.len(),
                    output.report.deleted_files.len(),
                    output.applied_system_ops
                );
            }
            Ok(ok)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn collect_copy_self_binaries_finds_parent_gui_from_binaries_and_resources() {
        let tmp = tempdir().expect("tempdir");

        let flat_dir = tmp.path().join("flat");
        fs::create_dir_all(&flat_dir).expect("mkdir flat");
        let flat_gui = flat_dir.join("reclaim.exe");
        let flat_cli = flat_dir.join("reclaim-cli.exe");
        fs::write(&flat_gui, b"gui").expect("write gui");
        fs::write(&flat_cli, b"cli").expect("write cli");
        let flat_bins = collect_copy_self_binaries_for(&flat_cli);
        assert_eq!(flat_bins.len(), 2);
        assert!(flat_bins.contains(&flat_gui));
        assert!(flat_bins.contains(&flat_cli));

        for subdir in ["binaries", "resources"] {
            let app_root = tmp.path().join(format!("app_{subdir}"));
            let sub = app_root.join(subdir);
            fs::create_dir_all(&sub).expect("mkdir sub");
            let parent_gui = app_root.join("reclaim.exe");
            let sub_cli = sub.join("reclaim-cli.exe");
            fs::write(&parent_gui, b"gui").expect("write parent gui");
            fs::write(&sub_cli, b"cli").expect("write sub cli");
            let bins = collect_copy_self_binaries_for(&sub_cli);
            assert_eq!(bins.len(), 2);
            assert!(bins.contains(&parent_gui));
            assert!(bins.contains(&sub_cli));
        }

        let unrelated_root = tmp.path().join("unrelated");
        let unrelated_sub = unrelated_root.join("other");
        fs::create_dir_all(&unrelated_sub).expect("mkdir other");
        fs::write(unrelated_root.join("reclaim.exe"), b"gui").expect("write unrelated gui");
        let other_cli = unrelated_sub.join("reclaim-cli.exe");
        fs::write(&other_cli, b"cli").expect("write other cli");
        let other_bins = collect_copy_self_binaries_for(&other_cli);
        assert_eq!(other_bins, vec![other_cli]);
    }

    #[test]
    fn encrypted_copy_self_writes_authenticated_binaries_enc_and_detects_tamper_and_deletion() {
        use reclaim_core::checksum::verify_copied_binaries_checksums_in_dir;
        use reclaim_core::models::VerifyFailureKind;

        let tmp = tempdir().expect("tempdir");
        let cli_bin = tmp.path().join("reclaim-cli.exe");
        fs::write(&cli_bin, b"cli-binary-v1").expect("write bin");

        let key = RecoveryKey::generate();
        let crypto = VaultCrypto::new(&key, VaultCrypto::generate_salt());

        let mut warnings = Vec::new();
        let hashes = record_copied_binary_hashes(
            tmp.path(),
            true,
            Some(&crypto),
            std::slice::from_ref(&cli_bin),
            &mut warnings,
        );
        assert!(warnings.is_empty());
        assert_eq!(hashes.len(), 1);
        assert!(!tmp.path().join(BINARIES_CHECKSUMS_FILENAME).exists());
        assert!(tmp.path().join(BINARIES_CHECKSUMS_ENC_FILENAME).is_file());

        let mut ok_report = VerifyReport {
            ok: true,
            total_files: 1,
            verified_files: 1,
            failures: Vec::new(),
        };
        verify_copied_binaries_checksums_in_dir(tmp.path(), true, Some(&crypto), &mut ok_report)
            .expect("verify ok");
        assert!(ok_report.ok);
        assert_eq!(ok_report.total_files, 2);
        assert_eq!(ok_report.verified_files, 2);

        fs::write(&cli_bin, b"tampered-binary").expect("tamper");
        let fake_hash = sha256_file(&cli_bin).expect("hash tampered");
        fs::write(
            tmp.path().join(BINARIES_CHECKSUMS_FILENAME),
            format!("{fake_hash}  reclaim-cli.exe\n"),
        )
        .expect("spoof plaintext");

        let mut bad_report = VerifyReport {
            ok: true,
            total_files: 1,
            verified_files: 1,
            failures: Vec::new(),
        };
        verify_copied_binaries_checksums_in_dir(tmp.path(), true, Some(&crypto), &mut bad_report)
            .expect("verify tamper");
        assert!(!bad_report.ok);
        assert!(bad_report
            .failures
            .iter()
            .any(|f| f.kind == VerifyFailureKind::HashMismatch));
        assert!(bad_report
            .failures
            .iter()
            .any(|f| f.kind == VerifyFailureKind::DecryptError));

        fs::remove_file(tmp.path().join(BINARIES_CHECKSUMS_FILENAME)).expect("delete plain");
        let mut enc_bytes =
            fs::read(tmp.path().join(BINARIES_CHECKSUMS_ENC_FILENAME)).expect("read enc");
        let last_idx = enc_bytes.len() - 1;
        enc_bytes[last_idx] ^= 0xFF;
        fs::write(tmp.path().join(BINARIES_CHECKSUMS_ENC_FILENAME), enc_bytes)
            .expect("corrupt enc");
        let mut corrupt_enc_report = VerifyReport {
            ok: true,
            total_files: 1,
            verified_files: 1,
            failures: Vec::new(),
        };
        verify_copied_binaries_checksums_in_dir(
            tmp.path(),
            true,
            Some(&crypto),
            &mut corrupt_enc_report,
        )
        .expect("verify corrupt enc");
        assert!(!corrupt_enc_report.ok);
        assert!(corrupt_enc_report
            .failures
            .iter()
            .any(|f| f.kind == VerifyFailureKind::DecryptError));

        fs::remove_file(tmp.path().join(BINARIES_CHECKSUMS_ENC_FILENAME)).expect("delete enc");
        let mut deleted_report = VerifyReport {
            ok: true,
            total_files: 1,
            verified_files: 1,
            failures: Vec::new(),
        };
        verify_copied_binaries_checksums_in_dir(
            tmp.path(),
            true,
            Some(&crypto),
            &mut deleted_report,
        )
        .expect("verify missing enc");
        assert!(!deleted_report.ok);
        assert_eq!(deleted_report.failures.len(), 1);
        assert_eq!(
            deleted_report.failures[0].kind,
            VerifyFailureKind::HashMismatch
        );
    }

    #[test]
    fn clap_parse_errors_return_json_invalid_arguments_and_exit_2() {
        let missing_dest = parse_cli_from(["reclaim-cli", "backup", "--json"])
            .expect_err("backup without --dest must fail");
        assert_eq!(missing_dest.0, ExitCode::from(2));
        let err = missing_dest.1.expect("json CliError");
        assert_eq!(err.code, "invalid_arguments");
        assert!(err.message.as_deref().is_some_and(|m| m.contains("--dest")));

        let unknown_flag = parse_cli_from(["reclaim-cli", "scan", "--nope", "--json"])
            .expect_err("unknown flag must fail");
        assert_eq!(unknown_flag.0, ExitCode::from(2));
        let err2 = unknown_flag.1.expect("json CliError");
        assert_eq!(err2.code, "invalid_arguments");
        assert!(err2
            .message
            .as_deref()
            .is_some_and(|m| m.contains("--nope")));
    }

    #[test]
    fn key_out_rejects_unc_and_device_paths() {
        let dest = Path::new(r"D:\Backups");
        let drives = vec![DriveInfo {
            drive_letter: "C:".to_string(),
            label: "OS".to_string(),
            file_system: "NTFS".to_string(),
            total_bytes: 100,
            free_bytes: 50,
            physical_disk_number: Some(0),
            is_system_drive: true,
            same_physical_disk_as_system: true,
            is_removable: false,
        }];

        for bad in [
            r"\\remote\share\key.txt",
            r"//remote/share/key.txt",
            r"\\?\C:\key.txt",
            r"\\.\C:\key.txt",
            r"\??\C:\key.txt",
            r"\\127.0.0.1\C$\key.txt",
        ] {
            let err = validate_key_out_path(Path::new(bad), dest, true, &drives)
                .expect_err("UNC/device path must be rejected even with allow_system_disk");
            assert_eq!(err.code, "invalid_key_out", "path={bad}");
        }

        let loopback_no_override =
            validate_key_out_path(Path::new(r"\\127.0.0.1\C$\leak.key"), dest, false, &drives)
                .expect_err("loopback C$ without override must be blocked");
        assert_eq!(loopback_no_override.code, "key_out_system_disk_blocked");
    }

    #[test]
    fn metadata_helpers_recognize_cli_and_gui_entries() {
        let make_entry = |item_id: &str, rel_path: &str| ManifestEntry {
            id: "e1".to_string(),
            item_id: item_id.to_string(),
            item_name: item_id.to_string(),
            category: ItemCategory::WindowsSettings,
            relative_payload_path: rel_path.to_string(),
            vault_file_id: None,
            source_path: String::new(),
            restore_target: String::new(),
            size_bytes: 0,
            sha256: "0".repeat(64),
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            restore_phase: 3,
            process_names: Vec::new(),
            is_directory: false,
        };

        assert!(is_portable_services_metadata_entry(&make_entry(
            "portable_services_bundle",
            "payload/01_system/portable_services.json"
        )));
        assert!(is_windows_settings_metadata_entry(&make_entry(
            "windows_settings_bundle",
            "payload/01_system/windows_settings.json"
        )));
        assert!(is_windows_settings_metadata_entry(&make_entry(
            "windows_settings_win10",
            "payload/01_system/windows_settings_win10.json"
        )));
        assert!(is_windows_settings_metadata_entry(&make_entry(
            "windows_settings_win11",
            "payload/01_system/windows_settings_win11.json"
        )));
        assert!(is_obs_scene_assets_metadata_entry(&make_entry(
            "obs-studio",
            "payload/03_appdata_roaming/obs-studio/obs_scene_assets.json"
        )));
        assert!(is_obs_scene_assets_metadata_entry(&make_entry(
            "obs-studio",
            "payload/05_app_settings/obs_scene_assets.json"
        )));
    }

    #[test]
    fn dry_run_surfaces_embedded_portable_services_from_windows_settings_bundle() {
        let tmp = tempdir().expect("tempdir");
        let sys_dir = tmp.path().join("payload").join("01_system");
        fs::create_dir_all(&sys_dir).expect("mkdir 01_system");

        let bundle = WindowsSettingsBundle {
            portable_services: vec![PortableServiceSpec {
                service_name: "GoodbyeDPI".to_string(),
                display_name: "GoodbyeDPI".to_string(),
                binary_path: r"D:\Tools\goodbyedpi.exe".to_string(),
                arguments: Some("-5".to_string()),
                start_type: "auto".to_string(),
                description: None,
                bundled_driver_files: Vec::new(),
            }],
            ..WindowsSettingsBundle::default()
        };
        let bundle_bytes = serde_json::to_vec_pretty(&bundle).expect("ser bundle");
        fs::write(sys_dir.join("windows_settings.json"), &bundle_bytes).expect("write bundle");

        let manifest = Manifest {
            format_version: 1,
            backup_id: "gui-svc-dry".to_string(),
            created_at: chrono::Utc::now(),
            source_os: detect_os_info(),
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
                size_bytes: bundle_bytes.len() as u64,
                sha256: sha256_bytes(&bundle_bytes),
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
            total_bytes: bundle_bytes.len() as u64,
            total_files: 1,
        };

        let empty_filter = BTreeSet::new();
        let mut warnings = Vec::new();
        let matched = collect_matched_portable_services(
            tmp.path(),
            &manifest,
            RestorePhaseArg::All,
            &empty_filter,
            None,
            &mut warnings,
        );
        assert_eq!(matched.len(), 1);

        let mut report = DryRunReport {
            items: Vec::new(),
            create_count: 0,
            overwrite_count: 0,
            pending_count: 0,
            os_mismatch_count: 0,
            admin_required_count: 0,
            total_bytes: 0,
            conflicting_processes: Vec::new(),
        };
        append_embedded_portable_services_to_dry_run(
            &mut report,
            tmp.path(),
            &manifest,
            &[],
            &matched,
            None,
            true,
            false,
        );
        assert_eq!(report.create_count, 1);
        assert_eq!(report.admin_required_count, 1);
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].item_id, "portable_service_goodbyedpi");
        assert_eq!(report.items[0].restore_phase, 1);
        assert_eq!(report.items[0].action, DryRunAction::Create);

        let mut disallowed_report = DryRunReport::default();
        append_embedded_portable_services_to_dry_run(
            &mut disallowed_report,
            tmp.path(),
            &manifest,
            &[],
            &matched,
            None,
            false,
            false,
        );
        assert_eq!(disallowed_report.create_count, 0);
        assert_eq!(disallowed_report.admin_required_count, 0);
        assert!(disallowed_report.items.is_empty());

        let mut skip_report = DryRunReport {
            items: Vec::new(),
            create_count: 0,
            overwrite_count: 0,
            pending_count: 0,
            os_mismatch_count: 0,
            admin_required_count: 0,
            total_bytes: 0,
            conflicting_processes: Vec::new(),
        };
        append_embedded_portable_services_to_dry_run(
            &mut skip_report,
            tmp.path(),
            &manifest,
            &[],
            &matched,
            None,
            true,
            true,
        );
        assert_eq!(skip_report.create_count, 0);
        assert_eq!(skip_report.admin_required_count, 0);
        assert_eq!(skip_report.items.len(), 1);
        assert_eq!(skip_report.items[0].action, DryRunAction::SkipAdminRequired);
    }

    #[test]
    fn portable_service_item_filter_matches_cli_and_gui_backups_and_requires_admin() {
        let tmp = tempdir().expect("tempdir");
        let sys_dir = tmp.path().join("payload").join("01_system");
        fs::create_dir_all(&sys_dir).expect("mkdir 01_system");

        let spec = PortableServiceSpec {
            service_name: "ReclaimAuditTestSvc".to_string(),
            display_name: "Reclaim Audit Test Service".to_string(),
            binary_path: r"D:\Tools\audit_svc.exe".to_string(),
            arguments: None,
            start_type: "auto".to_string(),
            description: None,
            bundled_driver_files: Vec::new(),
        };

        let cli_bytes = serde_json::to_vec_pretty(&vec![spec.clone()]).expect("ser cli");
        fs::write(sys_dir.join("portable_services.json"), &cli_bytes).expect("write cli");
        let cli_manifest = Manifest {
            format_version: 1,
            backup_id: "cli-svc-filter".to_string(),
            created_at: chrono::Utc::now(),
            source_os: detect_os_info(),
            encrypted: false,
            user_note: None,
            entries: vec![ManifestEntry {
                id: "svc1".to_string(),
                item_id: "portable_services_bundle".to_string(),
                item_name: "Portable Services Definitions".to_string(),
                category: ItemCategory::WindowsSettings,
                relative_payload_path: "payload/01_system/portable_services.json".to_string(),
                vault_file_id: None,
                source_path: String::new(),
                restore_target: "{LOCALAPPDATA}\\Reclaim\\RestoredMetadata\\portable_services.json"
                    .to_string(),
                size_bytes: cli_bytes.len() as u64,
                sha256: sha256_bytes(&cli_bytes),
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: true,
                restore_phase: 1,
                process_names: Vec::new(),
                is_directory: false,
            }],
            packages: Vec::new(),
            hardware_drivers: Vec::new(),
            skipped_files: Vec::new(),
            manual_checklist: Vec::new(),
            total_bytes: cli_bytes.len() as u64,
            total_files: 1,
        };

        let gui_bundle = WindowsSettingsBundle {
            portable_services: vec![spec],
            ..WindowsSettingsBundle::default()
        };
        let gui_bytes = serde_json::to_vec_pretty(&gui_bundle).expect("ser gui");
        fs::write(sys_dir.join("windows_settings.json"), &gui_bytes).expect("write gui");
        let gui_manifest = Manifest {
            format_version: 1,
            backup_id: "gui-svc-filter".to_string(),
            created_at: chrono::Utc::now(),
            source_os: detect_os_info(),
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
                size_bytes: gui_bytes.len() as u64,
                sha256: sha256_bytes(&gui_bytes),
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
            total_bytes: gui_bytes.len() as u64,
            total_files: 1,
        };

        let mut filter = BTreeSet::new();
        filter.insert("portable_service_reclaimaudittestsvc");
        let os = detect_os_info();
        let resolver = WindowsPathResolver::detect();
        let args = RestoreArgs {
            backup_dir: tmp.path().to_path_buf(),
            phase: RestorePhaseArg::All,
            items: vec!["portable_service_reclaimaudittestsvc".to_string()],
            dry_run: false,
            allow_os_mismatch: false,
            allow_os_mismatch_items: Vec::new(),
            allow_startup_entries: false,
            allow_scheduled_tasks: false,
            allow_portable_services: true,
            allow_auto_start_services: false,
            skip_admin: false,
            include_runtimes: false,
            remap: Vec::new(),
            key: KeyArgs {
                key_env: None,
                key_stdin: false,
            },
        };
        let opts_enabled = build_settings_apply_options(&args);
        let mut opts_disabled = opts_enabled.clone();
        opts_disabled.allow_portable_services = false;

        for manifest in [&cli_manifest, &gui_manifest] {
            let mut warnings = Vec::new();
            let matched = collect_matched_portable_services(
                tmp.path(),
                manifest,
                RestorePhaseArg::All,
                &filter,
                None,
                &mut warnings,
            );
            assert_eq!(matched.len(), 1);
            assert_eq!(matched[0].service_name, "ReclaimAuditTestSvc");

            let admin_items = collect_restore_admin_items(
                &args,
                &opts_enabled,
                &[],
                &matched,
                &[],
                &os,
                &resolver,
                false,
            );
            assert_eq!(
                admin_items,
                vec!["portable_service_reclaimaudittestsvc".to_string()]
            );

            let admin_items_no_opt_in = collect_restore_admin_items(
                &args,
                &opts_disabled,
                &[],
                &matched,
                &[],
                &os,
                &resolver,
                false,
            );
            assert!(admin_items_no_opt_in.is_empty());

            let mut dry_report = DryRunReport::default();
            append_embedded_portable_services_to_dry_run(
                &mut dry_report,
                tmp.path(),
                manifest,
                &[],
                &matched,
                None,
                true,
                false,
            );
            assert_eq!(dry_report.create_count, 1);
            assert_eq!(dry_report.items.len(), 1);
            assert_eq!(
                dry_report.items[0].item_id,
                "portable_service_reclaimaudittestsvc"
            );

            let mut dry_report_disabled = DryRunReport::default();
            append_embedded_portable_services_to_dry_run(
                &mut dry_report_disabled,
                tmp.path(),
                manifest,
                &[],
                &matched,
                None,
                false,
                false,
            );
            assert_eq!(dry_report_disabled.create_count, 0);
            assert_eq!(dry_report_disabled.admin_required_count, 0);
            assert!(dry_report_disabled.items.is_empty());
        }
    }

    #[test]
    fn build_custom_folder_items_uses_personal_cloud_and_phase_6() {
        let tmp = tempdir().expect("tempdir");
        let custom_dir = tmp.path().join("my_notes");
        fs::create_dir_all(&custom_dir).expect("mkdir custom");
        fs::write(custom_dir.join("note.txt"), b"hello").expect("write note");

        let items = build_custom_folder_items(
            &[custom_dir.to_string_lossy().into_owned()],
            &ExclusionRules::default(),
        );
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].category, ItemCategory::PersonalCloud);
        assert_eq!(items[0].restore_phase, 6);
    }

    #[test]
    fn select_cli_backup_items_respects_explicit_empty_selection_item_ids() {
        let make_item = |id: &str, selected_by_default: bool| DiscoveredItem {
            id: id.to_string(),
            name: id.to_string(),
            category: ItemCategory::AppSettingsMods,
            source_paths: vec![format!(r"C:\Fake\{id}")],
            restore_target: format!(r"{{APPDATA}}\{id}"),
            source_mappings: Vec::new(),
            size_bytes: 10,
            file_count: 1,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Normal,
            requires_admin: false,
            selected_by_default,
            process_names: Vec::new(),
            registry_keys: Vec::new(),
            notes: None,
            restore_phase: 3,
        };

        let discovered = vec![
            make_item("vscode", true),
            make_item("git_config", true),
            make_item("optional_mod", false),
        ];

        let sel: BackupSelection =
            serde_json::from_str(r#"{"item_ids": [], "package_ids": ["Git.Git"]}"#)
                .expect("parse selection");
        let empty_selected = select_cli_backup_items(
            discovered.clone(),
            true,
            &sel.item_ids,
            &sel.custom_folders,
            &[],
        );
        assert!(
            empty_selected.is_empty(),
            "explicit --selection with empty item_ids must not fall back to default items"
        );

        let default_selected = select_cli_backup_items(discovered, false, &[], &[], &[]);
        assert_eq!(default_selected.len(), 2);
        assert_eq!(default_selected[0].id, "vscode");
        assert_eq!(default_selected[1].id, "git_config");
    }

    #[test]
    fn pending_apply_handles_mixed_encrypted_and_unencrypted_backup_groups() {
        let tmp = tempdir().expect("tempdir");
        let src_plain = tmp.path().join("src_plain");
        let src_enc = tmp.path().join("src_enc");
        fs::create_dir_all(&src_plain).expect("mkdir src_plain");
        fs::create_dir_all(&src_enc).expect("mkdir src_enc");
        fs::write(src_plain.join("plain.txt"), b"plain-data").expect("write plain");
        fs::write(src_enc.join("secret.txt"), b"secret-data").expect("write secret");

        let dest_root = tmp.path().join("backups");
        fs::create_dir_all(&dest_root).expect("mkdir dest_root");
        let os = detect_os_info();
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
                destination_root: dest_root,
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
        let resolver =
            reclaim_core::restore::MapPathResolver::new().with_token("APPDATA", &target_appdata);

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
            created_at: chrono::Utc::now(),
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
            created_at: chrono::Utc::now(),
            encrypted: Some(true),
        });
        queue.save().expect("save queue");

        let ctx = CliPendingApplyContext {
            pending_path: &pending_path,
            rollback_root: &rollback_root,
            resolver: &resolver,
            current_os: &os,
            elevated: false,
        };
        let req = CliPendingApplyRequest {
            id: None,
            backup_id: None,
            skip_admin: false,
            allow_os_mismatch: false,
            recovery_key: Some(&key),
        };
        let res = apply_pending_with_context(&ctx, &req).expect("apply mixed queue");

        assert!(res.failed.is_empty(), "failures: {:?}", res.failed);
        assert_eq!(res.applied_ids.len(), 2);
        assert!(res.applied_ids.contains(&"pending_plain".to_string()));
        assert!(res.applied_ids.contains(&"pending_enc".to_string()));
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
    fn pending_apply_fails_closed_on_encryption_downgrade() {
        let tmp = tempdir().expect("tempdir");
        let src_plain = tmp.path().join("src_plain");
        fs::create_dir_all(&src_plain).expect("mkdir src_plain");
        fs::write(src_plain.join("downgraded.txt"), b"attacker-plaintext")
            .expect("write downgraded");

        let dest_root = tmp.path().join("backups");
        fs::create_dir_all(&dest_root).expect("mkdir dest_root");
        let os = detect_os_info();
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
        let resolver =
            reclaim_core::restore::MapPathResolver::new().with_token("APPDATA", &target_appdata);
        let rollback_root = tmp.path().join("rollbacks");
        let entry = &plain_res.manifest.entries[0];

        for (case_name, entry_encrypted, supplied_key) in [
            ("expected_encrypted_with_key", Some(true), Some(&key)),
            ("expected_encrypted_without_key", Some(true), None),
            ("legacy_unknown_with_key", None, Some(&key)),
        ] {
            let pending_path = tmp.path().join(format!("pending_{case_name}.json"));
            let mut queue = PendingQueue::load(&pending_path).expect("load queue");
            let pending_id = format!("pend_{case_name}");
            queue.enqueue(PendingEntry {
                id: pending_id.clone(),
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
                created_at: chrono::Utc::now(),
                encrypted: entry_encrypted,
            });
            queue.save().expect("save queue");

            let ctx = CliPendingApplyContext {
                pending_path: &pending_path,
                rollback_root: &rollback_root,
                resolver: &resolver,
                current_os: &os,
                elevated: false,
            };
            let res = apply_pending_with_context(
                &ctx,
                &CliPendingApplyRequest {
                    id: None,
                    backup_id: None,
                    skip_admin: false,
                    allow_os_mismatch: false,
                    recovery_key: supplied_key,
                },
            )
            .expect("apply_pending_with_context");

            assert!(
                res.applied_ids.is_empty(),
                "{case_name}: expected 0 applied"
            );
            assert_eq!(res.failed.len(), 1, "{case_name}: expected 1 failure");
            assert_eq!(res.failed[0].pending_id, pending_id);
            assert_eq!(res.failed[0].item_id, entry.item_id);
            assert!(
                res.failed[0].message.contains("encrypted=false"),
                "{case_name}: unexpected message {}",
                res.failed[0].message
            );
            assert!(
                !target_appdata
                    .join("DowngradeApp")
                    .join("downgraded.txt")
                    .exists(),
                "{case_name}: plaintext file must not be written on downgrade"
            );

            let single_err = apply_pending_with_context(
                &ctx,
                &CliPendingApplyRequest {
                    id: Some(&pending_id),
                    backup_id: None,
                    skip_admin: false,
                    allow_os_mismatch: false,
                    recovery_key: supplied_key,
                },
            )
            .expect_err("targeted id downgrade must fail closed");
            assert_eq!(single_err.code, "encryption_downgrade");
        }
    }

    #[test]
    fn resolve_recipes_dir_checks_sibling_and_parent_recipes() {
        let tmp = tempdir().expect("tempdir");
        let nsis_root = tmp.path().join("nsis_install");
        let binaries_dir = nsis_root.join("binaries");
        let parent_recipes = nsis_root.join("recipes");
        fs::create_dir_all(&binaries_dir).expect("mkdir binaries");
        fs::create_dir_all(&parent_recipes).expect("mkdir parent recipes");
        let exe_path = binaries_dir.join("reclaim-cli.exe");
        assert_eq!(
            resolve_recipes_dir_for(None, Some(&exe_path)),
            Some(parent_recipes)
        );

        let sibling_recipes = binaries_dir.join("recipes");
        fs::create_dir_all(&sibling_recipes).expect("mkdir sibling recipes");
        assert_eq!(
            resolve_recipes_dir_for(None, Some(&exe_path)),
            Some(sibling_recipes)
        );
    }

    #[test]
    fn load_recipes_resilient_falls_back_to_builtin_with_warning() {
        let tmp = tempdir().expect("tempdir");
        fs::write(tmp.path().join("broken.json"), b"{ invalid json").expect("write broken");
        let mut warnings = Vec::new();
        let recipes = load_recipes_resilient(Some(tmp.path()), &mut warnings, true);
        assert!(!recipes.is_empty());
        assert_eq!(recipes.len(), load_builtin_recipes().len());
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("falling back to built-in recipes"));
    }

    #[test]
    fn restore_opt_in_flags_default_disabled_and_parse_into_settings_options() {
        let default_cli =
            parse_cli_from(["reclaim-cli", "restore", r"D:\Backup"]).expect("parse defaults");
        let Some(Commands::Restore(default_args)) = default_cli.command else {
            panic!("expected restore");
        };
        let default_opts = build_settings_apply_options(&default_args);
        assert!(!default_opts.allow_startup_entries);
        assert!(!default_opts.allow_scheduled_tasks);
        assert!(!default_opts.allow_portable_services);
        assert!(!default_opts.allow_auto_start_services);
        assert!(default_opts.allow_os_mismatch_item_ids.is_empty());

        let opt_in_cli = parse_cli_from([
            "reclaim-cli",
            "restore",
            r"D:\Backup",
            "--allow-startup-entries",
            "--allow-scheduled-tasks",
            "--allow-portable-services",
            "--allow-auto-start-services",
            "--allow-os-mismatch-item",
            "windows_settings_win10,taskbar_settings",
        ])
        .expect("parse opt-ins");
        let Some(Commands::Restore(opt_in_args)) = opt_in_cli.command else {
            panic!("expected restore");
        };
        let opts = build_settings_apply_options(&opt_in_args);
        assert!(opts.allow_startup_entries);
        assert!(opts.allow_scheduled_tasks);
        assert!(opts.allow_portable_services);
        assert!(opts.allow_auto_start_services);
        assert_eq!(
            opts.allow_os_mismatch_item_ids,
            vec![
                "windows_settings_win10".to_string(),
                "taskbar_settings".to_string()
            ]
        );
        assert!(opts.allows_os_mismatch_for("taskbar_settings", OsCompat::Win10Only));
        assert!(!opts.allows_os_mismatch_for("other_item", OsCompat::Win11Only));
    }

    #[test]
    fn parse_remap_arg_validates_target_safety() {
        let tmp = tempdir().expect("tempdir");
        let safe_dir = tmp.path().join("remapped_appdata");
        fs::create_dir_all(&safe_dir).expect("mkdir safe_dir");
        let ok_arg = format!("APPDATA={}", safe_dir.display());
        let (tok, path) = parse_remap_arg(&ok_arg).expect("valid remap");
        assert_eq!(tok, "APPDATA");
        assert_eq!(path, safe_dir);

        for bad in [
            "APPDATA=relative\\path",
            r"APPDATA=\\remote\share\dir",
            r"APPDATA=\\?\C:\Temp\dir",
            r"APPDATA=C:\Windows\System32",
        ] {
            let err = parse_remap_arg(bad).expect_err("unsafe remap must be rejected");
            assert_eq!(err.code, "invalid_remap", "bad={bad}");
        }
    }

    #[test]
    fn package_matches_selection_supports_source_prefixed_and_plain_ids() {
        let vscode_ext = PackageEntry {
            id: "ms-python.python".to_string(),
            name: "Python".to_string(),
            source: PackageSource::VscodeExtension,
            version: None,
            requires_admin: false,
            selected: true,
        };
        let cursor_ext = PackageEntry {
            id: "ms-python.python".to_string(),
            name: "Python".to_string(),
            source: PackageSource::CursorExtension,
            version: None,
            requires_admin: false,
            selected: true,
        };
        let mut composite = BTreeSet::new();
        composite.insert("vscode_extension:ms-python.python");
        assert!(package_matches_selection(&vscode_ext, &composite));
        assert!(!package_matches_selection(&cursor_ext, &composite));

        let mut plain = BTreeSet::new();
        plain.insert("ms-python.python");
        assert!(package_matches_selection(&vscode_ext, &plain));
        assert!(package_matches_selection(&cursor_ext, &plain));
    }

    #[test]
    fn select_cli_backup_items_filters_dotenv_and_comfyui_by_extra_env_roots() {
        let make_item = |id: &str, src: &str| DiscoveredItem {
            id: id.to_string(),
            name: id.to_string(),
            category: ItemCategory::DevAi,
            source_paths: vec![src.to_string()],
            restore_target: src.to_string(),
            source_mappings: Vec::new(),
            size_bytes: 10,
            file_count: 1,
            os_compat: OsCompat::Common,
            sensitivity: Sensitivity::Sensitive,
            requires_admin: false,
            selected_by_default: true,
            process_names: Vec::new(),
            registry_keys: Vec::new(),
            notes: None,
            restore_phase: 3,
        };

        let items = vec![
            make_item("dotenv_in", r"D:\Work\RepoA\.env"),
            make_item("dotenv_out", r"C:\Users\Me\Desktop\Other\.env"),
            make_item("ai_comfyui_in", r"D:\Work\ComfyUI"),
            make_item("ai_comfyui_out", r"E:\Other\ComfyUI"),
        ];
        let selected = select_cli_backup_items(items, true, &[], &[], &[PathBuf::from(r"d:\work")]);
        let ids: Vec<&str> = selected.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids, vec!["dotenv_in", "ai_comfyui_in"]);
    }

    #[test]
    fn prune_completed_system_ops_removes_only_succeeded_ops_on_partial_failure() {
        let tmp = tempdir().expect("tempdir");
        let journal = RollbackJournal::new(tmp.path());
        let mut session = journal
            .create_session("b-partial", tmp.path())
            .expect("create session");
        let op_ok = RollbackOperation::DeleteCreatedScheduledTask {
            task_name: r"\Reclaim\TaskOk".to_string(),
        };
        let op_fail = RollbackOperation::DeleteCreatedRegistryKey {
            key_path: r"HKCU\Software".to_string(),
        };
        journal.record_custom_op(&mut session, "sys_mod", "Sys", 3, false, op_ok.clone());
        journal.record_custom_op(&mut session, "sys_mod", "Sys", 3, false, op_fail.clone());
        journal.save_session(&session).expect("save session");

        prune_completed_system_ops(&journal, &session.session_id, "sys_mod", &[op_ok], false)
            .expect("prune");

        let reloaded = journal
            .load_session(&session.session_id)
            .expect("reload session");
        assert!(!reloaded.modules[0].undone);
        assert_eq!(reloaded.modules[0].operations, vec![op_fail]);
    }

    #[test]
    fn unique_profile_slug_distinguishes_colliding_names() {
        let a = unique_profile_slug("Work 1");
        let b = unique_profile_slug("Work_1");
        assert_ne!(a, b);
        assert!(a.starts_with("work_1_"));
        assert!(b.starts_with("work_1_"));
    }

    #[test]
    fn deduplicate_backup_restore_targets_drops_duplicate_items_and_artifacts() {
        let mut items = vec![
            DiscoveredItem {
                id: "item_a".to_string(),
                name: "Item A".to_string(),
                category: ItemCategory::PersonalCloud,
                source_paths: vec![r"D:\Src\A".to_string()],
                restore_target: r"{DOCUMENTS}\Shared".to_string(),
                source_mappings: vec![SourceTargetMapping {
                    source_path: r"D:\Src\A".to_string(),
                    restore_target: r"{DOCUMENTS}\Shared".to_string(),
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
                restore_phase: 6,
            },
            DiscoveredItem {
                id: "item_b".to_string(),
                name: "Item B".to_string(),
                category: ItemCategory::PersonalCloud,
                source_paths: vec![r"D:\Src\B".to_string()],
                restore_target: "{DOCUMENTS}/shared\\".to_string(),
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
            },
        ];
        let mut artifacts = vec![
            BackupArtifact {
                item_id: "art_dup".to_string(),
                item_name: "Dup".to_string(),
                category: ItemCategory::PersonalCloud,
                relative_payload_path: "payload/dup.json".to_string(),
                restore_target: r"{DOCUMENTS}\Shared".to_string(),
                bytes: b"{}".to_vec(),
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                restore_phase: 6,
            },
            BackupArtifact {
                item_id: "art_ok".to_string(),
                item_name: "Ok".to_string(),
                category: ItemCategory::PersonalCloud,
                relative_payload_path: "payload/ok.json".to_string(),
                restore_target: r"{DOCUMENTS}\Unique".to_string(),
                bytes: b"{}".to_vec(),
                os_compat: OsCompat::Common,
                sensitivity: Sensitivity::Normal,
                requires_admin: false,
                restore_phase: 6,
            },
        ];

        deduplicate_backup_restore_targets(&mut items, &mut artifacts);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "item_a");
        assert_eq!(artifacts.len(), 1);
        assert_eq!(artifacts[0].item_id, "art_ok");
    }
}
