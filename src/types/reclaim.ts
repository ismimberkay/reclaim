export type ThemeMode = "dark" | "light";
export type SurfaceTone = "warm" | "neutral";
export type AccentTone = "terracotta" | "indigo" | "steel" | "teal";
export type AppLocale = "en" | "tr";
export type AppRoute = "home" | "backup" | "restore" | "verify" | "pending" | "rollback";

export interface IpcError {
  code: string;
  message: string;
  admin_items?: string[];
}

export interface ScanProgressEvent {
  stage: "starting" | "scanning" | "complete" | string;
  percent: number;
  message: string;
}

export interface BackupProgressEvent {
  stage: "preparing" | "copying" | "verifying" | "complete" | string;
  current_item: string;
  current_path: string;
  files_processed: number;
  total_files_estimated: number;
  bytes_processed: number;
  total_bytes_estimated: number;
}

export interface RestoreProgressEvent {
  stage: "preparing" | "restoring" | "settings" | "packages" | "complete" | string;
  phase: number;
  current_item: string;
  current_target: string;
  files_processed: number;
  total_files: number;
  bytes_processed: number;
}

export type OsCompat = "common" | "win10_only" | "win11_only";

export type ItemCategory =
  | "apps_toolchains"
  | "browsers"
  | "game_saves"
  | "app_settings_mods"
  | "dev_ai"
  | "windows_settings"
  | "network_vpn"
  | "hardware_drivers"
  | "personal_cloud";

export type Sensitivity = "normal" | "sensitive" | "dpapi_warning";

export type PackageSource =
  | "winget"
  | "scoop"
  | "chocolatey"
  | "store_appx"
  | "uninstall_registry"
  | "npm_global"
  | "pip"
  | "cargo"
  | "gh_extension"
  | "vscode_extension"
  | "cursor_extension"
  | "essential_runtime";

export interface OsInfo {
  product_name: string;
  display_version: string;
  build_number: number;
  major_version: number;
  arch: string;
  computer_name: string;
  username: string;
  license_status: string | null;
}

export interface LicenseInfo {
  status: string;
  product_name: string | null;
  partial_product_key: string | null;
  channel: string | null;
}

export interface DriveInfo {
  drive_letter: string;
  label: string;
  file_system: string;
  total_bytes: number;
  free_bytes: number;
  physical_disk_number: number | null;
  is_system_drive: boolean;
  same_physical_disk_as_system: boolean;
  is_removable: boolean;
}

export interface HardwareSummary {
  cpu: string[];
  gpus: string[];
  motherboard: string | null;
  ram_total_gb: number;
  ram_modules: string[];
  physical_disks: string[];
  network_adapters: string[];
  audio_devices: string[];
}

export interface HardwareDriverEntry {
  device_class: string;
  device_name: string;
  manufacturer: string | null;
  driver_version: string | null;
  driver_date: string | null;
  inf_name: string | null;
}

export interface HardwareReport {
  summary: HardwareSummary;
  drivers: HardwareDriverEntry[];
}

export interface SourceTargetMapping {
  source_path: string;
  restore_target: string;
}

export interface DiscoveredItem {
  id: string;
  name: string;
  category: ItemCategory;
  source_paths: string[];
  source_mappings?: SourceTargetMapping[];
  restore_target: string;
  size_bytes: number;
  file_count: number;
  os_compat: OsCompat;
  sensitivity: Sensitivity;
  requires_admin: boolean;
  selected_by_default: boolean;
  process_names: string[];
  registry_keys: string[];
  notes: string | null;
  restore_phase: number;
}

export interface PackageEntry {
  id: string;
  name: string;
  version: string | null;
  source: PackageSource;
  selected: boolean;
  requires_admin: boolean;
}

export interface PackageInventory {
  entries: PackageEntry[];
  winget_available: boolean;
  scoop_available: boolean;
  choco_available: boolean;
}

export interface ScanResult {
  os: OsInfo;
  drives: DriveInfo[];
  items: DiscoveredItem[];
  packages: PackageInventory;
  hardware: HardwareReport;
  wsl_distros: string[];
  comfyui_custom_nodes?: string[];
  item_exclude_patterns?: Record<string, string[]>;
  excluded_estimate_bytes: number;
}

export interface VaultHeader {
  format_version: number;
  encrypted: boolean;
  kdf?: string;
  cipher?: string;
  salt?: string;
  key_check_tag?: string;
  created_at: string;
  source_os_summary: string;
}

export interface ManifestEntry {
  id: string;
  item_id: string;
  item_name: string;
  category: ItemCategory;
  relative_payload_path: string;
  vault_file_id?: string;
  source_path: string;
  restore_target: string;
  size_bytes: number;
  sha256: string;
  os_compat: OsCompat;
  sensitivity: Sensitivity;
  requires_admin: boolean;
  restore_phase: number;
  process_names: string[];
  is_directory: boolean;
}

export interface SkippedFile {
  path: string;
  reason: string;
  locking_processes: string[];
}

export interface Manifest {
  format_version: number;
  backup_id: string;
  created_at: string;
  source_os: OsInfo;
  encrypted: boolean;
  user_note: string | null;
  entries: ManifestEntry[];
  packages: PackageEntry[];
  hardware_drivers: HardwareDriverEntry[];
  skipped_files: SkippedFile[];
  manual_checklist: string[];
  total_bytes: number;
  total_files: number;
}

export type VerifyFailureKind = "missing" | "hash_mismatch" | "decrypt_error" | "io_error";

export interface VerifyFailure {
  path: string;
  kind: VerifyFailureKind;
  expected_hash: string | null;
  actual_hash: string | null;
  message: string;
}

export interface VerifyReport {
  ok: boolean;
  total_files: number;
  verified_files: number;
  failures: VerifyFailure[];
}

export type DryRunAction =
  | "create"
  | "overwrite"
  | "pending"
  | "skip_os_mismatch"
  | "skip_admin_required"
  | "skip_unsafe_target";

export interface DryRunItem {
  entry_id: string;
  item_id: string;
  item_name: string;
  category: ItemCategory;
  restore_phase: number;
  resolved_target: string;
  action: DryRunAction;
  requires_admin: boolean;
  os_compat: OsCompat;
  size_bytes: number;
  reason: string | null;
}

export interface DryRunReport {
  items: DryRunItem[];
  create_count: number;
  overwrite_count: number;
  pending_count: number;
  os_mismatch_count: number;
  admin_required_count: number;
  total_bytes: number;
  conflicting_processes: string[];
}

export interface RestoreResult {
  session_id: string;
  created_files: number;
  overwritten_files: number;
  enqueued_pending: number;
  skipped_os_mismatch: number;
  skipped_admin: number;
  bytes_restored: number;
}

export interface PackageInstallFailure {
  id: string;
  source: PackageSource;
  error: string;
}

export interface PackageRestoreReport {
  installed: string[];
  failed: PackageInstallFailure[];
  skipped: string[];
}

export interface PendingEntry {
  id: string;
  backup_id: string;
  backup_dir: string;
  entry_id: string;
  item_id: string;
  item_name: string;
  original_target_token: string;
  resolved_target: string | null;
  remapped_target: string | null;
  reason: string;
  ready: boolean;
  created_at: string;
  encrypted?: boolean | null;
}

export interface PendingApplyFailure {
  pending_id: string;
  item_id: string;
  message: string;
}

export type RollbackOperation =
  | { kind: "delete_created_file"; path: string }
  | { kind: "delete_created_dir"; path: string }
  | { kind: "restore_overwritten_file"; target_path: string; backup_copy_path: string }
  | {
      kind: "restore_registry_value";
      key_path: string;
      value_name: string;
      previous_data: string | null;
      previous_type: string | null;
    }
  | { kind: "delete_created_registry_key"; key_path: string }
  | { kind: "delete_created_service"; service_name: string }
  | { kind: "delete_created_scheduled_task"; task_name: string }
  | { kind: "revert_dns_config"; adapter_name: string; previous_dns: string[] }
  | { kind: "revert_wifi_profile"; profile_name: string };

export interface RollbackModuleRecord {
  module_id: string;
  module_name: string;
  phase: number;
  requires_admin: boolean;
  applied_at: string;
  undone: boolean;
  operations: RollbackOperation[];
}

export interface RollbackSession {
  session_id: string;
  backup_id: string;
  backup_dir: string;
  created_at: string;
  modules: RollbackModuleRecord[];
  original_file_attributes?: Record<string, number>;
}

export interface UndoReport {
  session_id: string;
  undone_modules: string[];
  skipped_phase2_modules: string[];
  restored_files: string[];
  deleted_files: string[];
  deleted_dirs: string[];
  pending_system_ops: RollbackOperation[];
  errors: string[];
}

export interface RunningProcess {
  pid: number;
  name: string;
}

export interface LockingProcess {
  pid: number;
  app_name: string;
  service_short_name: string | null;
}

export interface DetectedBackupSummary {
  path: string;
  drive_letter: string;
  folder_name: string;
  encrypted: boolean;
  created_at: string;
  source_os_summary: string;
}

export interface SystemSummary {
  os: OsInfo;
  license: LicenseInfo;
  drives: DriveInfo[];
  hardware_summary: HardwareSummary;
  detected_backups: DetectedBackupSummary[];
  is_elevated: boolean;
  pending_count: number;
  rollback_count: number;
}

export interface RecoveryKeyGenerated {
  formatted: string;
  last_four: string;
}

export type CardPathUnsafeReason =
  | "empty_path"
  | "invalid_path"
  | "invalid_extension"
  | "invalid_backup_destination"
  | "inside_backup_destination"
  | "system_drive"
  | "same_physical_disk_as_system"
  | "unc_path";

export interface CardPathValidation {
  safe: boolean;
  reason: CardPathUnsafeReason | null;
}

export interface GuiBackupRequest {
  destination_root: string;
  selected_item_ids: string[];
  selected_package_ids: string[];
  custom_folders?: string[];
  extra_env_roots?: string[];
  include_essential_runtimes?: boolean;
  steam_screenshot_cap_mb?: number | null;
  user_note?: string | null;
  encrypt?: boolean;
  recovery_key?: string | null;
  copy_self?: boolean;
  verify?: boolean;
  allow_system_disk?: boolean;
}

export interface GuiBackupResponse {
  backup_dir: string;
  backup_id: string;
  encrypted: boolean;
  total_files: number;
  total_bytes: number;
  skipped_files: SkippedFile[];
  key_last_four: string | null;
  verify_report: VerifyReport | null;
}

export interface StartupEntryPreview {
  name: string;
  command: string;
  scope: string;
}

export interface ScheduledTaskPreview {
  task_path: string;
  command: string;
  arguments: string | null;
}

export interface PortableServicePreview {
  service_name: string;
  display_name: string;
  binary_path: string;
  start_type: string;
}

export interface MismatchedItemInfo {
  item_id: string;
  item_name: string;
  os_compat: OsCompat;
  category: ItemCategory;
  restore_phase: number;
}

export interface GuiBackupInspection {
  backup_dir: string;
  locked: boolean;
  header: VaultHeader;
  manifest: Manifest | null;
  current_os: OsInfo;
  cross_os: boolean;
  compatible_count: number;
  mismatched_items: MismatchedItemInfo[];
  has_startup_entries?: boolean;
  has_scheduled_tasks?: boolean;
  has_portable_services?: boolean;
  startup_entry_previews?: StartupEntryPreview[];
  scheduled_task_previews?: ScheduledTaskPreview[];
  portable_service_previews?: PortableServicePreview[];
}

export interface GuiDryRunReport {
  report: DryRunReport;
  selected_package_count: number;
  admin_package_count: number;
  include_runtimes: boolean;
  requires_elevation: boolean;
  admin_items: string[];
  current_os: OsInfo;
  source_os: OsInfo;
  cross_os: boolean;
}

export interface GuiRestoreRequest {
  backup_dir: string;
  recovery_key?: string | null;
  selected_item_ids: string[];
  selected_package_ids: string[];
  include_runtimes?: boolean;
  allow_os_mismatch?: boolean;
  skip_admin?: boolean;
  remaps?: Record<string, string>;
  allow_startup_entries?: boolean;
  allow_scheduled_tasks?: boolean;
  allow_portable_services?: boolean;
  allow_auto_start_services?: boolean;
  allowed_os_mismatch_item_ids?: string[];
}

export interface GuiRestoreResponse {
  result: RestoreResult;
  package_report: PackageRestoreReport | null;
  elevated_applied: boolean;
  elevated_warnings: string[];
  skipped_admin_items: string[];
  pending_count_added: number;
}

export interface PendingApplySummary {
  applied_ids: string[];
  skipped_not_ready: number;
  failed: PendingApplyFailure[];
  remaining_count: number;
}

export type UpdateCheckStatus = "up_to_date" | "update_available" | "no_release" | "error";

export interface UpdateCheckResult {
  status: UpdateCheckStatus;
  currentVersion: string;
  latestVersion: string | null;
  releaseUrl: string | null;
  publishedAt: string | null;
  message: string;
}
