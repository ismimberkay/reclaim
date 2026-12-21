# Reclaim Tauri v2 IPC Contract

All commands are invoked via `@tauri-apps/api/core` `invoke(command, args)`.
Top-level Tauri command arguments use **camelCase** (Tauri v2 default).
All JSON struct fields inside request/response objects use **snake_case** (Serde default).

## Error Format

Every command returns `Result<T, String>`. On error, the rejected string is JSON:

```ts
export interface IpcError {
  code: string;
  message: string;
  admin_items?: string[];
}
```

Backend IPC error codes (`IpcError.code`):

- **Concurrency & runtime state:** `operation_already_running`, `cancelled`, `state_poisoned`, `task_join_error`, `internal_error`.
- **Vault, recovery key & integrity:** `key_required`, `invalid_recovery_key`, `encryption_downgrade`, `invalid_vault_header`, `missing_vault_file_id`, `crypto_error`, `checksum_error`, `checksum_mismatch`, `verify_error`.
- **Paths, backup destinations & recovery cards:** `invalid_path`, `unauthorized_path`, `not_a_directory`, `unsafe_payload_path`, `invalid_destination`, `destination_exists`, `system_disk_blocked`, `no_matching_items`, `card_create_failed`, plus recovery card validation rejection codes (`empty_path`, `unc_path`, `invalid_extension`, `invalid_backup_destination`, `inside_backup_destination`, `system_drive`, `same_physical_disk_as_system`).
- **Restore, pending queue, rollback & Explorer:** `restore_error`, `io_error`, `json_error`, `pending_load_failed`, `pending_not_found`, `invalid_remap`, `pending_error`, `invalid_arguments`, `rollback_not_found`, `rollback_error`, `explorer_not_found`, `open_folder_failed`.

## Events (`@tauri-apps/api/event` `listen`)

| Event Name | Payload Type |
|---|---|
| `reclaim://scan-progress` | `ScanProgressEvent` |
| `reclaim://backup-progress` | `BackupProgressEvent` |
| `reclaim://restore-progress` | `RestoreProgressEvent` |

```ts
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
  phase: 1 | 2 | 3 | 4 | 5 | 6;
  current_item: string;
  current_target: string;
  files_processed: number;
  total_files: number;
  bytes_processed: number;
}
```

## Shared Core & Windows Types

```ts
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
  restore_target: string;
  source_mappings: SourceTargetMapping[];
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
  comfyui_custom_nodes: string[];
  item_exclude_patterns: Record<string, string[]>;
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
```

## Exported Commands (19)

### 1. `get_system_summary`
- Args: none
- Returns: `SystemSummary`
```ts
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
```

### 2. `scan_environment`
- Args: `{ extraEnvRoots: string[], customFolders: string[], steamScreenshotCapMb?: number | null }`
- Emits: `reclaim://scan-progress`
- Returns: `ScanResult`

### 3. `generate_recovery_key`
- Args: none
- Returns: `{ formatted: string; last_four: string }`

### 4. `validate_recovery_key_card_path`
- Args: `{ cardPath: string, backupDest: string }`
- Returns: `{ safe: boolean; reason: "empty_path" | "invalid_path" | "unc_path" | "invalid_extension" | "invalid_backup_destination" | "inside_backup_destination" | "system_drive" | "same_physical_disk_as_system" | null }`

### 5. `save_recovery_card`
- Args: `{ cardPath: string, backupDest: string, recoveryKey: string, allowSystemDisk: boolean }` (`allowSystemDisk` is accepted for IPC compatibility and ignored server-side; writes to the system drive or same physical disk as the system drive are always rejected)
- Returns: `{ saved_path: string }`

### 6. `check_locking_processes`
- Args: `{ processNames: string[], samplePaths: string[] }`
- Returns: `{ running: RunningProcess[]; locking: LockingProcess[] }`

### 7. `start_backup`
- Args: `{ request: GuiBackupRequest }`
- Emits: `reclaim://backup-progress`
- Returns: `GuiBackupResponse`
```ts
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
```

### 8. `cancel_active_operation`
- Args: none
- Returns: `boolean`

### 9. `inspect_backup`
- Args: `{ backupDir: string, recoveryKey?: string | null }`
- Returns: `GuiBackupInspection`
```ts
export interface MismatchedItemInfo {
  item_id: string;
  item_name: string;
  os_compat: OsCompat;
  category: ItemCategory;
  restore_phase: number;
}

export interface GuiStartupEntryPreview {
  name: string;
  command: string;
  scope: string;
}

export interface GuiScheduledTaskPreview {
  task_path: string;
  command: string;
  arguments: string | null;
}

export interface GuiPortableServicePreview {
  service_name: string;
  display_name: string;
  binary_path: string;
  start_type: string;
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
  has_startup_entries: boolean;
  has_scheduled_tasks: boolean;
  has_portable_services: boolean;
  startup_entry_previews: GuiStartupEntryPreview[];
  scheduled_task_previews: GuiScheduledTaskPreview[];
  portable_service_previews: GuiPortableServicePreview[];
}
```

### 10. `verify_backup`
- Args: `{ backupDir: string, recoveryKey?: string | null }`
- Returns: `VerifyReport`

### 11. `compute_restore_dry_run`
- Args: `{ backupDir: string, recoveryKey?: string | null, selectedItemIds: string[], selectedPackageIds: string[], includeRuntimes: boolean, allowOsMismatch: boolean, skipAdmin: boolean, allowStartupEntries?: boolean, allowScheduledTasks?: boolean, allowPortableServices?: boolean, allowedOsMismatchItemIds?: string[] }`
- Returns: `GuiDryRunReport`
```ts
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
```

### 12. `execute_restore`
- Args: `{ request: GuiRestoreRequest }`
- Emits: `reclaim://restore-progress`
- Returns: `GuiRestoreResponse`
```ts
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
  session_id?: string;
  package_report: PackageRestoreReport | null;
  elevated_applied: boolean;
  elevated_warnings: string[];
  skipped_admin_items: string[];
  pending_count_added: number;
}
```

### 13. `list_pending`
- Args: none
- Returns: `PendingEntry[]`

### 14. `rescan_pending`
- Args: none
- Returns: `PendingEntry[]`

### 15. `remap_pending`
- Args: `{ id: string, newPath: string }`
- Returns: `PendingEntry`
- Errors: `invalid_path` (empty path), `pending_not_found` (unknown entry `id`), `invalid_remap` (unsafe or invalid target path), `pending_error` (queue I/O error).

### 16. `apply_pending`
- Args: `{ ids: string[], backupDir?: string | null, recoveryKey?: string | null, allowOsMismatch?: boolean, skipAdmin?: boolean }`
- Returns: `PendingApplySummary`
```ts
export interface PendingApplySummary {
  applied_ids: string[];
  skipped_not_ready: number;
  failed: PendingApplyFailure[];
  remaining_count: number;
}
```

### 17. `list_rollbacks`
- Args: none
- Returns: `RollbackSession[]`

### 18. `undo_rollback`
- Args: `{ sessionId: string, moduleId?: string | null, phase?: number | null, skipAdmin: boolean }`
- Validation: Exactly one of `moduleId` or `phase` must be provided (`moduleId` XOR `phase`); passing neither or both returns `invalid_arguments`.
- Returns: `UndoReport`

### 19. `open_folder_in_explorer`
- Args: `{ path: string }`
- Returns: `void`
- Behavior: Rejects empty, relative, UNC (`\\server\share`), and device paths via `validate_absolute_target_path` before canonicalizing `path`, verifies it refers to an existing directory, strips Windows verbatim prefixes and re-validates the resolved local path, resolves `explorer.exe` via Win32 `GetSystemDirectoryW` (`reclaim_win::system32_dir().parent()`), and launches Explorer with `.current_dir(system32_dir())` and `NoDefaultCurrentDirectoryInExePath=1`.
