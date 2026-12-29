import type {
  BackupProgressEvent,
  CardPathValidation,
  DryRunItem,
  GuiBackupInspection,
  GuiBackupRequest,
  GuiBackupResponse,
  GuiDryRunReport,
  GuiRestoreRequest,
  GuiRestoreResponse,
  LockingProcess,
  PendingApplyFailure,
  PendingApplySummary,
  PendingEntry,
  RecoveryKeyGenerated,
  RestoreProgressEvent,
  RollbackSession,
  RunningProcess,
  ScanProgressEvent,
  ScanResult,
  SystemSummary,
  UndoReport,
  UpdateCheckResult,
  VerifyReport,
} from "../types/reclaim";
import {
  doesRollbackModuleRequireAdmin,
  formatLocalBackupStamp,
  isItemOsMismatch,
  isValidRecoveryKey,
  normalizePathForMatch,
  normalizeRecoveryKey,
} from "./format";
import {
  createMockManifest,
  MOCK_CURRENT_OS,
  MOCK_ENCRYPTED_BACKUP_PATH,
  MOCK_PENDING_ENTRIES,
  MOCK_RECOVERY_KEY_FORMATTED,
  MOCK_RECOVERY_KEY_LAST_FOUR,
  MOCK_ROLLBACK_SESSIONS,
  MOCK_SCAN_RESULT,
  MOCK_SYSTEM_SUMMARY,
} from "./mockData";

export const MOCK_DEMO_RECOVERY_KEY = MOCK_RECOVERY_KEY_FORMATTED;

let mockPendingState: PendingEntry[] = MOCK_PENDING_ENTRIES.map((entry) => ({ ...entry }));
let mockRollbackState: RollbackSession[] = MOCK_ROLLBACK_SESSIONS.map((session) => ({
  ...session,
  modules: session.modules.map((mod) => ({ ...mod, operations: [...mod.operations] })),
}));
let mockConflictingResolved = false;
let mockActiveOpRunning = false;
let mockCancelRequested = false;

const scanProgressListeners = new Set<(payload: ScanProgressEvent) => void>();
const backupProgressListeners = new Set<(payload: BackupProgressEvent) => void>();
const restoreProgressListeners = new Set<(payload: RestoreProgressEvent) => void>();

export function subscribeMockScanProgress(
  handler: (payload: ScanProgressEvent) => void,
): () => void {
  scanProgressListeners.add(handler);
  return () => {
    scanProgressListeners.delete(handler);
  };
}

export function subscribeMockBackupProgress(
  handler: (payload: BackupProgressEvent) => void,
): () => void {
  backupProgressListeners.add(handler);
  return () => {
    backupProgressListeners.delete(handler);
  };
}

export function subscribeMockRestoreProgress(
  handler: (payload: RestoreProgressEvent) => void,
): () => void {
  restoreProgressListeners.add(handler);
  return () => {
    restoreProgressListeners.delete(handler);
  };
}

function emitScanProgress(payload: ScanProgressEvent): void {
  for (const listener of scanProgressListeners) {
    listener(payload);
  }
}

function emitBackupProgress(payload: BackupProgressEvent): void {
  for (const listener of backupProgressListeners) {
    listener(payload);
  }
}

function emitRestoreProgress(payload: RestoreProgressEvent): void {
  for (const listener of restoreProgressListeners) {
    listener(payload);
  }
}

function isSimulatedTimingEnabled(): boolean {
  return import.meta.env.MODE !== "test";
}

function waitSimulatedStep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    globalThis.setTimeout(resolve, ms);
  });
}

function throwIfMockCancelled(): void {
  if (mockCancelRequested) {
    throw JSON.stringify({
      code: "cancelled",
      message: "Operation cancelled.",
    });
  }
}

function isMockBackupEncrypted(backupDir: string): boolean {
  const normalizedDir = normalizePathForMatch(backupDir);
  const detected = MOCK_SYSTEM_SUMMARY.detected_backups.find(
    (entry) => normalizePathForMatch(entry.path) === normalizedDir,
  );
  if (detected) {
    return detected.encrypted;
  }
  return (
    normalizedDir === normalizePathForMatch(MOCK_ENCRYPTED_BACKUP_PATH) ||
    normalizedDir.includes("2026-12-19_2215") ||
    normalizedDir.includes("enc")
  );
}

function validateMockBackupKey(
  isEncrypted: boolean,
  recoveryKey?: string | null,
  allowLockedReturn = false,
): "locked" | "ok" {
  const rawKey = recoveryKey?.trim() ?? "";
  if (!isEncrypted) {
    if (rawKey.length > 0) {
      throw JSON.stringify({
        code: "encryption_downgrade",
        message: "Recovery key was provided for a backup reporting encrypted=false.",
      });
    }
    return "ok";
  }

  if (!rawKey) {
    if (allowLockedReturn) {
      return "locked";
    }
    throw JSON.stringify({
      code: "key_required",
      message: "Recovery key is required to unlock this encrypted backup.",
    });
  }

  const expectedNorm = normalizeRecoveryKey(MOCK_RECOVERY_KEY_FORMATTED);
  const providedNorm = normalizeRecoveryKey(rawKey);
  if (!isValidRecoveryKey(rawKey) || providedNorm !== expectedNorm) {
    throw JSON.stringify({
      code: "invalid_recovery_key",
      message: "Recovery key verification failed. Provide the full 54-character key.",
    });
  }

  return "ok";
}

export function resetMockState(): void {
  mockPendingState = MOCK_PENDING_ENTRIES.map((entry) => ({ ...entry }));
  mockRollbackState = MOCK_ROLLBACK_SESSIONS.map((session) => ({
    ...session,
    modules: session.modules.map((mod) => ({ ...mod, operations: [...mod.operations] })),
  }));
  mockConflictingResolved = false;
  mockActiveOpRunning = false;
  mockCancelRequested = false;
}

export async function pickFolderDialog(): Promise<string | null> {
  return MOCK_ENCRYPTED_BACKUP_PATH;
}

export async function saveRecoveryCardDialog(): Promise<string | null> {
  return "F:\\Reclaim_Recovery_Key.txt";
}

export async function openFolderInExplorer(_path: string): Promise<void> {}

export async function getSystemSummary(): Promise<SystemSummary> {
  return {
    ...MOCK_SYSTEM_SUMMARY,
    pending_count: mockPendingState.length,
    rollback_count: mockRollbackState.length,
  };
}

export async function scanEnvironment(args: {
  extraEnvRoots: string[];
  customFolders: string[];
  steamScreenshotCapMb: number;
}): Promise<ScanResult> {
  if (isSimulatedTimingEnabled()) {
    const steps: ScanProgressEvent[] = [
      { stage: "starting", percent: 15, message: "Scanning drives and OS configuration…" },
      { stage: "scanning", percent: 48, message: "Discovering apps, toolchains, and browsers…" },
      { stage: "scanning", percent: 82, message: "Indexing game saves, configs, and dev tools…" },
      { stage: "complete", percent: 100, message: "Environment scan complete" },
    ];
    for (const step of steps) {
      emitScanProgress(step);
      await waitSimulatedStep(230);
    }
  }
  const extraItems = args.customFolders.map((folder, index) => ({
    id: `custom_folder_${index}`,
    name: folder.split(/[\\/]/).pop() || folder,
    category: "personal_cloud" as const,
    source_paths: [folder],
    restore_target: folder,
    size_bytes: 12_582_912,
    file_count: 24,
    os_compat: "common" as const,
    sensitivity: "normal" as const,
    requires_admin: false,
    selected_by_default: true,
    process_names: [],
    registry_keys: [],
    notes: "Custom folder added by user",
    restore_phase: 6,
  }));
  return {
    ...MOCK_SCAN_RESULT,
    items: [...MOCK_SCAN_RESULT.items, ...extraItems],
  };
}

export async function generateRecoveryKey(): Promise<RecoveryKeyGenerated> {
  return {
    formatted: MOCK_RECOVERY_KEY_FORMATTED,
    last_four: MOCK_RECOVERY_KEY_LAST_FOUR,
  };
}

export async function validateRecoveryKeyCardPath(
  cardPath: string,
  backupDest: string,
): Promise<CardPathValidation> {
  const normalizedCard = cardPath.trim().toUpperCase();
  const normalizedDest = backupDest.trim().toUpperCase();
  if (!normalizedCard) {
    return { safe: false, reason: "empty_path" };
  }
  if (normalizedCard.startsWith("C:\\") || normalizedCard === "C:") {
    return { safe: false, reason: "system_drive" };
  }
  if (normalizedCard.startsWith("D:\\") || normalizedCard === "D:") {
    return { safe: false, reason: "same_physical_disk_as_system" };
  }
  if (normalizedDest && normalizedCard.startsWith(normalizedDest)) {
    return { safe: false, reason: "inside_backup_destination" };
  }
  return { safe: true, reason: null };
}

export async function saveRecoveryCard(args: {
  cardPath: string;
  backupDest: string;
  recoveryKey: string;
  allowSystemDisk: boolean;
}): Promise<{ saved_path: string }> {
  return { saved_path: args.cardPath };
}

export async function checkLockingProcesses(
  processNames: string[],
  _samplePaths: string[] = [],
): Promise<{ running: RunningProcess[]; locking: LockingProcess[] }> {
  if (mockConflictingResolved) {
    return { running: [], locking: [] };
  }
  const matched = processNames.filter((name) => name.toLowerCase() === "brave.exe");
  if (matched.length > 0) {
    mockConflictingResolved = true;
    return {
      running: [{ pid: 8412, name: "brave.exe" }],
      locking: [{ pid: 8412, app_name: "Brave Browser", service_short_name: null }],
    };
  }
  return { running: [], locking: [] };
}

export async function startBackup(request: GuiBackupRequest): Promise<GuiBackupResponse> {
  if (mockActiveOpRunning) {
    throw JSON.stringify({
      code: "operation_already_running",
      message: "Another backup or restore operation is already in progress.",
    });
  }
  if (!request.destination_root.trim()) {
    throw JSON.stringify({
      code: "invalid_destination",
      message: "Backup destination drive is required.",
    });
  }
  if (request.encrypt) {
    const trimmedKey = request.recovery_key?.trim() ?? "";
    if (!trimmedKey) {
      throw JSON.stringify({
        code: "key_required",
        message: "Recovery key must be provided when encryption is enabled.",
      });
    }
    if (!isValidRecoveryKey(trimmedKey)) {
      throw JSON.stringify({
        code: "invalid_recovery_key",
        message: "Recovery key checksum or format is invalid.",
      });
    }
  }
  const selectedItems = MOCK_SCAN_RESULT.items.filter((item) =>
    request.selected_item_ids.includes(item.id),
  );
  const totalBytes = selectedItems.reduce((sum, item) => sum + item.size_bytes, 0);
  const totalFiles = selectedItems.reduce((sum, item) => sum + item.file_count, 0);
  const cleanDest = request.destination_root.replace(/[\\/]+$/, "");
  const stamp = formatLocalBackupStamp();
  const backupDir = `${cleanDest}\\ReclaimBackup_${stamp}`;

  if (isSimulatedTimingEnabled()) {
    mockActiveOpRunning = true;
    mockCancelRequested = false;
    try {
      const sampleA = selectedItems[0];
      const sampleB = selectedItems[Math.floor(selectedItems.length / 2)] ?? sampleA;
      const sampleC = selectedItems[selectedItems.length - 1] ?? sampleA;
      const safeTotalFiles = Math.max(totalFiles, 1);
      const safeTotalBytes = Math.max(totalBytes, 1);

      const ticks: BackupProgressEvent[] = [
        {
          stage: "preparing",
          current_item: "Preparing vault manifest",
          current_path: `${backupDir}\\manifest.json`,
          files_processed: 0,
          total_files_estimated: safeTotalFiles,
          bytes_processed: 0,
          total_bytes_estimated: safeTotalBytes,
        },
        {
          stage: "copying",
          current_item: sampleA?.name ?? "User configuration",
          current_path: sampleA?.source_paths[0] ?? "C:\\Users\\alex\\AppData\\Roaming",
          files_processed: Math.round(safeTotalFiles * 0.3),
          total_files_estimated: safeTotalFiles,
          bytes_processed: Math.round(safeTotalBytes * 0.3),
          total_bytes_estimated: safeTotalBytes,
        },
        {
          stage: "copying",
          current_item: sampleB?.name ?? "Application profiles",
          current_path: sampleB?.source_paths[0] ?? "C:\\Users\\alex\\AppData\\Local",
          files_processed: Math.round(safeTotalFiles * 0.68),
          total_files_estimated: safeTotalFiles,
          bytes_processed: Math.round(safeTotalBytes * 0.68),
          total_bytes_estimated: safeTotalBytes,
        },
        {
          stage: "copying",
          current_item: sampleC?.name ?? "Workspace data",
          current_path: sampleC?.source_paths[0] ?? "C:\\Users\\alex\\Documents",
          files_processed: safeTotalFiles,
          total_files_estimated: safeTotalFiles,
          bytes_processed: safeTotalBytes,
          total_bytes_estimated: safeTotalBytes,
        },
      ];

      if (request.verify) {
        ticks.push({
          stage: "verifying",
          current_item: "SHA-256 verification",
          current_path: `${backupDir}\\checksums.sha256`,
          files_processed: safeTotalFiles,
          total_files_estimated: safeTotalFiles,
          bytes_processed: safeTotalBytes,
          total_bytes_estimated: safeTotalBytes,
        });
      }

      ticks.push({
        stage: "complete",
        current_item: "Backup complete",
        current_path: backupDir,
        files_processed: safeTotalFiles,
        total_files_estimated: safeTotalFiles,
        bytes_processed: safeTotalBytes,
        total_bytes_estimated: safeTotalBytes,
      });

      for (const tick of ticks) {
        throwIfMockCancelled();
        emitBackupProgress(tick);
        await waitSimulatedStep(210);
        throwIfMockCancelled();
      }
    } finally {
      mockActiveOpRunning = false;
      mockCancelRequested = false;
    }
  }

  return {
    backup_dir: backupDir,
    backup_id: `bkp_${stamp.replace(/-/g, "")}`,
    encrypted: Boolean(request.encrypt),
    total_files: totalFiles,
    total_bytes: totalBytes,
    skipped_files: [],
    key_last_four: request.encrypt && request.recovery_key
      ? normalizeRecoveryKey(request.recovery_key).slice(-4)
      : null,
    verify_report: request.verify
      ? {
          ok: true,
          total_files: totalFiles,
          verified_files: totalFiles,
          failures: [],
        }
      : null,
  };
}

export async function cancelActiveOperation(): Promise<boolean> {
  if (!isSimulatedTimingEnabled()) {
    return true;
  }
  if (!mockActiveOpRunning) {
    return false;
  }
  mockCancelRequested = true;
  return true;
}

export async function inspectBackup(
  backupDir: string,
  recoveryKey?: string | null,
): Promise<GuiBackupInspection> {
  if (!backupDir.trim()) {
    throw JSON.stringify({ code: "invalid_path", message: "Backup folder path is required." });
  }
  const isEncrypted = isMockBackupEncrypted(backupDir);
  const keyState = validateMockBackupKey(isEncrypted, recoveryKey, true);

  if (keyState === "locked") {
    return {
      backup_dir: backupDir,
      locked: true,
      header: {
        format_version: 1,
        encrypted: true,
        kdf: "HKDF-SHA256",
        cipher: "AES-256-GCM",
        created_at: new Date(Date.now() - 3 * 60 * 60 * 1000).toISOString(),
        source_os_summary: "Windows 10 Pro 22H2 (19045)",
      },
      manifest: null,
      current_os: MOCK_CURRENT_OS,
      cross_os: true,
      compatible_count: 0,
      mismatched_items: [],
    };
  }

  const manifest = createMockManifest(isEncrypted);
  const mismatched = manifest.entries
    .filter((entry) => isItemOsMismatch(entry.os_compat, MOCK_CURRENT_OS.build_number))
    .map((entry) => ({
      item_id: entry.item_id,
      item_name: entry.item_name,
      os_compat: entry.os_compat,
      category: entry.category,
      restore_phase: entry.restore_phase,
    }));
  const hasPortableServices = manifest.entries.some(
    (entry) =>
      entry.item_id === "win_goodbyedpi" || entry.item_id.startsWith("portable_service_"),
  );

  return {
    backup_dir: backupDir,
    locked: false,
    header: {
      format_version: 1,
      encrypted: isEncrypted,
      kdf: isEncrypted ? "HKDF-SHA256" : undefined,
      cipher: isEncrypted ? "AES-256-GCM" : undefined,
      created_at: manifest.created_at,
      source_os_summary: `${manifest.source_os.product_name} ${manifest.source_os.display_version} (${manifest.source_os.build_number})`,
    },
    manifest,
    current_os: MOCK_CURRENT_OS,
    cross_os: (manifest.source_os.build_number < 22000) !== (MOCK_CURRENT_OS.build_number < 22000),
    compatible_count: manifest.entries.length - mismatched.length,
    mismatched_items: mismatched,
    has_startup_entries: true,
    has_scheduled_tasks: true,
    has_portable_services: hasPortableServices,
    startup_entry_previews: [
      {
        name: "Windhawk",
        command: '"C:\\Program Files\\Windhawk\\windhawk.exe" -tray-only',
        scope: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
      },
    ],
    scheduled_task_previews: [
      {
        task_path: "\\ReclaimUserTasks\\ObsSceneSync",
        command: "C:\\Tools\\sync-scenes.exe",
        arguments: "--silent --profile main",
      },
    ],
    portable_service_previews: hasPortableServices
      ? [
          {
            service_name: "GoodbyeDPI",
            display_name: "GoodbyeDPI Service",
            binary_path: "C:\\Tools\\goodbyedpi\\x86_64\\goodbyedpi.exe -9 --dns-addr 77.88.8.8",
            start_type: "Auto",
          },
        ]
      : [],
  };
}

export async function verifyBackup(
  backupDir: string,
  recoveryKey?: string | null,
): Promise<VerifyReport> {
  if (!backupDir.trim()) {
    throw JSON.stringify({ code: "invalid_path", message: "Backup folder path is required." });
  }
  const isEncrypted = isMockBackupEncrypted(backupDir);
  validateMockBackupKey(isEncrypted, recoveryKey, false);

  if (backupDir.toLowerCase().includes("corrupt")) {
    return {
      ok: false,
      total_files: 614,
      verified_files: 612,
      failures: [
        {
          path: "payload/recipe_obs/basic/scenes/Main.json",
          kind: "hash_mismatch",
          expected_hash: "9f86d081884c7d659a2feaa0c55ad015",
          actual_hash: "1b4f0e9851971998e732078544c96b36",
          message: "SHA-256 digest mismatch",
        },
        {
          path: "payload/steam_userdata/autoexec.cfg",
          kind: "missing",
          expected_hash: "60303ae22b998861bce3b28f33eec1be",
          actual_hash: null,
          message: "File missing from archive",
        },
      ],
    };
  }
  return {
    ok: true,
    total_files: 1384,
    verified_files: 1384,
    failures: [],
  };
}

export async function computeRestoreDryRun(args: {
  backupDir: string;
  recoveryKey?: string | null;
  selectedItemIds: string[];
  selectedPackageIds: string[];
  includeRuntimes: boolean;
  allowOsMismatch: boolean;
  skipAdmin: boolean;
  allowStartupEntries?: boolean;
  allowScheduledTasks?: boolean;
  allowPortableServices?: boolean;
  allowedOsMismatchItemIds?: string[];
}): Promise<GuiDryRunReport> {
  if (!args.backupDir.trim()) {
    throw JSON.stringify({ code: "invalid_path", message: "Backup folder path is required." });
  }
  const isEncrypted = isMockBackupEncrypted(args.backupDir);
  validateMockBackupKey(isEncrypted, args.recoveryKey, false);

  const manifest = createMockManifest(isEncrypted);
  const allowedMismatchSet = new Set(args.allowedOsMismatchItemIds ?? []);
  const selectedEntries = manifest.entries.filter((entry) =>
    args.selectedItemIds.includes(entry.item_id),
  );
  const items: DryRunItem[] = selectedEntries.map((entry) => {
    const mismatch = isItemOsMismatch(entry.os_compat, MOCK_CURRENT_OS.build_number);
    const mismatchAllowed = args.allowOsMismatch || allowedMismatchSet.has(entry.item_id);
    if (mismatch && !mismatchAllowed) {
      return {
        entry_id: entry.id,
        item_id: entry.item_id,
        item_name: entry.item_name,
        category: entry.category,
        restore_phase: entry.restore_phase,
        resolved_target: entry.restore_target,
        action: "skip_os_mismatch",
        requires_admin: entry.requires_admin,
        os_compat: entry.os_compat,
        size_bytes: entry.size_bytes,
        reason: "Windows 10 only item skipped on Windows 11",
      };
    }
    if (entry.requires_admin && args.skipAdmin) {
      return {
        entry_id: entry.id,
        item_id: entry.item_id,
        item_name: entry.item_name,
        category: entry.category,
        restore_phase: entry.restore_phase,
        resolved_target: entry.restore_target,
        action: "skip_admin_required",
        requires_admin: true,
        os_compat: entry.os_compat,
        size_bytes: entry.size_bytes,
        reason: "Skipped because Administrator items are skipped",
      };
    }
    if (entry.item_id === "steam_userdata") {
      return {
        entry_id: entry.id,
        item_id: entry.item_id,
        item_name: entry.item_name,
        category: entry.category,
        restore_phase: entry.restore_phase,
        resolved_target: entry.restore_target,
        action: "pending",
        requires_admin: false,
        os_compat: entry.os_compat,
        size_bytes: entry.size_bytes,
        reason: "CS2 not yet installed — queued in Pending Restores",
      };
    }
    const isOverwrite = entry.item_id === "recipe_obs" || entry.item_id === "recipe_windhawk";
    return {
      entry_id: entry.id,
      item_id: entry.item_id,
      item_name: entry.item_name,
      category: entry.category,
      restore_phase: entry.restore_phase,
      resolved_target: entry.restore_target,
      action: isOverwrite ? "overwrite" : "create",
      requires_admin: entry.requires_admin,
      os_compat: entry.os_compat,
      size_bytes: entry.size_bytes,
      reason: null,
    };
  });

  const selectedPkgSet = new Set(args.selectedPackageIds);
  const selectedPackages = manifest.packages.filter(
    (pkg) => selectedPkgSet.has(`${pkg.source}:${pkg.id}`) || selectedPkgSet.has(pkg.id),
  );
  const adminItems = items
    .filter((item) => item.requires_admin && item.action !== "skip_admin_required")
    .map((item) => item.item_name);

  return {
    report: {
      items,
      create_count: items.filter((i) => i.action === "create").length,
      overwrite_count: items.filter((i) => i.action === "overwrite").length,
      pending_count: items.filter((i) => i.action === "pending").length,
      os_mismatch_count: items.filter((i) => i.action === "skip_os_mismatch").length,
      admin_required_count: adminItems.length,
      total_bytes: items.reduce((sum, i) => sum + i.size_bytes, 0),
      conflicting_processes:
        !mockConflictingResolved && args.selectedItemIds.includes("browser_brave")
          ? ["brave.exe"]
          : [],
    },
    selected_package_count: selectedPackages.length,
    admin_package_count: selectedPackages.filter((pkg) => pkg.requires_admin).length,
    include_runtimes: args.includeRuntimes,
    requires_elevation:
      !args.skipAdmin &&
      (adminItems.length > 0 ||
        selectedPackages.some((p) => p.requires_admin) ||
        args.includeRuntimes ||
        Boolean(args.allowPortableServices)),
    admin_items: adminItems,
    current_os: MOCK_CURRENT_OS,
    source_os: manifest.source_os,
    cross_os: true,
  };
}

export async function executeRestore(request: GuiRestoreRequest): Promise<GuiRestoreResponse> {
  if (mockActiveOpRunning) {
    throw JSON.stringify({
      code: "operation_already_running",
      message: "Another backup or restore operation is already in progress.",
    });
  }
  if (!request.backup_dir.trim()) {
    throw JSON.stringify({ code: "invalid_path", message: "Backup folder path is required." });
  }
  const isEncrypted = isMockBackupEncrypted(request.backup_dir);
  validateMockBackupKey(isEncrypted, request.recovery_key, false);

  const manifest = createMockManifest(isEncrypted);
  const allowedMismatchSet = new Set(request.allowed_os_mismatch_item_ids ?? []);
  const skippedMismatchCount = manifest.entries.filter((entry) => {
    if (!request.selected_item_ids.includes(entry.item_id)) {
      return false;
    }
    if (!isItemOsMismatch(entry.os_compat, MOCK_CURRENT_OS.build_number)) {
      return false;
    }
    return !(request.allow_os_mismatch || allowedMismatchSet.has(entry.item_id));
  }).length;
  if (isSimulatedTimingEnabled()) {
    mockActiveOpRunning = true;
    mockCancelRequested = false;
    try {
      const totalFiles = 82;
      const ticks: RestoreProgressEvent[] = [
        {
          stage: "preparing",
          phase: 1,
          current_item: "Preparing rollback journal",
          current_target: "C:\\Tools\\goodbyedpi",
          files_processed: 4,
          total_files: totalFiles,
          bytes_processed: 28_500_000,
        },
        {
          stage: "packages",
          phase: 2,
          current_item:
            request.selected_package_ids.length > 0
              ? `Installing ${request.selected_package_ids.length} packages`
              : "Checking runtime packages",
          current_target: "winget / Scoop",
          files_processed: 24,
          total_files: totalFiles,
          bytes_processed: 112_000_000,
        },
        {
          stage: "restoring",
          phase: 3,
          current_item: "OBS Studio & Windhawk profiles",
          current_target: "C:\\Users\\alex\\AppData\\Roaming\\obs-studio",
          files_processed: 52,
          total_files: totalFiles,
          bytes_processed: 224_600_000,
        },
        {
          stage: "settings",
          phase: 4,
          current_item: "Game saves & Windows Terminal",
          current_target: "C:\\Users\\alex\\Documents\\My Games",
          files_processed: 72,
          total_files: totalFiles,
          bytes_processed: 308_400_000,
        },
        {
          stage: "complete",
          phase: 5,
          current_item: "Browser profiles & final checks",
          current_target: "C:\\Users\\alex\\AppData\\Local\\BraveSoftware",
          files_processed: totalFiles,
          total_files: totalFiles,
          bytes_processed: 342_884_352,
        },
      ];

      for (const tick of ticks) {
        throwIfMockCancelled();
        emitRestoreProgress(tick);
        await waitSimulatedStep(220);
        throwIfMockCancelled();
      }
    } finally {
      mockActiveOpRunning = false;
      mockCancelRequested = false;
    }
  }

  return {
    result: {
      session_id: `sess_${formatLocalBackupStamp().replace(/-/g, "")}`,
      created_files: 68,
      overwritten_files: 14,
      enqueued_pending: request.selected_item_ids.includes("steam_userdata") ? 1 : 0,
      skipped_os_mismatch: skippedMismatchCount,
      skipped_admin: request.skip_admin ? 3 : 0,
      bytes_restored: 342_884_352,
    },
    package_report: request.selected_package_ids.length > 0
      ? {
          installed: request.selected_package_ids,
          failed: [],
          skipped: [],
        }
      : null,
    elevated_applied: !request.skip_admin,
    elevated_warnings: [],
    skipped_admin_items: request.skip_admin ? ["GoodbyeDPI Portable Service", "Windhawk Mods"] : [],
    pending_count_added: request.selected_item_ids.includes("steam_userdata") ? 1 : 0,
  };
}

export async function listPending(): Promise<PendingEntry[]> {
  return mockPendingState.map((entry) => ({ ...entry }));
}

export async function rescanPending(): Promise<PendingEntry[]> {
  return mockPendingState.map((entry) => ({ ...entry }));
}

export async function remapPending(id: string, newPath: string): Promise<PendingEntry> {
  const idx = mockPendingState.findIndex((entry) => entry.id === id);
  if (idx === -1) {
    throw JSON.stringify({ code: "not_found", message: "Pending item not found." });
  }
  const updated: PendingEntry = {
    ...mockPendingState[idx],
    remapped_target: newPath,
    resolved_target: newPath,
    ready: Boolean(newPath.trim()),
    reason: "Manually remapped by user",
  };
  mockPendingState[idx] = updated;
  return updated;
}

export async function applyPending(args: {
  ids: string[];
  backupDir?: string | null;
  recoveryKey?: string | null;
  allowOsMismatch?: boolean;
  skipAdmin?: boolean;
}): Promise<PendingApplySummary> {
  const rawKey = args.recoveryKey?.trim() ?? "";
  if (rawKey && !isValidRecoveryKey(rawKey)) {
    throw JSON.stringify({
      code: "invalid_recovery_key",
      message: "Recovery key verification failed. Provide the full 54-character key.",
    });
  }

  const appliedIds: string[] = [];
  const failed: PendingApplyFailure[] = [];
  let skippedNotReady = 0;

  const readyByDir = new Map<string, PendingEntry[]>();
  for (const entry of mockPendingState) {
    if (!args.ids.includes(entry.id)) {
      continue;
    }
    if (!entry.ready) {
      skippedNotReady += 1;
      continue;
    }
    const effectiveDir = args.backupDir?.trim() || entry.backup_dir;
    const list = readyByDir.get(effectiveDir) ?? [];
    list.push(entry);
    readyByDir.set(effectiveDir, list);
  }

  const expectedNorm = normalizeRecoveryKey(MOCK_RECOVERY_KEY_FORMATTED);
  const providedNorm = rawKey ? normalizeRecoveryKey(rawKey) : "";

  for (const [effectiveDir, group] of readyByDir.entries()) {
    const isEncrypted = isMockBackupEncrypted(effectiveDir);
    if (isEncrypted) {
      if (!providedNorm) {
        for (const entry of group) {
          failed.push({
            pending_id: entry.id,
            item_id: entry.item_id,
            message: JSON.stringify({
              code: "key_required",
              message: "Recovery key is required to unlock this encrypted backup.",
            }),
          });
        }
        continue;
      }
      if (providedNorm !== expectedNorm) {
        for (const entry of group) {
          failed.push({
            pending_id: entry.id,
            item_id: entry.item_id,
            message: JSON.stringify({
              code: "invalid_recovery_key",
              message: "Recovery key verification failed. Provide the full 54-character key.",
            }),
          });
        }
        continue;
      }
    } else {
      const anyExpectedEncrypted = group.some((entry) => entry.encrypted === true);
      const allExplicitlyPlaintext = group.every((entry) => entry.encrypted === false);
      if (anyExpectedEncrypted) {
        for (const entry of group) {
          failed.push({
            pending_id: entry.id,
            item_id: entry.item_id,
            message: JSON.stringify({
              code: "encryption_downgrade",
              message:
                "Pending entry expects an encrypted backup, but the backup reports encrypted=false.",
            }),
          });
        }
        continue;
      }
      if (!allExplicitlyPlaintext && providedNorm) {
        for (const entry of group) {
          failed.push({
            pending_id: entry.id,
            item_id: entry.item_id,
            message: JSON.stringify({
              code: "encryption_downgrade",
              message: "Recovery key was provided for a backup reporting encrypted=false.",
            }),
          });
        }
        continue;
      }
    }

    for (const entry of group) {
      appliedIds.push(entry.id);
    }
  }

  const appliedSet = new Set(appliedIds);
  mockPendingState = mockPendingState.filter((entry) => !appliedSet.has(entry.id));

  return {
    applied_ids: appliedIds,
    skipped_not_ready: skippedNotReady,
    failed,
    remaining_count: mockPendingState.length,
  };
}

export async function listRollbacks(): Promise<RollbackSession[]> {
  return mockRollbackState.map((session) => ({
    ...session,
    modules: session.modules.map((mod) => ({ ...mod, operations: [...mod.operations] })),
  }));
}

export async function undoRollback(args: {
  sessionId: string;
  moduleId?: string | null;
  phase?: number | null;
  skipAdmin: boolean;
}): Promise<UndoReport> {
  const undoneModules: string[] = [];
  mockRollbackState = mockRollbackState.map((session) => {
    if (session.session_id !== args.sessionId) {
      return session;
    }
    return {
      ...session,
      modules: session.modules.map((mod) => {
        const matchesModule = args.moduleId != null && mod.module_id === args.moduleId;
        const matchesPhase = args.phase != null && mod.phase === args.phase;
        if (
          (matchesModule || matchesPhase) &&
          !mod.undone &&
          mod.phase !== 2 &&
          !(args.skipAdmin && doesRollbackModuleRequireAdmin(mod))
        ) {
          undoneModules.push(mod.module_id);
          return { ...mod, undone: true };
        }
        return mod;
      }),
    };
  });
  return {
    session_id: args.sessionId,
    undone_modules: undoneModules,
    skipped_phase2_modules: [],
    restored_files: [],
    deleted_files: [],
    deleted_dirs: [],
    pending_system_ops: [],
    errors: [],
  };
}

export async function checkForUpdates(): Promise<UpdateCheckResult> {
  return {
    status: "up_to_date",
    currentVersion: "1.0.0",
    latestVersion: "1.0.0",
    releaseUrl: "https://github.com/ismimberkay/reclaim/releases/tag/v1.0.0",
    publishedAt: null,
    message: "You are running the latest version.",
  };
}

export async function openReleaseUrl(_url: string): Promise<void> {
  return;
}
