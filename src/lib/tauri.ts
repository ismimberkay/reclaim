import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { open as openDialog, save as saveDialog } from "@tauri-apps/plugin-dialog";
import type {
  BackupProgressEvent,
  CardPathValidation,
  GuiBackupInspection,
  GuiBackupRequest,
  GuiBackupResponse,
  GuiDryRunReport,
  GuiRestoreRequest,
  GuiRestoreResponse,
  LockingProcess,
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

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
  }
}

export const DEV_SIMULATION_FEATURE_ENABLED = import.meta.env.DEV;

const DEV_SIMULATION_STORAGE_KEY = "reclaim.devSimulation";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && typeof window.__TAURI_INTERNALS__ !== "undefined";
}

export function isDevSimulation(): boolean {
  if (!DEV_SIMULATION_FEATURE_ENABLED || typeof window === "undefined") {
    return false;
  }
  try {
    return window.localStorage.getItem(DEV_SIMULATION_STORAGE_KEY) === "1";
  } catch {
    return false;
  }
}

export function setDevSimulation(enabled: boolean): void {
  if (!DEV_SIMULATION_FEATURE_ENABLED || typeof window === "undefined") {
    return;
  }
  try {
    if (enabled) {
      window.localStorage.setItem(DEV_SIMULATION_STORAGE_KEY, "1");
    } else {
      window.localStorage.removeItem(DEV_SIMULATION_STORAGE_KEY);
    }
  } catch {
    return;
  }
}

function useMockBackend(): boolean {
  if (!DEV_SIMULATION_FEATURE_ENABLED) {
    return false;
  }
  return !isTauriRuntime() || isDevSimulation();
}

type MockBackendModule = typeof import("./mockBackend");
let cachedMockBackend: MockBackendModule | null = null;

async function getMockBackend(): Promise<MockBackendModule> {
  if (DEV_SIMULATION_FEATURE_ENABLED) {
    if (!cachedMockBackend) {
      cachedMockBackend = await import("./mockBackend");
    }
    return cachedMockBackend;
  }
  throw JSON.stringify({
    code: "runtime_unavailable",
    message: "Tauri desktop runtime is required.",
  });
}

export function resetMockState(): void {
  if (!DEV_SIMULATION_FEATURE_ENABLED) {
    return;
  }
  cachedMockBackend?.resetMockState();
}

function normalizeBackendPackageIds(ids: string[]): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const raw of ids) {
    const trimmed = raw.trim();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}

export async function pickFolderDialog(title: string): Promise<string | null> {
  if (!useMockBackend()) {
    const selected = await openDialog({
      directory: true,
      multiple: false,
      title,
    });
    return typeof selected === "string" ? selected : null;
  }
  return (await getMockBackend()).pickFolderDialog();
}

export async function saveRecoveryCardDialog(
  defaultPath: string,
  filterName = "Text File",
): Promise<string | null> {
  if (!useMockBackend()) {
    const selected = await saveDialog({
      defaultPath,
      filters: [{ name: filterName, extensions: ["txt"] }],
    });
    return typeof selected === "string" ? selected : null;
  }
  return (await getMockBackend()).saveRecoveryCardDialog();
}

export async function openFolderInExplorer(path: string): Promise<void> {
  if (!useMockBackend()) {
    return invoke<void>("open_folder_in_explorer", { path });
  }
  return (await getMockBackend()).openFolderInExplorer(path);
}

export async function checkForUpdates(): Promise<UpdateCheckResult> {
  if (!useMockBackend()) {
    return invoke<UpdateCheckResult>("check_for_updates");
  }
  return (await getMockBackend()).checkForUpdates();
}

export async function openReleaseUrl(url: string): Promise<void> {
  if (!useMockBackend()) {
    return invoke<void>("open_release_url", { url });
  }
  return (await getMockBackend()).openReleaseUrl(url);
}

export async function getSystemSummary(): Promise<SystemSummary> {
  if (!useMockBackend()) {
    return invoke<SystemSummary>("get_system_summary");
  }
  return (await getMockBackend()).getSystemSummary();
}

export async function scanEnvironment(args: {
  extraEnvRoots: string[];
  customFolders: string[];
  steamScreenshotCapMb: number;
}): Promise<ScanResult> {
  if (!useMockBackend()) {
    return invoke<ScanResult>("scan_environment", args);
  }
  return (await getMockBackend()).scanEnvironment(args);
}

export async function generateRecoveryKey(): Promise<RecoveryKeyGenerated> {
  if (!useMockBackend()) {
    return invoke<RecoveryKeyGenerated>("generate_recovery_key");
  }
  return (await getMockBackend()).generateRecoveryKey();
}

export async function validateRecoveryKeyCardPath(
  cardPath: string,
  backupDest: string,
): Promise<CardPathValidation> {
  if (!useMockBackend()) {
    return invoke<CardPathValidation>("validate_recovery_key_card_path", {
      cardPath,
      backupDest,
    });
  }
  return (await getMockBackend()).validateRecoveryKeyCardPath(cardPath, backupDest);
}

export async function saveRecoveryCard(args: {
  cardPath: string;
  backupDest: string;
  recoveryKey: string;
  allowSystemDisk: boolean;
}): Promise<{ saved_path: string }> {
  if (!useMockBackend()) {
    return invoke<{ saved_path: string }>("save_recovery_card", args);
  }
  return (await getMockBackend()).saveRecoveryCard(args);
}

export async function checkLockingProcesses(
  processNames: string[],
  samplePaths: string[],
): Promise<{ running: RunningProcess[]; locking: LockingProcess[] }> {
  if (!useMockBackend()) {
    return invoke<{ running: RunningProcess[]; locking: LockingProcess[] }>(
      "check_locking_processes",
      { processNames, samplePaths },
    );
  }
  return (await getMockBackend()).checkLockingProcesses(processNames, samplePaths);
}

export async function startBackup(request: GuiBackupRequest): Promise<GuiBackupResponse> {
  const normalizedRequest: GuiBackupRequest = {
    ...request,
    selected_package_ids: normalizeBackendPackageIds(request.selected_package_ids),
  };
  if (!useMockBackend()) {
    return invoke<GuiBackupResponse>("start_backup", { request: normalizedRequest });
  }
  return (await getMockBackend()).startBackup(normalizedRequest);
}

export async function cancelActiveOperation(): Promise<boolean> {
  if (!useMockBackend()) {
    return invoke<boolean>("cancel_active_operation");
  }
  return (await getMockBackend()).cancelActiveOperation();
}

export async function inspectBackup(
  backupDir: string,
  recoveryKey?: string | null,
): Promise<GuiBackupInspection> {
  if (!useMockBackend()) {
    return invoke<GuiBackupInspection>("inspect_backup", {
      backupDir,
      recoveryKey: recoveryKey ?? null,
    });
  }
  return (await getMockBackend()).inspectBackup(backupDir, recoveryKey);
}

export async function verifyBackup(
  backupDir: string,
  recoveryKey?: string | null,
): Promise<VerifyReport> {
  if (!useMockBackend()) {
    return invoke<VerifyReport>("verify_backup", {
      backupDir,
      recoveryKey: recoveryKey ?? null,
    });
  }
  return (await getMockBackend()).verifyBackup(backupDir, recoveryKey);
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
  const normalizedPackageIds = normalizeBackendPackageIds(args.selectedPackageIds);
  const allowStartupEntries = args.allowStartupEntries ?? false;
  const allowScheduledTasks = args.allowScheduledTasks ?? false;
  const allowPortableServices = args.allowPortableServices ?? false;
  const allowedOsMismatchItemIds = args.allowedOsMismatchItemIds ?? [];
  if (!useMockBackend()) {
    return invoke<GuiDryRunReport>("compute_restore_dry_run", {
      backupDir: args.backupDir,
      recoveryKey: args.recoveryKey ?? null,
      selectedItemIds: args.selectedItemIds,
      selectedPackageIds: normalizedPackageIds,
      includeRuntimes: args.includeRuntimes,
      allowOsMismatch: args.allowOsMismatch,
      skipAdmin: args.skipAdmin,
      allowStartupEntries,
      allowScheduledTasks,
      allowPortableServices,
      allowedOsMismatchItemIds,
    });
  }
  return (await getMockBackend()).computeRestoreDryRun({
    ...args,
    selectedPackageIds: normalizedPackageIds,
    allowStartupEntries,
    allowScheduledTasks,
    allowPortableServices,
    allowedOsMismatchItemIds,
  });
}

export async function executeRestore(request: GuiRestoreRequest): Promise<GuiRestoreResponse> {
  const normalizedRequest: GuiRestoreRequest = {
    ...request,
    selected_package_ids: normalizeBackendPackageIds(request.selected_package_ids),
  };
  if (!useMockBackend()) {
    return invoke<GuiRestoreResponse>("execute_restore", { request: normalizedRequest });
  }
  return (await getMockBackend()).executeRestore(normalizedRequest);
}

export async function listPending(): Promise<PendingEntry[]> {
  if (!useMockBackend()) {
    return invoke<PendingEntry[]>("list_pending");
  }
  return (await getMockBackend()).listPending();
}

export async function rescanPending(): Promise<PendingEntry[]> {
  if (!useMockBackend()) {
    return invoke<PendingEntry[]>("rescan_pending");
  }
  return (await getMockBackend()).rescanPending();
}

export async function remapPending(id: string, newPath: string): Promise<PendingEntry> {
  if (!useMockBackend()) {
    return invoke<PendingEntry>("remap_pending", { id, newPath });
  }
  return (await getMockBackend()).remapPending(id, newPath);
}

export async function applyPending(args: {
  ids: string[];
  backupDir?: string | null;
  recoveryKey?: string | null;
  allowOsMismatch?: boolean;
  skipAdmin?: boolean;
}): Promise<PendingApplySummary> {
  const allowOsMismatch = args.allowOsMismatch ?? false;
  const skipAdmin = args.skipAdmin ?? false;
  if (!useMockBackend()) {
    return invoke<PendingApplySummary>("apply_pending", {
      ids: args.ids,
      backupDir: args.backupDir ?? null,
      recoveryKey: args.recoveryKey ?? null,
      allowOsMismatch,
      skipAdmin,
    });
  }
  return (await getMockBackend()).applyPending({
    ids: args.ids,
    backupDir: args.backupDir ?? null,
    recoveryKey: args.recoveryKey ?? null,
    allowOsMismatch,
    skipAdmin,
  });
}

export async function listRollbacks(): Promise<RollbackSession[]> {
  if (!useMockBackend()) {
    return invoke<RollbackSession[]>("list_rollbacks");
  }
  return (await getMockBackend()).listRollbacks();
}

export async function undoRollback(args: {
  sessionId: string;
  moduleId?: string | null;
  phase?: number | null;
  skipAdmin: boolean;
}): Promise<UndoReport> {
  if (!useMockBackend()) {
    return invoke<UndoReport>("undo_rollback", {
      sessionId: args.sessionId,
      moduleId: args.moduleId ?? null,
      phase: args.phase ?? null,
      skipAdmin: args.skipAdmin,
    });
  }
  return (await getMockBackend()).undoRollback(args);
}

export async function listenScanProgress(
  handler: (payload: ScanProgressEvent) => void,
): Promise<UnlistenFn> {
  if (useMockBackend()) {
    if (cachedMockBackend) {
      return cachedMockBackend.subscribeMockScanProgress(handler);
    }
    let active = true;
    let unsub: (() => void) | null = null;
    try {
      const mock = await getMockBackend();
      if (active) {
        unsub = mock.subscribeMockScanProgress(handler);
      }
      return () => {
        active = false;
        unsub?.();
      };
    } catch {
      return () => {};
    }
  }
  return listen<ScanProgressEvent>("reclaim://scan-progress", (event) => {
    handler(event.payload);
  });
}

export async function listenBackupProgress(
  handler: (payload: BackupProgressEvent) => void,
): Promise<UnlistenFn> {
  if (useMockBackend()) {
    if (cachedMockBackend) {
      return cachedMockBackend.subscribeMockBackupProgress(handler);
    }
    let active = true;
    let unsub: (() => void) | null = null;
    try {
      const mock = await getMockBackend();
      if (active) {
        unsub = mock.subscribeMockBackupProgress(handler);
      }
      return () => {
        active = false;
        unsub?.();
      };
    } catch {
      return () => {};
    }
  }
  return listen<BackupProgressEvent>("reclaim://backup-progress", (event) => {
    handler(event.payload);
  });
}

export async function listenRestoreProgress(
  handler: (payload: RestoreProgressEvent) => void,
): Promise<UnlistenFn> {
  if (useMockBackend()) {
    if (cachedMockBackend) {
      return cachedMockBackend.subscribeMockRestoreProgress(handler);
    }
    let active = true;
    let unsub: (() => void) | null = null;
    try {
      const mock = await getMockBackend();
      if (active) {
        unsub = mock.subscribeMockRestoreProgress(handler);
      }
      return () => {
        active = false;
        unsub?.();
      };
    } catch {
      return () => {};
    }
  }
  return listen<RestoreProgressEvent>("reclaim://restore-progress", (event) => {
    handler(event.payload);
  });
}
