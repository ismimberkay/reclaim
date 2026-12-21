import {
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ChangeEvent,
  type ReactNode,
} from "react";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  CheckCircle2,
  ChevronRight,
  Cpu,
  FileText,
  FolderOpen,
  Gamepad2,
  Globe,
  KeyRound,
  Layers,
  Loader2,
  Lock,
  Package,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Unlock,
  type LucideIcon,
} from "lucide-react";
import type {
  DetectedBackupSummary,
  DriveInfo,
  DryRunItem,
  GuiBackupInspection,
  GuiDryRunReport,
  GuiRestoreResponse,
  HardwareSummary,
  IpcError,
  ManifestEntry,
  OsInfo,
  RestoreProgressEvent,
} from "../types/reclaim";
import {
  formatBytes,
  formatSoftPathToken,
  isItemOsMismatch,
  MAX_RECOVERY_KEY_FILE_BYTES,
  normalizePathForMatch,
  normalizeRecoveryKey,
  parseIpcError,
  RESTORE_PHASES,
} from "../lib/format";
import {
  cancelActiveOperation,
  checkLockingProcesses,
  computeRestoreDryRun,
  executeRestore,
  getSystemSummary,
  inspectBackup,
  listenRestoreProgress,
  openFolderInExplorer,
  pickFolderDialog,
} from "../lib/tauri";
import { TriStateCheckbox } from "../components/TriStateCheckbox";
import { MiddleEllipsisPath } from "../components/MiddleEllipsisPath";
import { Modal } from "../components/Modal";
import { AppPickerDrawer } from "../components/AppPickerDrawer";
import { HardwareReportDrawer } from "../components/HardwareReportDrawer";
import { extractRecoveryKeyFromText } from "../components/RecoveryKeyCeremony";

export interface RestoreWizardProps {
  initialBackupDir?: string;
  detectedBackups: DetectedBackupSummary[];
  currentHardwareSummary: HardwareSummary | null;
  drives?: DriveInfo[];
  onRefreshDrives?: () => void;
  refreshingDrives?: boolean;
  onExit: () => void;
  onOpenVerify: (backupDir: string) => void;
  onOpenPending: () => void;
  onOpenRollback: () => void;
  onRestoreFinished: () => void;
  onBusyChange?: (busy: boolean) => void;
  topControls?: ReactNode;
}

const PHASE_ICONS: Record<number, LucideIcon> = {
  1: Layers,
  2: Package,
  3: SlidersHorizontal,
  4: Gamepad2,
  5: Globe,
  6: FolderOpen,
};

const PROCESS_DISPLAY_NAMES: Record<string, string> = {
  "chrome.exe": "Google Chrome",
  "msedge.exe": "Microsoft Edge",
  "brave.exe": "Brave Browser",
  "firefox.exe": "Firefox",
  "opera.exe": "Opera",
  "vivaldi.exe": "Vivaldi",
  "steam.exe": "Steam",
  "discord.exe": "Discord",
  "obs64.exe": "OBS Studio",
  "obs32.exe": "OBS Studio",
  "code.exe": "VS Code",
  "cursor.exe": "Cursor",
  "qbittorrent.exe": "qBittorrent",
  "spotify.exe": "Spotify",
  "zoom.exe": "Zoom",
  "teams.exe": "Microsoft Teams",
  "ms-teams.exe": "Microsoft Teams",
  "slack.exe": "Slack",
  "telegram.exe": "Telegram",
  "whatsapp.exe": "WhatsApp",
  "notion.exe": "Notion",
  "obsidian.exe": "Obsidian",
  "vlc.exe": "VLC Media Player",
  "epicgameslauncher.exe": "Epic Games Launcher",
  "battle.net.exe": "Battle.net",
  "goodbyedpi.exe": "GoodbyeDPI",
  "windhawk.exe": "Windhawk",
  "powertoys.exe": "PowerToys",
  "windowsterminal.exe": "Windows Terminal",
  "winword.exe": "Microsoft Word",
  "excel.exe": "Microsoft Excel",
  "powerpnt.exe": "Microsoft PowerPoint",
  "outlook.exe": "Microsoft Outlook",
  "onedrive.exe": "OneDrive",
  "thunderbird.exe": "Thunderbird",
  "cs2.exe": "Counter-Strike 2",
};

function formatProcessDisplayName(raw: string): { label: string; rawName: string | null } {
  const trimmed = raw.trim();
  const lower = trimmed.toLowerCase();
  const mapped = PROCESS_DISPLAY_NAMES[lower];
  if (mapped) {
    return { label: mapped, rawName: trimmed };
  }
  if (lower.endsWith(".exe")) {
    const base = trimmed.slice(0, -4);
    if (!base) {
      return { label: trimmed, rawName: null };
    }
    const label = base === base.toLowerCase() ? `${base[0].toUpperCase()}${base.slice(1)}` : base;
    return { label, rawName: trimmed };
  }
  return { label: trimmed, rawName: null };
}

type RestoreStep = 1 | 2 | 3;
type RestoreExecState = "idle" | "running" | "done" | "cancelled" | "error";

const DIFF_GROUP_PAGE_SIZE = 200;

function getWindowsOsLabel(os: OsInfo): string {
  if (os.build_number >= 22000) {
    return "Windows 11";
  }
  if (os.major_version === 10 || os.product_name.toLowerCase().includes("windows 10")) {
    return "Windows 10";
  }
  return os.product_name;
}

interface GroupedEntry {
  item_id: string;
  item_name: string;
  restore_phase: number;
  os_compat: "common" | "win10_only" | "win11_only";
  requires_admin: boolean;
  size_bytes: number;
  restore_target: string;
  process_names: string[];
}

export function RestoreWizard({
  initialBackupDir = "",
  detectedBackups,
  currentHardwareSummary,
  drives: initialDrives,
  onRefreshDrives,
  refreshingDrives = false,
  onExit,
  onOpenVerify,
  onOpenPending,
  onOpenRollback,
  onRestoreFinished,
  onBusyChange,
  topControls,
}: RestoreWizardProps) {
  const { t, i18n } = useTranslation();
  const folderId = useId();
  const unlockKeyId = useId();
  const skipAdminId = useId();
  const allowStartupId = useId();
  const allowTasksId = useId();
  const allowServicesId = useId();
  const allowAutoStartId = useId();
  const lowSpaceOverrideId = useId();
  const keyFileInputRef = useRef<HTMLInputElement>(null);
  const inspectReqIdRef = useRef(0);
  const dryRunReqIdRef = useRef(0);
  const executingRef = useRef(false);
  const activeRestorePromiseRef = useRef<Promise<unknown> | null>(null);
  const mountedRef = useRef(true);
  const onBusyChangeRef = useRef(onBusyChange);
  onBusyChangeRef.current = onBusyChange;

  const [step, setStep] = useState<RestoreStep>(1);
  const [backupDir, setBackupDir] = useState(initialBackupDir);
  const [recoveryKey, setRecoveryKey] = useState("");
  const [keyFileError, setKeyFileError] = useState<string | null>(null);
  const [inspecting, setInspecting] = useState(false);
  const [inspectError, setInspectError] = useState<string | null>(null);
  const [inspection, setInspection] = useState<GuiBackupInspection | null>(null);

  const [selectedItemIds, setSelectedItemIds] = useState<Set<string>>(() => new Set());
  const [approvedMismatchIds, setApprovedMismatchIds] = useState<Set<string>>(() => new Set());
  const [selectedPackageIds, setSelectedPackageIds] = useState<string[]>([]);
  const [includeRuntimes, setIncludeRuntimes] = useState(true);
  const [skipAdmin, setSkipAdmin] = useState(false);
  const [allowStartupEntries, setAllowStartupEntries] = useState(false);
  const [allowScheduledTasks, setAllowScheduledTasks] = useState(false);
  const [allowPortableServices, setAllowPortableServices] = useState(false);
  const [allowAutoStartServices, setAllowAutoStartServices] = useState(false);
  const [pendingRiskItem, setPendingRiskItem] = useState<GroupedEntry | null>(null);

  const [appPickerOpen, setAppPickerOpen] = useState(false);
  const [hardwareDrawerOpen, setHardwareDrawerOpen] = useState(false);
  const [exitModalOpen, setExitModalOpen] = useState(false);
  const [exiting, setExiting] = useState(false);
  const [cancelModalOpen, setCancelModalOpen] = useState(false);

  const [dryRunLoading, setDryRunLoading] = useState(false);
  const [dryRun, setDryRun] = useState<GuiDryRunReport | null>(null);
  const [dryRunError, setDryRunError] = useState<string | null>(null);
  const [systemDrives, setSystemDrives] = useState<DriveInfo[]>(() => initialDrives ?? []);
  const [allowLowSpaceRestore, setAllowLowSpaceRestore] = useState(false);
  const [expandedDiffGroups, setExpandedDiffGroups] = useState<Set<string>>(
    () => new Set(["overwrite", "uac", "pending", "skip_admin_required", "skip_unsafe_target"]),
  );
  const [diffGroupLimits, setDiffGroupLimits] = useState<Record<string, number>>({});
  const [recheckingProcesses, setRecheckingProcesses] = useState(false);

  const [execState, setExecState] = useState<RestoreExecState>("idle");
  const [cancelling, setCancelling] = useState(false);
  const [cancelWarning, setCancelWarning] = useState<string | null>(null);
  const [restoreProgress, setRestoreProgress] = useState<RestoreProgressEvent | null>(null);
  const [restoreResponse, setRestoreResponse] = useState<GuiRestoreResponse | null>(null);
  const [restoreError, setRestoreError] = useState<IpcError | null>(null);
  const [doneDetailsOpen, setDoneDetailsOpen] = useState(false);
  const [restoredChromiumOnRun, setRestoredChromiumOnRun] = useState(false);
  const [chromiumSteps, setChromiumSteps] = useState<Record<number, boolean>>({});
  const [openFolderError, setOpenFolderError] = useState<string | null>(null);

  const inspectingRef = useRef(inspecting);
  inspectingRef.current = inspecting;
  const execStateRef = useRef(execState);
  execStateRef.current = execState;

  const isWizardBusy =
    inspecting || dryRunLoading || recheckingProcesses || execState === "running" || exiting;

  useEffect(() => {
    onBusyChangeRef.current?.(isWizardBusy);
  }, [isWizardBusy]);

  useEffect(() => {
    if (initialDrives && initialDrives.length > 0) {
      setSystemDrives(initialDrives);
    }
  }, [initialDrives]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      onBusyChangeRef.current?.(false);
    };
  }, []);

  useEffect(() => {
    let disposed = false;
    let unlisten: (() => void) | null = null;
    void listenRestoreProgress((payload) => {
      if (!disposed) {
        setRestoreProgress(payload);
      }
    })
      .then((fn) => {
        if (disposed) {
          fn();
        } else {
          unlisten = fn;
        }
      })
      .catch(() => {});
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, []);

  const resetRestoreOptIns = () => {
    setApprovedMismatchIds(new Set());
    setAllowStartupEntries(false);
    setAllowScheduledTasks(false);
    setAllowPortableServices(false);
    setAllowAutoStartServices(false);
    setAllowLowSpaceRestore(false);
  };

  const hydrateFromInspection = (result: GuiBackupInspection) => {
    setInspection(result);
    resetRestoreOptIns();
    if (!result.locked && result.manifest) {
      const compatibleIds = new Set<string>();
      for (const entry of result.manifest.entries) {
        if (!isItemOsMismatch(entry.os_compat, result.current_os.build_number)) {
          compatibleIds.add(entry.item_id);
        }
      }
      setSelectedItemIds(compatibleIds);
      setSelectedPackageIds(
        result.manifest.packages
          .filter((pkg) => pkg.selected)
          .map((pkg) => `${pkg.source}:${pkg.id}`),
      );
      setStep(2);
    }
  };

  const handleInspect = async (dirToInspect: string, keyOverride?: string) => {
    const cleanDir = dirToInspect.trim();
    if (!cleanDir) {
      return;
    }
    const reqId = ++inspectReqIdRef.current;
    setInspecting(true);
    setInspectError(null);
    try {
      const keyValue = (keyOverride ?? recoveryKey).trim();
      const result = await inspectBackup(cleanDir, keyValue || null);
      if (!mountedRef.current || reqId !== inspectReqIdRef.current) {
        return;
      }
      hydrateFromInspection(result);
    } catch (err) {
      if (!mountedRef.current || reqId !== inspectReqIdRef.current) {
        return;
      }
      setInspectError(parseIpcError(err).message);
    } finally {
      if (mountedRef.current && reqId === inspectReqIdRef.current) {
        setInspecting(false);
      }
    }
  };

  useEffect(() => {
    if (initialBackupDir) {
      setBackupDir(initialBackupDir);
      void handleInspect(initialBackupDir, "");
    }
  }, [initialBackupDir]);

  const handleBrowseFolder = async () => {
    const picked = await pickFolderDialog(t("restore.selectFolderLabel"));
    if (picked) {
      setBackupDir(picked);
      setRecoveryKey("");
      setKeyFileError(null);
      setInspection(null);
      setInspectError(null);
      resetRestoreOptIns();
      await handleInspect(picked, "");
    }
  };

  const handleKeyFileChange = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file || inspectingRef.current || execStateRef.current === "running") {
      return;
    }
    if (file.size > MAX_RECOVERY_KEY_FILE_BYTES) {
      setKeyFileError(
        t("recoveryKey.loadFileTooLarge", {
          defaultValue: "Key file is too large (maximum 1 MB).",
        }),
      );
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      if (!mountedRef.current || inspectingRef.current || execStateRef.current === "running") {
        return;
      }
      const text = typeof reader.result === "string" ? reader.result : "";
      const extracted = extractRecoveryKeyFromText(text);
      if (extracted) {
        setRecoveryKey(extracted);
        setKeyFileError(null);
        setInspectError(null);
      } else {
        setKeyFileError(t("recoveryKey.loadFileInvalid"));
      }
    };
    reader.onerror = () => {
      if (mountedRef.current && !inspectingRef.current && execStateRef.current !== "running") {
        setKeyFileError(t("recoveryKey.loadFileInvalid"));
      }
    };
    reader.readAsText(file);
  };

  const handleOpenBackupFolder = async () => {
    const targetDir = inspection?.backup_dir || backupDir.trim();
    if (!targetDir) {
      return;
    }
    setOpenFolderError(null);
    try {
      await openFolderInExplorer(targetDir);
    } catch (err) {
      setOpenFolderError(parseIpcError(err).message);
    }
  };

  const groupedByItem = useMemo<GroupedEntry[]>(() => {
    const manifest = inspection?.manifest;
    if (!manifest) {
      return [];
    }
    const map = new Map<string, GroupedEntry>();
    for (const entry of manifest.entries as ManifestEntry[]) {
      const existing = map.get(entry.item_id);
      if (existing) {
        existing.size_bytes += entry.size_bytes;
        existing.requires_admin = existing.requires_admin || entry.requires_admin;
        if (entry.process_names.length > 0) {
          const merged = new Set(existing.process_names);
          for (const proc of entry.process_names) {
            merged.add(proc);
          }
          existing.process_names = Array.from(merged);
        }
      } else {
        map.set(entry.item_id, {
          item_id: entry.item_id,
          item_name: entry.item_name,
          restore_phase: entry.restore_phase,
          os_compat: entry.os_compat,
          requires_admin: entry.requires_admin,
          size_bytes: entry.size_bytes,
          restore_target: entry.restore_target,
          process_names: Array.from(new Set(entry.process_names)),
        });
      }
    }
    return Array.from(map.values());
  }, [inspection]);

  const allowedOsMismatchItemIds = useMemo(
    () => Array.from(approvedMismatchIds).filter((id) => selectedItemIds.has(id)),
    [approvedMismatchIds, selectedItemIds],
  );

  const allowOsMismatch = false;

  const hasStartupEntries = Boolean(
    inspection &&
      (inspection.has_startup_entries || (inspection.startup_entry_previews?.length ?? 0) > 0),
  );
  const hasScheduledTasks = Boolean(
    inspection &&
      (inspection.has_scheduled_tasks ||
        (inspection.scheduled_task_previews?.length ?? 0) > 0 ||
        groupedByItem.some((item) => item.item_id === "windows_scheduled_tasks")),
  );
  const hasPortableServices = Boolean(
    inspection &&
      (inspection.has_portable_services ||
        (inspection.portable_service_previews?.length ?? 0) > 0 ||
        groupedByItem.some(
          (item) =>
            item.item_id.startsWith("portable_service_") || item.item_id === "win_goodbyedpi",
        )),
  );
  const hasExecutionOptIns = hasStartupEntries || hasScheduledTasks || hasPortableServices;

  useLayoutEffect(() => {
    dryRunReqIdRef.current += 1;
    setDryRun(null);
    setDryRunError(null);
    setDryRunLoading(false);
    setAllowLowSpaceRestore(false);
    setRecheckingProcesses(false);
    setExecState((prev) =>
      prev === "done" || prev === "cancelled" || prev === "error" ? "idle" : prev,
    );
  }, [
    selectedItemIds,
    selectedPackageIds,
    includeRuntimes,
    allowedOsMismatchItemIds,
    skipAdmin,
    allowStartupEntries,
    allowScheduledTasks,
    allowPortableServices,
  ]);

  const toggleItemWithGuard = (item: GroupedEntry) => {
    const isSelected = selectedItemIds.has(item.item_id);
    if (isSelected) {
      setSelectedItemIds((prev) => {
        const next = new Set(prev);
        next.delete(item.item_id);
        return next;
      });
      setApprovedMismatchIds((prev) => {
        if (!prev.has(item.item_id)) {
          return prev;
        }
        const next = new Set(prev);
        next.delete(item.item_id);
        return next;
      });
      return;
    }
    if (inspection && isItemOsMismatch(item.os_compat, inspection.current_os.build_number)) {
      setPendingRiskItem(item);
      return;
    }
    setSelectedItemIds((prev) => {
      const next = new Set(prev);
      next.add(item.item_id);
      return next;
    });
  };

  const confirmEnableRiskItem = () => {
    if (!pendingRiskItem) {
      return;
    }
    const approvedId = pendingRiskItem.item_id;
    setApprovedMismatchIds((prev) => {
      const next = new Set(prev);
      next.add(approvedId);
      return next;
    });
    setSelectedItemIds((prev) => {
      const next = new Set(prev);
      next.add(approvedId);
      return next;
    });
    setPendingRiskItem(null);
  };

  const selectPhaseCompatible = (phase: number, enable: boolean) => {
    const inPhase = groupedByItem.filter((item) => item.restore_phase === phase);
    setSelectedItemIds((prev) => {
      const next = new Set(prev);
      for (const item of inPhase) {
        if (enable) {
          if (!inspection || !isItemOsMismatch(item.os_compat, inspection.current_os.build_number)) {
            next.add(item.item_id);
          }
        } else {
          next.delete(item.item_id);
        }
      }
      return next;
    });
    if (!enable) {
      setApprovedMismatchIds((prev) => {
        const next = new Set(prev);
        for (const item of inPhase) {
          next.delete(item.item_id);
        }
        return next;
      });
    }
  };

  const runDryRun = async () => {
    if (!inspection || inspection.locked) {
      return;
    }
    const reqId = ++dryRunReqIdRef.current;
    setDryRunLoading(true);
    setRecheckingProcesses(false);
    setDryRunError(null);
    setAllowLowSpaceRestore(false);
    try {
      const [result, latestSummary] = await Promise.all([
        computeRestoreDryRun({
          backupDir: inspection.backup_dir,
          recoveryKey: recoveryKey.trim() || null,
          selectedItemIds: Array.from(selectedItemIds),
          selectedPackageIds,
          includeRuntimes,
          allowOsMismatch,
          skipAdmin,
          allowStartupEntries,
          allowScheduledTasks,
          allowPortableServices,
          allowedOsMismatchItemIds,
        }),
        getSystemSummary().catch(() => null),
      ]);
      if (!mountedRef.current || reqId !== dryRunReqIdRef.current) {
        return;
      }
      if (latestSummary?.drives) {
        setSystemDrives(latestSummary.drives);
      }
      setDryRun(result);
      setDiffGroupLimits({});
    } catch (err) {
      if (!mountedRef.current || reqId !== dryRunReqIdRef.current) {
        return;
      }
      setDryRunError(parseIpcError(err).message);
    } finally {
      if (mountedRef.current && reqId === dryRunReqIdRef.current) {
        setDryRunLoading(false);
      }
    }
  };

  const handleGoToDryRun = async () => {
    setStep(3);
    setExecState("idle");
    setRestoreError(null);
    await runDryRun();
  };

  const handleRecheckProcesses = async () => {
    if (!dryRun || !inspection || inspection.locked) {
      return;
    }
    const reqId = ++dryRunReqIdRef.current;
    setRecheckingProcesses(true);
    setDryRunError(null);
    try {
      const selectedEntries = groupedByItem.filter((item) => selectedItemIds.has(item.item_id));
      const watched = Array.from(new Set(selectedEntries.flatMap((item) => item.process_names)));
      const sampleTargets = Array.from(
        new Set(
          dryRun.report.items
            .filter((item) => selectedItemIds.has(item.item_id) && item.resolved_target.trim().length > 0)
            .map((item) => item.resolved_target),
        ),
      ).slice(0, 12);
      const checkResult = await checkLockingProcesses(watched, sampleTargets);
      if (!mountedRef.current || reqId !== dryRunReqIdRef.current) {
        return;
      }
      const liveConflicts = Array.from(
        new Set([
          ...checkResult.running.map((proc) => proc.name),
          ...checkResult.locking.map((proc) => proc.app_name),
        ]),
      );
      const freshDryRun = await computeRestoreDryRun({
        backupDir: inspection.backup_dir,
        recoveryKey: recoveryKey.trim() || null,
        selectedItemIds: Array.from(selectedItemIds),
        selectedPackageIds,
        includeRuntimes,
        allowOsMismatch,
        skipAdmin,
        allowStartupEntries,
        allowScheduledTasks,
        allowPortableServices,
        allowedOsMismatchItemIds,
      });
      if (!mountedRef.current || reqId !== dryRunReqIdRef.current) {
        return;
      }
      const mergedByLabel = new Map<string, string>();
      for (const proc of [...freshDryRun.report.conflicting_processes, ...liveConflicts]) {
        const display = formatProcessDisplayName(proc);
        const key = display.label.toLowerCase();
        const existing = mergedByLabel.get(key);
        if (!existing || (!existing.toLowerCase().endsWith(".exe") && proc.toLowerCase().endsWith(".exe"))) {
          mergedByLabel.set(key, proc);
        }
      }
      setDryRun({
        ...freshDryRun,
        report: {
          ...freshDryRun.report,
          conflicting_processes: Array.from(mergedByLabel.values()),
        },
      });
    } catch (err) {
      if (mountedRef.current && reqId === dryRunReqIdRef.current) {
        setDryRunError(parseIpcError(err).message);
      }
    } finally {
      if (mountedRef.current && reqId === dryRunReqIdRef.current) {
        setRecheckingProcesses(false);
      }
    }
  };

  const handleExecuteRestore = async () => {
    if (!inspection || inspection.locked || executingRef.current || execState === "running") {
      return;
    }
    executingRef.current = true;
    const chromiumSnapshot = hasRestoredChromiumBrowser;
    setExecState("running");
    setCancelling(false);
    setCancelWarning(null);
    setRestoreProgress(null);
    setRestoreError(null);
    setRestoreResponse(null);
    setDoneDetailsOpen(false);
    try {
      const restorePromise = executeRestore({
        backup_dir: inspection.backup_dir,
        recovery_key: recoveryKey.trim() || null,
        selected_item_ids: Array.from(selectedItemIds),
        selected_package_ids: selectedPackageIds,
        include_runtimes: includeRuntimes,
        allow_os_mismatch: allowOsMismatch,
        skip_admin: skipAdmin,
        allow_startup_entries: allowStartupEntries,
        allow_scheduled_tasks: allowScheduledTasks,
        allow_portable_services: allowPortableServices,
        allow_auto_start_services: allowPortableServices && allowAutoStartServices,
        allowed_os_mismatch_item_ids: allowedOsMismatchItemIds,
      });
      activeRestorePromiseRef.current = restorePromise;
      const response = await restorePromise;
      if (!mountedRef.current) {
        return;
      }
      setRecoveryKey("");
      setRestoredChromiumOnRun(chromiumSnapshot);
      setRestoreResponse(response);
      setCancelling(false);
      setCancelWarning(null);
      setExecState("done");
      onRestoreFinished();
    } catch (err) {
      if (!mountedRef.current) {
        return;
      }
      const parsed = parseIpcError(err);
      setCancelling(false);
      setCancelWarning(null);
      if (parsed.code === "cancelled") {
        setExecState("cancelled");
      } else {
        setRestoreError(parsed);
        setExecState("error");
      }
    } finally {
      executingRef.current = false;
      activeRestorePromiseRef.current = null;
    }
  };

  const handleConfirmCancelRestore = async () => {
    setCancelModalOpen(false);
    setCancelling(true);
    setCancelWarning(null);
    try {
      const accepted = await cancelActiveOperation();
      if (!mountedRef.current) {
        return;
      }
      if (!accepted) {
        setCancelling(false);
      }
    } catch (err) {
      if (!mountedRef.current) {
        return;
      }
      setCancelling(false);
      if (execStateRef.current === "running") {
        setCancelWarning(
          t("restore.cancelWarningPrefix", {
            message: parseIpcError(err).message,
          }),
        );
      } else {
        setRestoreError(parseIpcError(err));
        setExecState("error");
      }
    }
  };

  const handleExitClick = () => {
    if (
      execState === "done" ||
      (step === 1 &&
        execState === "idle" &&
        !inspection &&
        recoveryKey.trim() === "" &&
        backupDir.trim() === initialBackupDir.trim())
    ) {
      onExit();
      return;
    }
    setExitModalOpen(true);
  };

  const handleConfirmExit = async () => {
    if (exiting) {
      return;
    }
    setExiting(true);
    try {
      if (execState === "running") {
        setCancelling(true);
        let cancelAccepted = false;
        try {
          cancelAccepted = await cancelActiveOperation();
        } catch {
          if (mountedRef.current) {
            setCancelling(false);
          }
        }
        const pendingRun = activeRestorePromiseRef.current;
        if (cancelAccepted && pendingRun) {
          let settleTimer: number | null = null;
          await Promise.race([
            pendingRun.catch(() => {}),
            new Promise<void>((resolve) => {
              settleTimer = window.setTimeout(resolve, 3000);
            }),
          ]);
          if (settleTimer !== null) {
            window.clearTimeout(settleTimer);
          }
        }
      }
      if (!mountedRef.current) {
        return;
      }
      onBusyChangeRef.current?.(false);
      setExitModalOpen(false);
      onExit();
    } finally {
      if (mountedRef.current) {
        setExiting(false);
      }
    }
  };

  const step1Valid = Boolean(inspection && !inspection.locked && inspection.manifest);
  const step2Valid =
    step1Valid &&
    (selectedItemIds.size > 0 ||
      selectedPackageIds.length > 0 ||
      (includeRuntimes && !skipAdmin));
  const hasConflicts = Boolean(dryRun && dryRun.report.conflicting_processes.length > 0);
  const targetSystemDrive = useMemo(
    () =>
      systemDrives.find((drive) => drive.is_system_drive) ??
      systemDrives.find((drive) => drive.drive_letter.toUpperCase().startsWith("C")) ??
      null,
    [systemDrives],
  );
  const hasLowRestoreSpace = Boolean(
    dryRun && targetSystemDrive && dryRun.report.total_bytes > targetSystemDrive.free_bytes,
  );
  const restoreBlockedByLowSpace = hasLowRestoreSpace && !allowLowSpaceRestore;

  const toggleDiffGroup = (key: string) => {
    setExpandedDiffGroups((prev) => {
      const next = new Set(prev);
      if (next.has(key)) {
        next.delete(key);
      } else {
        next.add(key);
      }
      return next;
    });
  };

  const diffGroups: { key: string; title: string; badgeClass: string; items: DryRunItem[] }[] = useMemo(() => {
    const all = dryRun?.report.items ?? [];
    return [
      {
        key: "create",
        title: t("restore.dryRunGroupCreate"),
        badgeClass: "rc-badge-ok",
        items: all.filter((i) => i.action === "create"),
      },
      {
        key: "overwrite",
        title: t("restore.dryRunGroupOverwrite"),
        badgeClass: "rc-badge-acc",
        items: all.filter((i) => i.action === "overwrite"),
      },
      {
        key: "uac",
        title: t("restore.dryRunGroupUac"),
        badgeClass: "rc-badge-warn",
        items: all.filter(
          (i) =>
            i.requires_admin &&
            i.action !== "skip_admin_required" &&
            i.action !== "skip_os_mismatch" &&
            i.action !== "skip_unsafe_target",
        ),
      },
      {
        key: "skip_admin_required",
        title: t("restore.dryRunGroupAdminSkip"),
        badgeClass: "rc-badge-warn",
        items: all.filter((i) => i.action === "skip_admin_required"),
      },
      {
        key: "win10_skip",
        title: t("restore.dryRunGroupOsSkip"),
        badgeClass: "rc-badge-warn",
        items: all.filter((i) => i.action === "skip_os_mismatch"),
      },
      {
        key: "skip_unsafe_target",
        title: t("restore.dryRunGroupUnsafeSkip"),
        badgeClass: "rc-badge-err",
        items: all.filter((i) => i.action === "skip_unsafe_target"),
      },
      {
        key: "pending",
        title: t("restore.dryRunGroupPending"),
        badgeClass: "rc-badge-neutral",
        items: all.filter((i) => i.action === "pending"),
      },
    ];
  }, [dryRun, t]);

  const skipAdminCount = useMemo(
    () => (dryRun?.report.items ?? []).filter((i) => i.action === "skip_admin_required").length,
    [dryRun],
  );
  const skipUnsafeCount = useMemo(
    () => (dryRun?.report.items ?? []).filter((i) => i.action === "skip_unsafe_target").length,
    [dryRun],
  );

  const visibleDiffGroups = useMemo(
    () => diffGroups.filter((group) => group.items.length > 0),
    [diffGroups],
  );
  const hiddenDiffGroupCount = diffGroups.length - visibleDiffGroups.length;

  const restorePercent =
    execState === "done"
      ? 100
      : restoreProgress && restoreProgress.total_files > 0
        ? Math.min(100, Math.round((restoreProgress.files_processed / restoreProgress.total_files) * 100))
        : restoreProgress && restoreProgress.phase > 0
          ? Math.min(100, Math.round((restoreProgress.phase / 6) * 100))
          : 0;

  const fullKeyNormalizedLen = normalizeRecoveryKey(recoveryKey).length;
  const invalidKeyChars = useMemo(
    () => Array.from(new Set((recoveryKey.match(/[ilou]/gi) ?? []).map((ch) => ch.toUpperCase()))),
    [recoveryKey],
  );
  const hasRestoredChromiumBrowser = useMemo(() => {
    const entries = inspection?.manifest?.entries ?? [];
    const chromiumRe = /\b(brave|chrome|edge|opera|vivaldi|chromium)\b/i;
    return entries.some(
      (entry) =>
        selectedItemIds.has(entry.item_id) &&
        (chromiumRe.test(entry.item_id) || chromiumRe.test(entry.item_name)),
    );
  }, [inspection, selectedItemIds]);

  return (
    <div className="flex h-full flex-col overflow-hidden">
      <header
        className="flex h-12 shrink-0 items-center justify-between gap-2 border-b px-3"
        style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--line-1)" }}
      >
        <div className="flex min-w-0 shrink items-center gap-2">
          <button
            type="button"
            className="rc-btn rc-btn-sm shrink-0"
            onClick={handleExitClick}
          >
            <ArrowLeft size={13} aria-hidden="true" />
            {t("restore.exitWizard")}
          </button>
          <h1
            tabIndex={-1}
            className="truncate text-[13.5px] font-semibold outline-none"
            style={{ color: "var(--ink-1)" }}
          >
            {t("restore.title")}
          </h1>
        </div>

        <nav aria-label={t("restore.stepsNav")} className="flex min-w-0 shrink items-center gap-1 overflow-x-auto">
          {([1, 2, 3] as const).map((stepNum) => {
            const active = step === stepNum;
            const completed = stepNum < step || (stepNum === 3 && execState === "done");
            const canJump =
              execState === "done"
                ? stepNum === 3
                : execState !== "running" &&
                  (stepNum === 1 || (stepNum === 2 && step1Valid) || (stepNum === 3 && step2Valid));
            return (
              <div key={stepNum} className="flex items-center gap-1">
                {stepNum > 1 && (
                  <span
                    aria-hidden="true"
                    className="h-[1px] w-1.5 shrink-0 xl:w-2"
                    style={{
                      backgroundColor: step >= stepNum ? "var(--acc-border)" : "var(--line-1)",
                    }}
                  />
                )}
                <button
                  type="button"
                  disabled={!canJump && !active}
                  aria-current={active ? "step" : undefined}
                  onClick={() => {
                    if (!canJump) {
                      return;
                    }
                    if (stepNum === 3 && execState !== "done") {
                      void handleGoToDryRun();
                    } else {
                      setStep(stepNum);
                    }
                  }}
                  className="inline-flex items-center gap-1 whitespace-nowrap rounded-[6px] border px-1.5 py-1 text-[11.5px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-45 xl:px-2"
                  style={{
                    backgroundColor: active ? "var(--acc-bg)" : "var(--bg-raised)",
                    borderColor: active
                      ? "var(--acc-bg)"
                      : completed
                        ? "var(--acc-border)"
                        : "var(--line-1)",
                    color: active
                      ? "var(--acc-on-bg)"
                      : completed
                        ? "var(--acc-fg)"
                        : "var(--ink-2)",
                    cursor: canJump ? "pointer" : "default",
                  }}
                >
                  {completed && <Check size={11} aria-hidden="true" />}
                  {t(`restore.step${stepNum}`)}
                </button>
              </div>
            );
          })}
        </nav>

        {topControls && <div className="flex shrink-0 items-center gap-1">{topControls}</div>}
      </header>

      <main id="main-content" className="flex min-h-0 flex-1 flex-col overflow-hidden">

      {step === 1 && (
        <div className="rc-scroll flex-1 p-4">
          <div className="mx-auto max-w-[820px] space-y-3.5">
            <form
              className="rc-panel space-y-3 p-4"
              onSubmit={(event) => {
                event.preventDefault();
                if (backupDir.trim() && !inspecting) {
                  void handleInspect(
                    backupDir,
                    inspection?.locked || inspection?.header.encrypted ? undefined : "",
                  );
                }
              }}
            >
              <div className="space-y-1">
                <label htmlFor={folderId} className="block text-[12px] font-semibold" style={{ color: "var(--ink-1)" }}>
                  {t("restore.selectFolderLabel")}
                </label>
                <div className="flex items-center gap-2">
                  <input
                    id={folderId}
                    type="text"
                    value={backupDir}
                    disabled={inspecting}
                    onChange={(event) => {
                      inspectReqIdRef.current += 1;
                      setInspecting(false);
                      setBackupDir(event.target.value);
                      setRecoveryKey("");
                      setKeyFileError(null);
                      setInspection(null);
                      setInspectError(null);
                      resetRestoreOptIns();
                    }}
                    placeholder={t("restore.selectFolderPlaceholder")}
                    className="rc-input font-mono-code"
                  />
                  <button
                    type="button"
                    className="rc-btn shrink-0"
                    disabled={inspecting}
                    onClick={() => void handleBrowseFolder()}
                  >
                    <FolderOpen size={14} aria-hidden="true" />
                    {t("app.browse")}
                  </button>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2">
                <button
                  type="button"
                  className="rc-btn"
                  disabled={!backupDir.trim()}
                  onClick={() => onOpenVerify(backupDir.trim())}
                >
                  <ShieldCheck size={14} aria-hidden="true" />
                  {t("restore.quickVerifyBtn")}
                </button>
                <button
                  type="submit"
                  className="rc-btn rc-btn-primary"
                  disabled={!backupDir.trim() || inspecting}
                >
                  {inspecting ? (
                    <Loader2 size={14} aria-hidden="true" className="animate-spin" />
                  ) : (
                    <FolderOpen size={14} aria-hidden="true" />
                  )}
                  {t("restore.inspectBtn")}
                </button>
              </div>
            </form>

            {inspectError && (
              <div
                role="alert"
                className="flex items-center gap-2 rounded-[8px] border px-3.5 py-2.5 text-[12.5px] font-medium"
                style={{ backgroundColor: "var(--err-soft)", borderColor: "var(--err-border)", color: "var(--err-fg)" }}
              >
                <AlertTriangle size={16} aria-hidden="true" className="shrink-0" />
                <span>{inspectError}</span>
              </div>
            )}

            {inspection?.locked && (
              <section
                className="rc-panel space-y-3 border p-4"
                style={{ borderColor: "var(--acc-border)" }}
              >
                <div className="flex items-center gap-2">
                  <Lock size={16} aria-hidden="true" style={{ color: "var(--acc-fg)" }} />
                  <h2 className="text-[14px] font-semibold" style={{ color: "var(--ink-1)" }}>
                    {t("restore.lockedTitle")}
                  </h2>
                  <span
                    className="rc-badge rc-badge-acc"
                    title={t("common.encryptedBadgeTooltip", {
                      defaultValue: "Protected with strong encryption (AES-256)",
                    })}
                  >
                    {t("common.encryptedBadge")}
                  </span>
                </div>
                <p className="text-[12.5px]" style={{ color: "var(--ink-2)" }}>
                  {t("restore.lockedBody")}
                </p>
                <div className="space-y-1">
                  <label htmlFor={unlockKeyId} className="block text-[12px] font-medium" style={{ color: "var(--ink-2)" }}>
                    {t("restore.unlockKeyLabel")}
                  </label>
                  <div className="flex items-center gap-2">
                    <input
                      id={unlockKeyId}
                      type="text"
                      value={recoveryKey}
                      onChange={(event) => {
                        setRecoveryKey(event.target.value);
                        setKeyFileError(null);
                        setInspectError(null);
                      }}
                      onKeyDown={(event) => {
                        if (event.key === "Enter" && fullKeyNormalizedLen === 54 && !inspecting) {
                          void handleInspect(backupDir, recoveryKey);
                        }
                      }}
                      autoComplete="off"
                      spellCheck={false}
                      className="rc-input font-mono-code"
                    />
                    <input
                      ref={keyFileInputRef}
                      type="file"
                      accept=".txt,text/plain"
                      className="hidden"
                      onChange={handleKeyFileChange}
                    />
                    <button
                      type="button"
                      className="rc-btn shrink-0"
                      onClick={() => keyFileInputRef.current?.click()}
                    >
                      <FileText size={14} aria-hidden="true" />
                      {t("recoveryKey.loadFileBtn")}
                    </button>
                  </div>
                  {invalidKeyChars.length > 0 && (
                    <div role="status" aria-live="polite" className="text-[12px]" style={{ color: "var(--warn-fg)" }}>
                      {t("restore.invalidKeyCharsNote", { chars: invalidKeyChars.join(", ") })}
                    </div>
                  )}
                  {fullKeyNormalizedLen > 54 && (
                    <div role="alert" className="text-[12px] font-medium" style={{ color: "var(--err-fg)" }}>
                      {t("restore.keyTooLongNote", {
                        defaultValue:
                          "This entry is longer than 54 characters. Make sure you didn't paste the key twice.",
                      })}
                    </div>
                  )}
                  {keyFileError && (
                    <div role="alert" className="text-[12px] font-medium" style={{ color: "var(--err-fg)" }}>
                      {keyFileError}
                    </div>
                  )}
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span
                    className="tabular text-[12px]"
                    style={{ color: fullKeyNormalizedLen > 54 ? "var(--err-fg)" : "var(--ink-3)" }}
                  >
                    {fullKeyNormalizedLen} / 54
                  </span>
                  <button
                    type="button"
                    className="rc-btn rc-btn-primary"
                    disabled={fullKeyNormalizedLen !== 54 || inspecting}
                    onClick={() => void handleInspect(backupDir, recoveryKey)}
                  >
                    <KeyRound size={14} aria-hidden="true" />
                    {t("restore.unlockBtn")}
                  </button>
                </div>
              </section>
            )}

            {!inspection && !inspecting && detectedBackups.length === 0 && (
              <section className="rc-panel flex flex-wrap items-start justify-between gap-3 p-4">
                <div className="space-y-1">
                  <h2 className="text-[13.5px] font-semibold" style={{ color: "var(--ink-1)" }}>
                    {t("restore.emptyStateTitle")}
                  </h2>
                  <p className="text-[12.5px]" style={{ color: "var(--ink-2)" }}>
                    {t("restore.emptyStateBody")}
                  </p>
                </div>
                {onRefreshDrives && (
                  <button
                    type="button"
                    className="rc-btn rc-btn-sm shrink-0"
                    disabled={refreshingDrives}
                    onClick={onRefreshDrives}
                  >
                    <RefreshCw
                      size={13}
                      aria-hidden="true"
                      className={refreshingDrives ? "animate-spin" : undefined}
                    />
                    {t("home.refreshDrives")}
                  </button>
                )}
              </section>
            )}

            {detectedBackups.length > 0 && (
              <section className="rc-panel space-y-3 p-4">
                {!inspection && !inspecting && (
                  <div>
                    <h2 className="text-[13.5px] font-semibold" style={{ color: "var(--ink-1)" }}>
                      {t("restore.emptyStateTitle")}
                    </h2>
                    <p className="mt-0.5 text-[12.5px]" style={{ color: "var(--ink-2)" }}>
                      {t("restore.emptyStateBody")}
                    </p>
                  </div>
                )}

                <div className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="text-[12px] font-semibold" style={{ color: "var(--ink-2)" }}>
                      {t("restore.detectedQuickPick")}
                    </div>
                    {onRefreshDrives && (
                      <button
                        type="button"
                        className="rc-btn rc-btn-ghost rc-btn-xs"
                        disabled={refreshingDrives || inspecting}
                        onClick={onRefreshDrives}
                      >
                        <RefreshCw
                          size={12}
                          aria-hidden="true"
                          className={refreshingDrives ? "animate-spin" : undefined}
                        />
                        {t("home.refreshDrives")}
                      </button>
                    )}
                  </div>
                  <div className="divide-y rounded-[8px] border" style={{ borderColor: "var(--line-1)" }}>
                    {detectedBackups.map((bkp) => {
                      const isCurrent =
                        normalizePathForMatch(backupDir) === normalizePathForMatch(bkp.path);
                      return (
                        <button
                          key={bkp.path}
                          type="button"
                          disabled={inspecting}
                          onClick={() => {
                            setBackupDir(bkp.path);
                            setRecoveryKey("");
                            setKeyFileError(null);
                            setInspection(null);
                            setInspectError(null);
                            resetRestoreOptIns();
                            void handleInspect(bkp.path, "");
                          }}
                          className="rc-row flex w-full items-center justify-between gap-3 px-3 py-2 text-left disabled:cursor-not-allowed disabled:opacity-50"
                          style={{
                            borderColor: "var(--line-1)",
                            backgroundColor: isCurrent ? "var(--acc-soft)" : undefined,
                            cursor: inspecting ? "not-allowed" : "pointer",
                          }}
                        >
                          <div className="min-w-0">
                            <div className="flex items-center gap-2">
                              <span className="font-semibold" style={{ color: "var(--ink-1)" }}>
                                {bkp.folder_name}
                              </span>
                              <span
                                className={bkp.encrypted ? "rc-badge rc-badge-acc" : "rc-badge rc-badge-neutral"}
                                title={
                                  bkp.encrypted
                                    ? t("common.encryptedBadgeTooltip", {
                                        defaultValue: "Protected with strong encryption (AES-256)",
                                      })
                                    : undefined
                                }
                              >
                                {bkp.encrypted ? <Lock size={12} aria-hidden="true" /> : <Unlock size={12} aria-hidden="true" />}
                                {bkp.encrypted ? t("common.encryptedBadge") : t("backup.summaryPlain")}
                              </span>
                            </div>
                            <MiddleEllipsisPath path={bkp.path} maxChars={62} />
                          </div>
                          <span className="shrink-0 text-[12px]" style={{ color: "var(--ink-3)" }}>
                            {bkp.source_os_summary}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              </section>
            )}
          </div>
        </div>
      )}

      {step === 2 && inspection && inspection.manifest && (
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
          <div className="rc-scroll flex-1 p-4">
            <div className="mx-auto max-w-[1000px] space-y-3.5">
              <section
                className="rounded-[10px] border p-3.5"
                style={{
                  backgroundColor: inspection.cross_os ? "var(--warn-soft)" : "var(--ok-soft)",
                  borderColor: inspection.cross_os ? "var(--warn-border)" : "var(--ok-border)",
                }}
              >
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className="text-[13px] font-semibold"
                        style={{ color: inspection.cross_os ? "var(--warn-fg)" : "var(--ok-fg)" }}
                      >
                        {t("restore.osBannerTitle")}
                      </span>
                      <span className="rc-badge rc-badge-neutral">
                        {t("restore.osSource")}: {inspection.manifest.source_os.product_name}{" "}
                        {inspection.manifest.source_os.display_version} ({inspection.manifest.source_os.build_number})
                      </span>
                      <span className="rc-badge rc-badge-neutral">
                        {t("restore.osCurrent")}: {inspection.current_os.product_name}{" "}
                        {inspection.current_os.display_version} ({inspection.current_os.build_number})
                      </span>
                    </div>
                    <p className="text-[12.5px]" style={{ color: "var(--ink-1)" }}>
                      {inspection.cross_os
                        ? t("restore.osCrossWarning", {
                            sourceOs: getWindowsOsLabel(inspection.manifest.source_os),
                            currentOs: getWindowsOsLabel(inspection.current_os),
                          })
                        : t("restore.osMatchOk")}
                    </p>
                  </div>

                  <button
                    type="button"
                    className="rc-btn rc-btn-sm"
                    onClick={() => setHardwareDrawerOpen(true)}
                  >
                    <Cpu size={14} aria-hidden="true" />
                    {t("restore.hardwareReportBtn")}
                  </button>
                </div>
              </section>

              {inspection.manifest.user_note && (
                <section className="rc-panel px-3.5 py-2.5">
                  <div className="text-[12px] font-semibold" style={{ color: "var(--ink-3)" }}>
                    {t("restore.userNoteLabel")}
                  </div>
                  <p className="mt-0.5 text-[12.5px]" style={{ color: "var(--ink-1)" }}>
                    {inspection.manifest.user_note}
                  </p>
                </section>
              )}

              <section className="rc-panel flex flex-wrap items-center justify-between gap-3 px-3.5 py-2.5">
                <label htmlFor={skipAdminId} className="flex cursor-pointer items-center gap-2.5">
                  <input
                    id={skipAdminId}
                    type="checkbox"
                    checked={skipAdmin}
                    onChange={(event) => setSkipAdmin(event.target.checked)}
                    className="h-4 w-4 accent-[var(--acc-bg)]"
                  />
                  <div>
                    <div className="text-[12.5px] font-semibold" style={{ color: "var(--ink-1)" }}>
                      {t("restore.skipAdminLabel")}
                    </div>
                    <div className="text-[12px]" style={{ color: "var(--ink-3)" }}>
                      {t("restore.skipAdminHint")}
                    </div>
                  </div>
                </label>
              </section>

              {hasExecutionOptIns && (
                <section
                  className="rounded-[10px] border p-3.5 space-y-3"
                  style={{ backgroundColor: "var(--warn-soft)", borderColor: "var(--warn-border)" }}
                >
                  <div className="flex items-start gap-2">
                    <ShieldAlert
                      size={16}
                      aria-hidden="true"
                      className="mt-0.5 shrink-0"
                      style={{ color: "var(--warn-fg)" }}
                    />
                    <div className="space-y-0.5">
                      <h2 className="text-[13px] font-semibold" style={{ color: "var(--warn-fg)" }}>
                        {t("restore.executionOptInTitle")}
                      </h2>
                      <p className="text-[12px]" style={{ color: "var(--ink-1)" }}>
                        {t("restore.executionOptInDesc")}
                      </p>
                    </div>
                  </div>

                  <div className="space-y-2.5">
                    {hasStartupEntries && (
                      <div
                        className="rounded-[8px] border p-2.5 space-y-2"
                        style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--line-1)" }}
                      >
                        <label htmlFor={allowStartupId} className="flex cursor-pointer items-center gap-2.5 text-[12.5px] font-medium">
                          <input
                            id={allowStartupId}
                            type="checkbox"
                            checked={allowStartupEntries}
                            onChange={(event) => setAllowStartupEntries(event.target.checked)}
                            className="h-4 w-4 accent-[var(--acc-bg)]"
                          />
                          <span style={{ color: "var(--ink-1)" }}>
                            {t("restore.allowStartupEntriesLabel")}
                          </span>
                        </label>
                        {(inspection.startup_entry_previews?.length ?? 0) > 0 && (
                          <ul className="space-y-1 pl-6 text-[11.5px]" style={{ color: "var(--ink-2)" }}>
                            {inspection.startup_entry_previews?.map((entry, idx) => (
                              <li key={`${entry.name}-${idx}`} className="flex flex-wrap items-center gap-1.5">
                                <span className="font-semibold" style={{ color: "var(--ink-1)" }}>
                                  {entry.name}
                                </span>
                                <span className="rc-badge rc-badge-neutral">{entry.scope}</span>
                                <code className="font-mono-code break-all">{entry.command}</code>
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    )}

                    {hasScheduledTasks && (
                      <div
                        className="rounded-[8px] border p-2.5 space-y-2"
                        style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--line-1)" }}
                      >
                        <label htmlFor={allowTasksId} className="flex cursor-pointer items-center gap-2.5 text-[12.5px] font-medium">
                          <input
                            id={allowTasksId}
                            type="checkbox"
                            checked={allowScheduledTasks}
                            onChange={(event) => setAllowScheduledTasks(event.target.checked)}
                            className="h-4 w-4 accent-[var(--acc-bg)]"
                          />
                          <span style={{ color: "var(--ink-1)" }}>
                            {t("restore.allowScheduledTasksLabel")}
                          </span>
                        </label>
                        {(inspection.scheduled_task_previews?.length ?? 0) > 0 && (
                          <ul className="space-y-1 pl-6 text-[11.5px]" style={{ color: "var(--ink-2)" }}>
                            {inspection.scheduled_task_previews?.map((task, idx) => (
                              <li key={`${task.task_path}-${idx}`} className="flex flex-wrap items-center gap-1.5">
                                <span className="font-semibold" style={{ color: "var(--ink-1)" }}>
                                  {task.task_path}
                                </span>
                                <code className="font-mono-code break-all">
                                  {task.arguments ? `${task.command} ${task.arguments}` : task.command}
                                </code>
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    )}

                    {hasPortableServices && (
                      <div
                        className="rounded-[8px] border p-2.5 space-y-2"
                        style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--line-1)" }}
                      >
                        <label htmlFor={allowServicesId} className="flex cursor-pointer items-center gap-2.5 text-[12.5px] font-medium">
                          <input
                            id={allowServicesId}
                            type="checkbox"
                            checked={allowPortableServices}
                            onChange={(event) => {
                              const next = event.target.checked;
                              setAllowPortableServices(next);
                              if (!next) {
                                setAllowAutoStartServices(false);
                              }
                            }}
                            className="h-4 w-4 accent-[var(--acc-bg)]"
                          />
                          <span style={{ color: "var(--ink-1)" }}>
                            {t("restore.allowPortableServicesLabel")}
                          </span>
                        </label>
                        {allowPortableServices && (
                          <label
                            htmlFor={allowAutoStartId}
                            className="flex cursor-pointer items-center gap-2 pl-6 text-[12px]"
                          >
                            <input
                              id={allowAutoStartId}
                              type="checkbox"
                              checked={allowAutoStartServices}
                              onChange={(event) => setAllowAutoStartServices(event.target.checked)}
                              className="h-4 w-4 accent-[var(--acc-bg)]"
                            />
                            <span style={{ color: "var(--ink-2)" }}>
                              {t("restore.allowAutoStartServicesLabel")}
                            </span>
                          </label>
                        )}
                        {(inspection.portable_service_previews?.length ?? 0) > 0 && (
                          <ul className="space-y-1 pl-6 text-[11.5px]" style={{ color: "var(--ink-2)" }}>
                            {inspection.portable_service_previews?.map((svc, idx) => (
                              <li key={`${svc.service_name}-${idx}`} className="flex flex-wrap items-center gap-1.5">
                                <span className="font-semibold" style={{ color: "var(--ink-1)" }}>
                                  {svc.display_name || svc.service_name}
                                </span>
                                <span className="rc-badge rc-badge-warn">{svc.start_type}</span>
                                <code className="font-mono-code break-all">{svc.binary_path}</code>
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    )}
                  </div>
                </section>
              )}

              <div className="space-y-2.5">
                {RESTORE_PHASES.map((phase) => {
                  const phaseItems = groupedByItem.filter((item) => item.restore_phase === phase);
                  const hasPhase2Packages =
                    phase === 2 &&
                    ((inspection.manifest?.packages.length ?? 0) > 0 || includeRuntimes);
                  if (phaseItems.length === 0 && !hasPhase2Packages) {
                    return null;
                  }
                  const PhaseIcon = PHASE_ICONS[phase] ?? Layers;
                  return (
                    <section key={phase} className="rc-panel overflow-hidden">
                      <div
                        className="flex flex-wrap items-center justify-between gap-2 border-b px-3.5 py-2"
                        style={{ backgroundColor: "var(--bg-raised)", borderColor: "var(--line-1)" }}
                      >
                        <div className="flex min-w-0 items-center gap-2">
                          <PhaseIcon size={16} aria-hidden="true" className="shrink-0" style={{ color: "var(--acc-fg)" }} />
                          <h2 className="text-[13px] font-semibold" style={{ color: "var(--ink-1)" }}>
                            {t(`phases.${phase}`)}
                          </h2>
                        </div>
                        <div className="flex items-center gap-1.5">
                          {phase === 2 && (
                            <button
                              type="button"
                              className="rc-btn rc-btn-sm"
                              onClick={() => setAppPickerOpen(true)}
                            >
                              <Package size={13} aria-hidden="true" />
                              {t("restore.appPickerBtn", {
                                selected: selectedPackageIds.length,
                                total: inspection.manifest?.packages.length ?? 0,
                              })}
                            </button>
                          )}
                          {phaseItems.length > 0 && (
                            <>
                              <button
                                type="button"
                                className="rc-btn rc-btn-xs"
                                onClick={() => selectPhaseCompatible(phase, true)}
                              >
                                {t("restore.selectAllPhase")}
                              </button>
                              <button
                                type="button"
                                className="rc-btn rc-btn-xs"
                                onClick={() => selectPhaseCompatible(phase, false)}
                              >
                                {t("restore.clearPhase")}
                              </button>
                            </>
                          )}
                        </div>
                      </div>

                      {phase === 2 && hasPhase2Packages && (
                        <div
                          className={`px-3.5 py-2.5 text-[12px] ${phaseItems.length > 0 ? "border-b" : ""}`}
                          style={{ color: "var(--ink-2)", borderColor: "var(--line-1)" }}
                        >
                          {t("restore.dryRunPackagesSummary", {
                            count: selectedPackageIds.length,
                            runtimes: includeRuntimes ? t("restore.enabled") : t("restore.disabled"),
                          })}
                        </div>
                      )}

                      {phaseItems.length > 0 && (
                        <div className="divide-y" style={{ borderColor: "var(--line-1)" }}>
                          {phaseItems.map((item) => {
                            const checked = selectedItemIds.has(item.item_id);
                            const mismatch = isItemOsMismatch(
                              item.os_compat,
                              inspection.current_os.build_number,
                            );
                            return (
                              <div
                                key={item.item_id}
                                onClick={(event) => {
                                  if ((event.target as HTMLElement).closest("button, input, a, label")) {
                                    return;
                                  }
                                  toggleItemWithGuard(item);
                                }}
                                className="rc-row flex items-center gap-2.5 px-3.5 py-2"
                                style={{ borderColor: "var(--line-1)", cursor: "pointer" }}
                              >
                                <TriStateCheckbox
                                  state={checked ? "checked" : "unchecked"}
                                  onChange={() => toggleItemWithGuard(item)}
                                  ariaLabel={item.item_name}
                                />
                                <div className="min-w-0 flex-1">
                                  <div className="flex flex-wrap items-center gap-1.5">
                                    <span className="font-medium" style={{ color: "var(--ink-1)" }}>
                                      {item.item_name}
                                    </span>
                                    {mismatch && (
                                      <span className="rc-badge rc-badge-warn">
                                        <AlertTriangle size={12} aria-hidden="true" />
                                        {item.os_compat === "win10_only"
                                          ? t("app.win10OnlyBadge")
                                          : t("app.win11OnlyBadge")}
                                      </span>
                                    )}
                                    {item.requires_admin && (
                                      <span
                                        className="rc-badge rc-badge-warn"
                                        title={t("common.adminBadgeTooltip")}
                                      >
                                        <Shield size={11} aria-hidden="true" />
                                        {t("common.adminBadge")}
                                      </span>
                                    )}
                                  </div>
                                  <MiddleEllipsisPath
                                    path={formatSoftPathToken(
                                      item.restore_target,
                                      t("pending.userFolderToken"),
                                      t("pending.steamLibraryToken"),
                                    )}
                                    maxChars={66}
                                  />
                                </div>
                                <span className="tabular text-[12px]" style={{ color: "var(--ink-2)" }}>
                                  {formatBytes(item.size_bytes, i18n.language)}
                                </span>
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </section>
                  );
                })}
              </div>
            </div>
          </div>

          <footer
            className="flex h-12 shrink-0 items-center justify-between gap-3 border-t px-4"
            style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--line-1)" }}
          >
            <button type="button" className="rc-btn h-8" onClick={() => setStep(1)}>
              {t("restore.backSelect")}
            </button>
            <div className="flex min-w-0 items-center gap-3">
              {!step2Valid && (
                <span className="truncate text-[12px] font-medium" style={{ color: "var(--warn-fg)" }}>
                  {t("restore.noItemsSelectedHint", {
                    defaultValue: "Select at least one item or app to restore",
                  })}
                </span>
              )}
              <button
                type="button"
                className="rc-btn rc-btn-primary h-8 shrink-0 px-4"
                disabled={!step2Valid}
                onClick={() => void handleGoToDryRun()}
              >
                {t("restore.continueDryRun")}
              </button>
            </div>
          </footer>
        </div>
      )}

      {step === 3 && (
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
          <div className="rc-scroll flex-1 p-4">
            <div className="mx-auto max-w-[960px] space-y-3.5">
              {dryRunLoading && (
                <section aria-live="polite" className="rc-panel flex items-center gap-2.5 p-5">
                  <Loader2 size={18} aria-hidden="true" className="animate-spin" style={{ color: "var(--acc-fg)" }} />
                  <span className="text-[13px] font-medium">{t("restore.dryRunComputing")}</span>
                </section>
              )}

              {dryRunError && (
                <div
                  role="alert"
                  className="flex flex-wrap items-center justify-between gap-2.5 rounded-[8px] border p-3.5 text-[12.5px]"
                  style={{ backgroundColor: "var(--err-soft)", borderColor: "var(--err-border)", color: "var(--err-fg)" }}
                >
                  <span>{dryRunError}</span>
                  <button
                    type="button"
                    className="rc-btn rc-btn-sm shrink-0"
                    disabled={dryRunLoading}
                    onClick={() => void runDryRun()}
                  >
                    <RefreshCw size={13} aria-hidden="true" />
                    {t("common.retry")}
                  </button>
                </div>
              )}

              {!dryRunLoading && dryRun && execState === "idle" && (() => {
                const kpiCards = [
                  {
                    key: "create",
                    label: t("restore.dryRunSummaryCreate"),
                    count: dryRun.report.create_count,
                    color: "var(--ok-fg)",
                  },
                  {
                    key: "overwrite",
                    label: t("restore.dryRunSummaryOverwrite"),
                    count: dryRun.report.overwrite_count,
                    color: "var(--acc-fg)",
                  },
                  {
                    key: "uac",
                    label: t("restore.dryRunSummaryUac"),
                    count: dryRun.report.admin_required_count,
                    color: "var(--warn-fg)",
                  },
                  {
                    key: "admin_skip",
                    label: t("restore.dryRunSummaryAdminSkip"),
                    count: skipAdminCount,
                    color: "var(--warn-fg)",
                  },
                  {
                    key: "os_skip",
                    label: t("restore.dryRunSummaryOsSkip"),
                    count: dryRun.report.os_mismatch_count,
                    color: "var(--warn-fg)",
                  },
                  {
                    key: "unsafe_skip",
                    label: t("restore.dryRunSummaryUnsafeSkip"),
                    count: skipUnsafeCount,
                    color: "var(--err-fg)",
                  },
                  {
                    key: "pending",
                    label: t("restore.dryRunSummaryPending"),
                    count: dryRun.report.pending_count,
                    color: "var(--ink-1)",
                  },
                ].filter((kpi) => kpi.key === "create" || kpi.count > 0);
                return (
                <>
                  <section className="grid grid-cols-[repeat(auto-fit,minmax(150px,1fr))] gap-2.5">
                    {kpiCards.map((kpi) => (
                      <div key={kpi.key} className="rc-panel p-2.5">
                        <div className="text-[12px]" style={{ color: "var(--ink-3)" }}>
                          {kpi.label}
                        </div>
                        <div className="tabular mt-0.5 text-[18px] font-semibold" style={{ color: kpi.color }}>
                          {kpi.count}
                        </div>
                      </div>
                    ))}
                  </section>

                  <div className="rc-panel px-3.5 py-2 text-[12.5px]" style={{ color: "var(--ink-2)" }}>
                    {t("restore.dryRunPackagesSummary", {
                      count: dryRun.selected_package_count,
                      runtimes: dryRun.include_runtimes ? t("restore.enabled") : t("restore.disabled"),
                    })}
                  </div>

                  {hasLowRestoreSpace && targetSystemDrive && (
                    <section
                      role="alert"
                      className="rounded-[10px] border p-3.5 space-y-2"
                      style={{ backgroundColor: "var(--warn-soft)", borderColor: "var(--warn-border)" }}
                    >
                      <div className="flex items-center gap-2 font-semibold" style={{ color: "var(--warn-fg)" }}>
                        <AlertTriangle size={16} aria-hidden="true" />
                        <span>{t("restore.lowSpaceTitle")}</span>
                      </div>
                      <p className="text-[12px]" style={{ color: "var(--ink-1)" }}>
                        {t("restore.lowSpaceBody", {
                          required: formatBytes(dryRun.report.total_bytes, i18n.language),
                          available: formatBytes(targetSystemDrive.free_bytes, i18n.language),
                          drive: targetSystemDrive.drive_letter,
                        })}
                      </p>
                      <label
                        htmlFor={lowSpaceOverrideId}
                        className="flex cursor-pointer items-center gap-2 pt-0.5 text-[12px] font-medium"
                        style={{ color: "var(--ink-1)" }}
                      >
                        <input
                          id={lowSpaceOverrideId}
                          type="checkbox"
                          checked={allowLowSpaceRestore}
                          onChange={(event) => setAllowLowSpaceRestore(event.target.checked)}
                          className="h-4 w-4 accent-[var(--acc-bg)]"
                        />
                        <span>{t("restore.lowSpaceOverrideLabel")}</span>
                      </label>
                    </section>
                  )}

                  {hasConflicts && (
                    <section
                      role="alert"
                      className="rounded-[10px] border p-3.5 space-y-2"
                      style={{ backgroundColor: "var(--err-soft)", borderColor: "var(--err-border)" }}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2 font-semibold" style={{ color: "var(--err-fg)" }}>
                          <ShieldAlert size={16} aria-hidden="true" />
                          <span>{t("restore.conflictBannerTitle")}</span>
                        </div>
                        <button
                          type="button"
                          className="rc-btn rc-btn-sm"
                          disabled={recheckingProcesses}
                          onClick={() => void handleRecheckProcesses()}
                        >
                          <RefreshCw
                            size={13}
                            aria-hidden="true"
                            className={recheckingProcesses ? "animate-spin" : undefined}
                          />
                          {t("restore.recheckProcesses")}
                        </button>
                      </div>
                      <p className="text-[12px]" style={{ color: "var(--ink-1)" }}>
                        {t("restore.conflictBannerBody")}
                      </p>
                      <div className="flex flex-wrap gap-1.5">
                        {dryRun.report.conflicting_processes.map((proc) => {
                          const display = formatProcessDisplayName(proc);
                          return (
                            <span
                              key={proc}
                              className="rc-badge rc-badge-err"
                              title={display.rawName ?? undefined}
                            >
                              {display.label}
                            </span>
                          );
                        })}
                      </div>
                    </section>
                  )}

                  <div className="space-y-2">
                    {visibleDiffGroups.map((group) => {
                      const expanded = expandedDiffGroups.has(group.key);
                      return (
                        <section key={group.key} className="rc-panel overflow-hidden">
                          <button
                            type="button"
                            aria-expanded={expanded}
                            onClick={() => toggleDiffGroup(group.key)}
                            className="flex w-full items-center justify-between gap-2 border-0 px-3.5 py-2.5 text-left"
                            style={{ backgroundColor: "var(--bg-raised)", cursor: "pointer" }}
                          >
                            <div className="flex items-center gap-2">
                              <ChevronRight
                                size={14}
                                aria-hidden="true"
                                className={`shrink-0 transition-transform duration-150 ${expanded ? "rotate-90" : ""}`}
                              />
                              <span className="text-[12.5px] font-semibold" style={{ color: "var(--ink-1)" }}>
                                {group.title}
                              </span>
                            </div>
                            <span className={`rc-badge tabular ${group.badgeClass}`}>
                              {group.items.length}
                            </span>
                          </button>

                          {expanded && (() => {
                            const visibleLimit = diffGroupLimits[group.key] ?? DIFF_GROUP_PAGE_SIZE;
                            const visibleItems = group.items.slice(0, visibleLimit);
                            const remaining = group.items.length - visibleItems.length;
                            return (
                              <div>
                                <ul className="divide-y" style={{ borderColor: "var(--line-1)" }}>
                                  {visibleItems.map((item) => (
                                    <li
                                      key={`${group.key}-${item.entry_id}`}
                                      className="rc-virtual-row flex flex-wrap items-center justify-between gap-2 px-3.5 py-2 text-[12px]"
                                      style={{ borderColor: "var(--line-1)" }}
                                    >
                                      <div className="min-w-0">
                                        <div className="font-medium" style={{ color: "var(--ink-1)" }}>
                                          {item.item_name}
                                        </div>
                                        <MiddleEllipsisPath path={item.resolved_target} maxChars={62} />
                                        {item.reason && (
                                          <div className="text-[12px]" style={{ color: "var(--ink-3)" }}>
                                            {item.reason}
                                          </div>
                                        )}
                                      </div>
                                      <span className="tabular text-[12px]" style={{ color: "var(--ink-2)" }}>
                                        {formatBytes(item.size_bytes, i18n.language)}
                                      </span>
                                    </li>
                                  ))}
                                </ul>
                                {remaining > 0 && (
                                  <div
                                    className="flex justify-center border-t p-2"
                                    style={{ borderColor: "var(--line-1)", backgroundColor: "var(--bg-raised)" }}
                                  >
                                    <button
                                      type="button"
                                      className="rc-btn h-7 px-3 text-[12px]"
                                      onClick={() =>
                                        setDiffGroupLimits((prev) => ({
                                          ...prev,
                                          [group.key]: visibleLimit + DIFF_GROUP_PAGE_SIZE,
                                        }))
                                      }
                                    >
                                      {t("restore.showMoreDiffRows", {
                                        count: Math.min(DIFF_GROUP_PAGE_SIZE, remaining),
                                        remaining,
                                      })}
                                    </button>
                                  </div>
                                )}
                              </div>
                            );
                          })()}
                        </section>
                      );
                    })}
                    {hiddenDiffGroupCount > 0 && (
                      <div className="px-1 text-[12px]" style={{ color: "var(--ink-3)" }}>
                        {t("restore.zeroChangesHidden", { count: hiddenDiffGroupCount })}
                      </div>
                    )}
                  </div>
                </>
                );
              })()}

              {execState === "running" && (() => {
                const activePhaseLabel =
                  restoreProgress && restoreProgress.stage !== "preparing" && restoreProgress.phase > 0
                    ? t(`phases.${restoreProgress.phase}`)
                    : t("phases.0", { defaultValue: "Preparing restore" });
                return (
                <section className="rc-panel space-y-3 p-4">
                  <div className="flex items-center justify-between gap-3">
                    <div className="flex items-center gap-2">
                      <Loader2 size={16} aria-hidden="true" className="animate-spin" style={{ color: "var(--acc-fg)" }} />
                      <h2 className="text-[14px] font-semibold" style={{ color: "var(--ink-1)" }}>
                        {t("restore.restoringTitle")}
                      </h2>
                    </div>
                    <button
                      type="button"
                      className="rc-btn rc-btn-err rc-btn-sm"
                      disabled={cancelling}
                      onClick={() => setCancelModalOpen(true)}
                    >
                      {cancelling ? t("restore.cancellingBtn") : t("app.cancel")}
                    </button>
                  </div>

                  {cancelWarning && (
                    <div
                      role="alert"
                      className="flex items-center gap-2 rounded-[7px] border px-3 py-2 text-[12px]"
                      style={{
                        backgroundColor: "var(--warn-soft)",
                        borderColor: "var(--warn-border)",
                        color: "var(--warn-fg)",
                      }}
                    >
                      <AlertTriangle size={14} aria-hidden="true" className="shrink-0" />
                      <span>{cancelWarning}</span>
                    </div>
                  )}

                  <div className="sr-only" aria-live="polite">
                    {activePhaseLabel}
                  </div>

                  <div
                    role="progressbar"
                    aria-label={t("restore.restoringTitle")}
                    aria-valuemin={0}
                    aria-valuemax={100}
                    aria-valuenow={restorePercent}
                    className="h-2.5 w-full overflow-hidden rounded-full"
                    style={{ backgroundColor: "var(--bg-raised)" }}
                  >
                    <div
                      className="h-full w-full origin-left rounded-full transition-transform duration-200"
                      style={{
                        transform: `scaleX(${restorePercent / 100})`,
                        backgroundColor: "var(--acc-fill)",
                      }}
                    />
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 text-[12.5px]" style={{ color: "var(--ink-2)" }}>
                    <span className="tabular">
                      {restoreProgress
                        ? restoreProgress.stage === "preparing" || restoreProgress.phase === 0
                          ? activePhaseLabel
                          : `${restorePercent}% · ${t("restore.progressDetail", {
                              phase: restoreProgress.phase,
                              phaseName: activePhaseLabel,
                              item: restoreProgress.current_item,
                              processed: restoreProgress.files_processed,
                              total: restoreProgress.total_files,
                            })} · ${formatBytes(restoreProgress.bytes_processed, i18n.language)}`
                        : t("app.loading")}
                    </span>
                    {restoreProgress?.current_target && (
                      <MiddleEllipsisPath path={restoreProgress.current_target} maxChars={52} />
                    )}
                  </div>
                </section>
                );
              })()}

              {execState === "cancelled" && (
                <section
                  role="alert"
                  className="rounded-[10px] border p-4 space-y-3"
                  style={{ backgroundColor: "var(--warn-soft)", borderColor: "var(--warn-border)" }}
                >
                  <div className="flex items-center gap-2 font-semibold" style={{ color: "var(--warn-fg)" }}>
                    <AlertTriangle size={16} aria-hidden="true" />
                    <span>{t("restore.restoreCancelledTitle")}</span>
                  </div>
                  <p className="text-[12.5px]" style={{ color: "var(--ink-1)" }}>
                    {t("restore.restoreCancelledBody")}
                  </p>
                  <div className="flex flex-wrap gap-2">
                    <button type="button" className="rc-btn" onClick={() => setStep(2)}>
                      {t("restore.backInspect")}
                    </button>
                    <button type="button" className="rc-btn" onClick={onOpenRollback}>
                      {t("restore.openRollbackBtn")}
                    </button>
                    <button
                      type="button"
                      className="rc-btn rc-btn-primary"
                      onClick={() => void handleExecuteRestore()}
                    >
                      {t("app.retry")}
                    </button>
                  </div>
                </section>
              )}

              {execState === "error" && (
                <section
                  role="alert"
                  className="rounded-[10px] border p-4 space-y-3"
                  style={{ backgroundColor: "var(--err-soft)", borderColor: "var(--err-border)" }}
                >
                  <div className="flex items-center gap-2 font-semibold" style={{ color: "var(--err-fg)" }}>
                    <AlertTriangle size={16} aria-hidden="true" />
                    <span>{t("restore.restoreErrorTitle")}</span>
                  </div>
                  {restoreError && (
                    <p className="text-[12.5px]" style={{ color: "var(--ink-1)" }}>
                      {restoreError.message}
                    </p>
                  )}
                  <div className="flex flex-wrap gap-2">
                    <button type="button" className="rc-btn" onClick={() => setStep(2)}>
                      {t("restore.backInspect")}
                    </button>
                    <button type="button" className="rc-btn" onClick={onOpenRollback}>
                      {t("restore.openRollbackBtn")}
                    </button>
                    <button
                      type="button"
                      className="rc-btn rc-btn-primary"
                      onClick={() => void handleExecuteRestore()}
                    >
                      {t("app.retry")}
                    </button>
                  </div>
                </section>
              )}

              {execState === "done" && restoreResponse && (() => {
                const failedPackages = restoreResponse.package_report?.failed ?? [];
                const hasWarnings =
                  failedPackages.length > 0 ||
                  restoreResponse.elevated_warnings.length > 0 ||
                  restoreResponse.skipped_admin_items.length > 0;
                return (
                <>
                  <section
                    role={failedPackages.length > 0 ? "alert" : "status"}
                    aria-live="polite"
                    className="rounded-[10px] border p-4 space-y-3"
                    style={
                      failedPackages.length > 0
                        ? { backgroundColor: "var(--err-soft)", borderColor: "var(--err-border)" }
                        : hasWarnings
                          ? { backgroundColor: "var(--warn-soft)", borderColor: "var(--warn-border)" }
                          : { backgroundColor: "var(--ok-soft)", borderColor: "var(--ok-border)" }
                    }
                  >
                    <div className="flex items-center gap-2">
                      {hasWarnings ? (
                        <AlertTriangle
                          size={18}
                          aria-hidden="true"
                          style={{ color: failedPackages.length > 0 ? "var(--err-fg)" : "var(--warn-fg)" }}
                        />
                      ) : (
                        <CheckCircle2 size={18} aria-hidden="true" style={{ color: "var(--ok-fg)" }} />
                      )}
                      <h2
                        className="text-[15px] font-semibold"
                        style={{
                          color: failedPackages.length > 0
                            ? "var(--err-fg)"
                            : hasWarnings
                              ? "var(--warn-fg)"
                              : "var(--ok-fg)",
                        }}
                      >
                        {hasWarnings ? t("restore.restoreDoneWithWarnings") : t("restore.restoreDoneTitle")}
                      </h2>
                    </div>

                    <dl className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                      <div className="rc-panel p-2.5">
                        <dt className="text-[12px]" style={{ color: "var(--ink-3)" }}>
                          {t("restore.restoreCreated")}
                        </dt>
                        <dd className="tabular mt-0.5 font-semibold" style={{ color: "var(--ink-1)" }}>
                          {restoreResponse.result.created_files}
                        </dd>
                      </div>
                      <div className="rc-panel p-2.5">
                        <dt className="text-[12px]" style={{ color: "var(--ink-3)" }}>
                          {t("restore.restoreOverwritten")}
                        </dt>
                        <dd className="tabular mt-0.5 font-semibold" style={{ color: "var(--ink-1)" }}>
                          {restoreResponse.result.overwritten_files}
                        </dd>
                      </div>
                      <div className="rc-panel p-2.5">
                        <dt className="text-[12px]" style={{ color: "var(--ink-3)" }}>
                          {t("restore.restorePendingAdded")}
                        </dt>
                        <dd className="tabular mt-0.5 font-semibold" style={{ color: "var(--ink-1)" }}>
                          {restoreResponse.pending_count_added}
                        </dd>
                      </div>
                      <div className="rc-panel p-2.5">
                        <dt className="text-[12px]" style={{ color: "var(--ink-3)" }}>
                          {t("restore.restoreSkippedAdmin")}
                        </dt>
                        <dd className="tabular mt-0.5 font-semibold" style={{ color: "var(--ink-1)" }}>
                          {restoreResponse.result.skipped_admin}
                        </dd>
                      </div>
                    </dl>

                    <div className="space-y-1.5">
                      <button
                        type="button"
                        aria-expanded={doneDetailsOpen}
                        className="rc-btn rc-btn-ghost rc-btn-xs -ms-1.5"
                        onClick={() => setDoneDetailsOpen((prev) => !prev)}
                      >
                        <ChevronRight
                          size={13}
                          aria-hidden="true"
                          className={`transition-transform duration-150 ${doneDetailsOpen ? "rotate-90" : ""}`}
                        />
                        {doneDetailsOpen
                          ? t("rollback.hideTechnicalDetails")
                          : t("rollback.showTechnicalDetails")}
                      </button>
                      {doneDetailsOpen && (
                        <div
                          className="flex flex-wrap items-center gap-2 rounded-[7px] border px-2.5 py-2 text-[12px]"
                          style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--line-1)" }}
                        >
                          <span style={{ color: "var(--ink-3)" }}>{t("restore.restoreSessionId")}:</span>
                          <span className="font-mono-code font-medium" style={{ color: "var(--ink-1)" }}>
                            {restoreResponse.result.session_id}
                          </span>
                        </div>
                      )}
                    </div>

                    {failedPackages.length > 0 && (
                      <div className="space-y-1.5">
                        <div className="text-[12px] font-semibold" style={{ color: "var(--err-fg)" }}>
                          {t("restore.packageFailuresTitle", { count: failedPackages.length })}
                        </div>
                        <ul
                          className="max-h-[160px] space-y-1 overflow-y-auto rounded-[7px] border p-2.5 text-[12px]"
                          style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--line-1)" }}
                        >
                          {failedPackages.map((pkg, idx) => (
                            <li key={`${pkg.id}-${idx}`} className="flex flex-wrap items-center gap-2">
                              <span className="rc-badge rc-badge-neutral">{t(`sources.${pkg.source}`)}</span>
                              <span className="font-mono-code font-medium" style={{ color: "var(--ink-1)" }}>
                                {pkg.id}
                              </span>
                              <span style={{ color: "var(--err-fg)" }}>{pkg.error}</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {restoreResponse.elevated_warnings.length > 0 && (
                      <div className="space-y-1.5">
                        <div className="text-[12px] font-semibold" style={{ color: "var(--warn-fg)" }}>
                          {t("restore.elevatedWarningsTitle", { count: restoreResponse.elevated_warnings.length })}
                        </div>
                        <ul
                          className="max-h-[140px] space-y-1 overflow-y-auto rounded-[7px] border p-2.5 text-[12px]"
                          style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--line-1)", color: "var(--ink-1)" }}
                        >
                          {restoreResponse.elevated_warnings.map((warning, idx) => (
                            <li key={idx}>{warning}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {restoreResponse.skipped_admin_items.length > 0 && (
                      <div className="space-y-1.5">
                        <div className="text-[12px] font-semibold" style={{ color: "var(--warn-fg)" }}>
                          {t("restore.skippedAdminTitle", { count: restoreResponse.skipped_admin_items.length })}
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {restoreResponse.skipped_admin_items.map((item, idx) => (
                            <span key={`${item}-${idx}`} className="rc-badge rc-badge-warn">
                              {item}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}

                    <div className="flex flex-wrap items-center gap-2">
                      {restoreResponse.pending_count_added > 0 && (
                        <button type="button" className="rc-btn" onClick={onOpenPending}>
                          {t("restore.openPendingBtn")}
                        </button>
                      )}
                      <button type="button" className="rc-btn" onClick={onOpenRollback}>
                        {t("restore.openRollbackBtn")}
                      </button>
                      <button type="button" className="rc-btn rc-btn-primary ms-auto" onClick={onExit}>
                        {t("restore.doneHome")}
                      </button>
                    </div>
                  </section>

                  {restoredChromiumOnRun && (
                    <section className="rc-panel space-y-2.5 p-4">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <h3 className="text-[13.5px] font-semibold" style={{ color: "var(--ink-1)" }}>
                          {t("restore.chromiumChecklistTitle")}
                        </h3>
                        <button
                          type="button"
                          className="rc-btn rc-btn-soft-acc rc-btn-sm"
                          onClick={() => void handleOpenBackupFolder()}
                        >
                          <FolderOpen size={13} aria-hidden="true" />
                          {t("restore.openBackupFolder")}
                        </button>
                      </div>
                      {openFolderError && (
                        <div className="text-[12px] font-medium" style={{ color: "var(--err-fg)" }}>
                          {openFolderError}
                        </div>
                      )}
                      <p className="text-[12px]" style={{ color: "var(--ink-2)" }}>
                        {t("restore.chromiumChecklistBody")}
                      </p>
                      <div className="space-y-2 pt-1">
                        {[1, 2, 3].map((stepIdx) => (
                          <label key={stepIdx} className="flex cursor-pointer items-center gap-2.5 text-[12.5px]">
                            <input
                              type="checkbox"
                              checked={Boolean(chromiumSteps[stepIdx])}
                              onChange={(event) =>
                                setChromiumSteps((prev) => ({ ...prev, [stepIdx]: event.target.checked }))
                              }
                              className="h-4 w-4 accent-[var(--acc-bg)]"
                            />
                            <span style={{ color: chromiumSteps[stepIdx] ? "var(--ink-3)" : "var(--ink-1)" }}>
                              {t(`restore.chromiumStep${stepIdx}`)}
                            </span>
                          </label>
                        ))}
                      </div>
                    </section>
                  )}
                </>
                );
              })()}
            </div>
          </div>

          {execState === "idle" && (
            <footer
              className="flex h-12 shrink-0 items-center justify-between gap-3 border-t px-4"
              style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--line-1)" }}
            >
              <button type="button" className="rc-btn h-8 shrink-0" onClick={() => setStep(2)}>
                {t("restore.backInspect")}
              </button>
              <div className="flex min-w-0 items-center gap-3">
                {hasConflicts ? (
                  <span className="truncate text-[12px] font-medium" style={{ color: "var(--err-fg)" }}>
                    {t("restore.disabledConflictHint")}
                  </span>
                ) : restoreBlockedByLowSpace ? (
                  <span className="truncate text-[12px] font-medium" style={{ color: "var(--warn-fg)" }}>
                    {t("restore.disabledLowSpaceHint")}
                  </span>
                ) : null}
                <button
                  type="button"
                  className="rc-btn rc-btn-primary h-8 shrink-0 px-4"
                  disabled={dryRunLoading || !dryRun || hasConflicts || restoreBlockedByLowSpace}
                  onClick={() => void handleExecuteRestore()}
                >
                  {t("restore.startRestoreCta")}
                </button>
              </div>
            </footer>
          )}
        </div>
      )}
      </main>

      <AppPickerDrawer
        open={appPickerOpen}
        packages={inspection?.manifest?.packages ?? []}
        selectedPackageIds={selectedPackageIds}
        includeEssentialRuntimes={includeRuntimes}
        onCancel={() => setAppPickerOpen(false)}
        onSave={(ids, runtimes) => {
          setSelectedPackageIds(ids);
          setIncludeRuntimes(runtimes);
          setAppPickerOpen(false);
        }}
      />

      <HardwareReportDrawer
        open={hardwareDrawerOpen}
        summary={currentHardwareSummary}
        drivers={inspection?.manifest?.hardware_drivers ?? []}
        isSourceBackup={true}
        onClose={() => setHardwareDrawerOpen(false)}
      />

      <Modal
        open={Boolean(pendingRiskItem)}
        title={t("restore.osRiskModalTitle", {
          targetOs: pendingRiskItem?.os_compat === "win11_only" ? "Windows 11" : "Windows 10",
          currentOs: inspection ? getWindowsOsLabel(inspection.current_os) : "Windows 11",
        })}
        onClose={() => setPendingRiskItem(null)}
        footer={
          <>
            <button type="button" className="rc-btn" onClick={() => setPendingRiskItem(null)}>
              {t("app.cancel")}
            </button>
            <button type="button" className="rc-btn rc-btn-err" onClick={confirmEnableRiskItem}>
              {t("restore.osRiskConfirm")}
            </button>
          </>
        }
      >
        <div className="flex items-start gap-2.5 text-[13px]" style={{ color: "var(--ink-1)" }}>
          <AlertTriangle size={18} aria-hidden="true" className="mt-0.5 shrink-0" style={{ color: "var(--warn-fg)" }} />
          <p>
            {t("restore.osRiskModalBody", {
              name: pendingRiskItem?.item_name ?? "",
              compatTag: t(
                `restore.osCompatLabels.${
                  pendingRiskItem?.os_compat === "common"
                    ? "both"
                    : (pendingRiskItem?.os_compat ?? "win10_only")
                }`,
              ),
              targetOs: pendingRiskItem?.os_compat === "win11_only" ? "Windows 11" : "Windows 10",
              currentOs: inspection ? getWindowsOsLabel(inspection.current_os) : "Windows 11",
            })}
          </p>
        </div>
      </Modal>

      <Modal
        open={cancelModalOpen}
        title={t("restore.cancelRestoreTitle")}
        onClose={() => setCancelModalOpen(false)}
        footer={
          <>
            <button type="button" className="rc-btn" onClick={() => setCancelModalOpen(false)}>
              {t("common.keepRunning")}
            </button>
            <button
              type="button"
              className="rc-btn rc-btn-err"
              onClick={() => void handleConfirmCancelRestore()}
            >
              {t("restore.cancelRestoreCta")}
            </button>
          </>
        }
      >
        <p className="text-[13px]" style={{ color: "var(--ink-2)" }}>
          {t("restore.cancelRestoreBody")}
        </p>
      </Modal>

      <Modal
        open={exitModalOpen}
        title={t("restore.exitConfirmTitle")}
        preventEscape={exiting}
        onClose={() => {
          if (!exiting) {
            setExitModalOpen(false);
          }
        }}
        footer={
          <>
            <button
              type="button"
              className="rc-btn"
              disabled={exiting}
              onClick={() => setExitModalOpen(false)}
            >
              {t("app.cancel")}
            </button>
            <button
              type="button"
              className="rc-btn rc-btn-err"
              disabled={exiting}
              onClick={() => void handleConfirmExit()}
            >
              {t("restore.exitConfirmCta")}
            </button>
          </>
        }
      >
        <div className="flex items-start gap-2.5 text-[13px]" style={{ color: "var(--ink-2)" }}>
          <ShieldAlert size={16} aria-hidden="true" className="mt-0.5 shrink-0" style={{ color: "var(--warn-fg)" }} />
          <p>
            {execState === "running"
              ? t("restore.exitConfirmRunning")
              : t("restore.exitConfirmIdle")}
          </p>
        </div>
      </Modal>
    </div>
  );
}
