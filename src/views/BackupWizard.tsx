import {
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactNode,
} from "react";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Cloud,
  Code2,
  Copy,
  Cpu,
  FolderOpen,
  FolderPlus,
  Gamepad2,
  Globe,
  HardDrive,
  Info,
  KeyRound,
  ListChecks,
  Loader2,
  Package,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Usb,
  Wifi,
  Wrench,
  X,
  XCircle,
  type LucideIcon,
} from "lucide-react";
import type {
  BackupProgressEvent,
  DiscoveredItem,
  GuiBackupResponse,
  ItemCategory,
  LockingProcess,
  RunningProcess,
  ScanProgressEvent,
  ScanResult,
} from "../types/reclaim";
import {
  ALL_CATEGORIES,
  formatBytes,
  formatDuration,
  formatSoftPathToken,
  normalizePathForMatch,
  parseIpcError,
} from "../lib/format";
import {
  cancelActiveOperation,
  checkLockingProcesses,
  getSystemSummary,
  listenBackupProgress,
  listenScanProgress,
  openFolderInExplorer,
  pickFolderDialog,
  scanEnvironment,
  startBackup,
  validateRecoveryKeyCardPath,
} from "../lib/tauri";
import { TriStateCheckbox, type TriState } from "../components/TriStateCheckbox";
import { MiddleEllipsisPath } from "../components/MiddleEllipsisPath";
import { Modal } from "../components/Modal";
import { RecoveryKeyCeremony } from "../components/RecoveryKeyCeremony";
import { AppPickerDrawer } from "../components/AppPickerDrawer";

export interface BackupWizardProps {
  onExit: () => void;
  onBackupFinished: () => void;
  onBusyChange?: (busy: boolean) => void;
  topControls?: ReactNode;
}

const CATEGORY_ICONS: Record<ItemCategory, LucideIcon> = {
  apps_toolchains: Package,
  browsers: Globe,
  game_saves: Gamepad2,
  app_settings_mods: Wrench,
  dev_ai: Code2,
  windows_settings: SlidersHorizontal,
  network_vpn: Wifi,
  hardware_drivers: Cpu,
  personal_cloud: FolderOpen,
};

type BackupStep = 1 | 2 | 3;
type SortMode = "size" | "name";
type ExecutionStatus = "idle" | "running" | "complete" | "cancelled" | "failed";

const CHECKLIST_STORAGE_KEY = "reclaim.preFormatChecklist";

const PRE_FORMAT_ITEMS: ReadonlyArray<{
  id: 1 | 2 | 3 | 4 | 5;
  icon: LucideIcon;
}> = [
  { id: 1, icon: HardDrive },
  { id: 2, icon: KeyRound },
  { id: 3, icon: ShieldCheck },
  { id: 4, icon: Cloud },
  { id: 5, icon: Usb },
];

const PROCESS_DISPLAY_NAMES: Record<string, string> = {
  "chrome.exe": "Google Chrome",
  "msedge.exe": "Microsoft Edge",
  "brave.exe": "Brave",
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

function checklistStorageKey(backupDir: string): string {
  return `${CHECKLIST_STORAGE_KEY}:${backupDir}`;
}

function loadPersistedChecklist(backupDir: string): Record<number, boolean> {
  if (!backupDir) {
    return {};
  }
  try {
    const raw = window.localStorage.getItem(checklistStorageKey(backupDir));
    if (!raw) {
      return {};
    }
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    const out: Record<number, boolean> = {};
    for (const key of [1, 2, 3, 4, 5]) {
      if (parsed[String(key)] === true) {
        out[key] = true;
      }
    }
    return out;
  } catch {
    return {};
  }
}

function persistChecklist(backupDir: string, next: Record<number, boolean>): void {
  if (!backupDir) {
    return;
  }
  try {
    window.localStorage.setItem(checklistStorageKey(backupDir), JSON.stringify(next));
  } catch {
    return;
  }
}

const COPY_SELF_OVERHEAD_BYTES = 64 * 1024 * 1024;
const ENCRYPTION_MIN_OVERHEAD_BYTES = 4 * 1024 * 1024;

export function BackupWizard({
  onExit,
  onBackupFinished,
  onBusyChange,
  topControls,
}: BackupWizardProps) {
  const { t, i18n } = useTranslation();
  const onBusyChangeRef = useRef(onBusyChange);
  onBusyChangeRef.current = onBusyChange;
  const searchRef = useRef<HTMLInputElement>(null);
  const scanOptionsRef = useRef<HTMLDivElement>(null);
  const scanOptionsTriggerRef = useRef<HTMLButtonElement>(null);
  const scanOptionsDialogRef = useRef<HTMLDivElement>(null);
  const hasUserPickedCategoryRef = useRef(false);
  const hasInitializedSelectionRef = useRef(false);
  const prevScanItemsRef = useRef<DiscoveredItem[]>([]);
  const scanReqIdRef = useRef(0);
  const startingBackupRef = useRef(false);
  const activeBackupPromiseRef = useRef<Promise<unknown> | null>(null);
  const pickingFolderRef = useRef(false);
  const destinationDriveRef = useRef("");
  const customFoldersRef = useRef<string[]>([]);
  const extraEnvRootsRef = useRef<string[]>([]);
  const steamScreenshotCapMbRef = useRef(50);
  const pathCopiedTimerRef = useRef<number | null>(null);
  const mountedRef = useRef(true);
  const runStartedAtRef = useRef<number | null>(null);
  const noteId = useId();
  const copySelfId = useId();
  const verifyId = useId();
  const steamCapId = useId();
  const allowSysDiskId = useId();

  const [step, setStep] = useState<BackupStep>(1);
  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [scanning, setScanning] = useState(true);
  const [scanProgress, setScanProgress] = useState<ScanProgressEvent | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);

  const [activeCategory, setActiveCategory] = useState<ItemCategory>("personal_cloud");
  const [selectedItemIds, setSelectedItemIds] = useState<Set<string>>(() => new Set());
  const [selectedPackageIds, setSelectedPackageIds] = useState<string[]>([]);
  const [includeEssentialRuntimes, setIncludeEssentialRuntimes] = useState(true);
  const [focusedItemId, setFocusedItemId] = useState<string | null>(null);

  const [searchQuery, setSearchQuery] = useState("");
  const [sortMode, setSortMode] = useState<SortMode>("size");
  const [selectedOnly, setSelectedOnly] = useState(false);

  const [customFolders, setCustomFolders] = useState<string[]>([]);
  const [extraEnvRoots, setExtraEnvRoots] = useState<string[]>([]);
  const [steamScreenshotCapMb, setSteamScreenshotCapMb] = useState(50);
  const [scannedSteamCapMb, setScannedSteamCapMb] = useState(50);
  const [appPickerOpen, setAppPickerOpen] = useState(false);

  const [destinationDrive, setDestinationDrive] = useState("");
  const [refreshingDrives, setRefreshingDrives] = useState(false);
  const [refreshDrivesError, setRefreshDrivesError] = useState<string | null>(null);
  const [allowSystemDisk, setAllowSystemDisk] = useState(false);
  const [userNote, setUserNote] = useState("");
  const [copySelf, setCopySelf] = useState(true);
  const [verifyAfter, setVerifyAfter] = useState(true);

  const [encrypt, setEncrypt] = useState(false);
  const [recoveryKey, setRecoveryKey] = useState("");
  const [keyLastFour, setKeyLastFour] = useState("");
  const [keyVerified, setKeyVerified] = useState(false);
  const [keyCopied, setKeyCopied] = useState(false);
  const [keySavedPath, setKeySavedPath] = useState<string | null>(null);
  const [keyExternalSaved, setKeyExternalSaved] = useState(false);
  const [validatedCardPair, setValidatedCardPair] = useState<string | null>(null);
  const [unencryptedAck, setUnencryptedAck] = useState(false);

  const [execStatus, setExecStatus] = useState<ExecutionStatus>("idle");
  const [checkingLocks, setCheckingLocks] = useState(false);
  const [copiedSelfOnRun, setCopiedSelfOnRun] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [progress, setProgress] = useState<BackupProgressEvent | null>(null);
  const [logs, setLogs] = useState<string[]>([]);
  const [showLog, setShowLog] = useState(false);
  const [backupResponse, setBackupResponse] = useState<GuiBackupResponse | null>(null);
  const [execError, setExecError] = useState<string | null>(null);
  const [checklist, setChecklist] = useState<Record<number, boolean>>({});

  const [lockedModal, setLockedModal] = useState<{
    running: RunningProcess[];
    locking: LockingProcess[];
  } | null>(null);
  const [exitModalOpen, setExitModalOpen] = useState(false);
  const [exiting, setExiting] = useState(false);
  const [cancelModalOpen, setCancelModalOpen] = useState(false);
  const [hasUserChangedSelection, setHasUserChangedSelection] = useState(false);
  const [dpapiBannerDismissed, setDpapiBannerDismissed] = useState(false);
  const [scanOptionsOpen, setScanOptionsOpen] = useState(false);
  const [pathCopied, setPathCopied] = useState(false);
  const [openFolderError, setOpenFolderError] = useState<string | null>(null);

  destinationDriveRef.current = destinationDrive;
  customFoldersRef.current = customFolders;
  extraEnvRootsRef.current = extraEnvRoots;
  steamScreenshotCapMbRef.current = steamScreenshotCapMb;

  const isWizardBusy = scanning || checkingLocks || execStatus === "running" || exiting;

  useEffect(() => {
    onBusyChangeRef.current?.(isWizardBusy);
  }, [isWizardBusy]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      onBusyChangeRef.current?.(false);
      if (pathCopiedTimerRef.current !== null) {
        window.clearTimeout(pathCopiedTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    if (!scanOptionsOpen) {
      return;
    }
    const timer = window.requestAnimationFrame(() => {
      const container = scanOptionsDialogRef.current;
      if (!container) {
        return;
      }
      const firstFocusable = container.querySelector<HTMLElement>(
        'input:not([disabled]), button:not([disabled]), [tabindex]:not([tabindex="-1"])',
      );
      if (firstFocusable) {
        firstFocusable.focus();
      } else {
        container.focus();
      }
    });
    const onPointerDown = (event: MouseEvent) => {
      if (scanOptionsRef.current && !scanOptionsRef.current.contains(event.target as Node)) {
        setScanOptionsOpen(false);
      }
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        setScanOptionsOpen(false);
        scanOptionsTriggerRef.current?.focus();
        return;
      }
      if (event.key === "Tab" && scanOptionsDialogRef.current) {
        const focusables = Array.from(
          scanOptionsDialogRef.current.querySelectorAll<HTMLElement>(
            'input:not([disabled]), button:not([disabled]), [tabindex]:not([tabindex="-1"])',
          ),
        );
        if (focusables.length === 0) {
          return;
        }
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        const active = document.activeElement instanceof HTMLElement ? document.activeElement : null;
        if (event.shiftKey) {
          if (
            !active ||
            active === scanOptionsDialogRef.current ||
            active === first ||
            !scanOptionsDialogRef.current.contains(active)
          ) {
            event.preventDefault();
            last.focus();
          }
        } else if (!active || active === last || !scanOptionsDialogRef.current.contains(active)) {
          event.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener("mousedown", onPointerDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.cancelAnimationFrame(timer);
      window.removeEventListener("mousedown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [scanOptionsOpen]);

  const updateChecklist = (updater: (prev: Record<number, boolean>) => Record<number, boolean>) => {
    setChecklist((prev) => {
      const next = updater(prev);
      if (backupResponse?.backup_dir) {
        persistChecklist(backupResponse.backup_dir, next);
      }
      return next;
    });
  };

  const runScan = async (
    nextFolders: string[],
    nextEnvRoots: string[],
    nextCapMb: number,
  ) => {
    const reqId = ++scanReqIdRef.current;
    setScanning(true);
    setScanProgress(null);
    setScanError(null);
    try {
      const result = await scanEnvironment({
        extraEnvRoots: nextEnvRoots,
        customFolders: nextFolders,
        steamScreenshotCapMb: nextCapMb,
      });
      if (!mountedRef.current || reqId !== scanReqIdRef.current) {
        return;
      }
      setScanResult(result);
      setScannedSteamCapMb(nextCapMb);
      if (!hasUserPickedCategoryRef.current) {
        const hasPersonal = result.items.some((item) => item.category === "personal_cloud");
        if (hasPersonal) {
          setActiveCategory("personal_cloud");
        } else {
          const firstNonEmpty = ALL_CATEGORIES.find((cat) =>
            result.items.some((item) => item.category === cat),
          );
          setActiveCategory(firstNonEmpty ?? "personal_cloud");
        }
      }
      const validIds = new Set(result.items.map((item) => item.id));
      const validPkgKeys = new Set(
        result.packages.entries.map((pkg) => `${pkg.source}:${pkg.id}`),
      );
      if (!hasInitializedSelectionRef.current) {
        hasInitializedSelectionRef.current = true;
        setSelectedItemIds(
          new Set(result.items.filter((item) => item.selected_by_default).map((i) => i.id)),
        );
        setSelectedPackageIds(
          result.packages.entries
            .filter((pkg) => pkg.selected)
            .map((pkg) => `${pkg.source}:${pkg.id}`),
        );
      } else {
        const previousItems = prevScanItemsRef.current;
        const previousIds = new Set(previousItems.map((oldItem) => oldItem.id));
        setSelectedItemIds((prev) => {
          const prevCustomSelectionByPath = new Map<string, boolean>();
          for (const oldItem of previousItems) {
            if (oldItem.id.startsWith("custom_folder_")) {
              const oldPath = oldItem.source_paths[0] ?? oldItem.restore_target;
              if (oldPath) {
                prevCustomSelectionByPath.set(normalizePathForMatch(oldPath), prev.has(oldItem.id));
              }
            }
          }
          const preserved = new Set(
            Array.from(prev).filter((id) => !id.startsWith("custom_folder_") && validIds.has(id)),
          );
          for (const item of result.items) {
            if (item.id.startsWith("custom_folder_")) {
              const itemPath = item.source_paths[0] ?? item.restore_target;
              const normPath = itemPath ? normalizePathForMatch(itemPath) : "";
              const prevChecked = normPath ? prevCustomSelectionByPath.get(normPath) : undefined;
              if (prevChecked === undefined ? item.selected_by_default : prevChecked) {
                preserved.add(item.id);
              }
            } else if (!previousIds.has(item.id) && item.selected_by_default) {
              preserved.add(item.id);
            }
          }
          return preserved;
        });
        setSelectedPackageIds((prev) => prev.filter((key) => validPkgKeys.has(key)));
      }
      prevScanItemsRef.current = result.items;
      setDestinationDrive((prev) => {
        if (prev) {
          return prev;
        }
        const safe = result.drives.find(
          (drive) =>
            !drive.is_system_drive &&
            !drive.same_physical_disk_as_system &&
            drive.physical_disk_number != null,
        );
        return safe?.drive_letter ?? "";
      });
      setFocusedItemId((prev) => prev ?? result.items[0]?.id ?? null);
    } catch (err) {
      if (mountedRef.current && reqId === scanReqIdRef.current) {
        setScanError(parseIpcError(err).message);
      }
    } finally {
      if (mountedRef.current && reqId === scanReqIdRef.current) {
        setScanning(false);
      }
    }
  };

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "f" && step === 1) {
        event.preventDefault();
        searchRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [step]);

  useEffect(() => {
    let disposed = false;
    let unlistenScan: (() => void) | null = null;
    let unlistenBackup: (() => void) | null = null;

    const scanListenerPromise = listenScanProgress((payload) => {
      if (!disposed) {
        setScanProgress(payload);
      }
    })
      .then((fn) => {
        if (disposed) {
          fn();
        } else {
          unlistenScan = fn;
        }
      })
      .catch(() => {});

    void listenBackupProgress((payload) => {
      if (!disposed) {
        setProgress(payload);
        if (payload.current_path) {
          setLogs((prev) => [...prev.slice(-120), `[${payload.stage}] ${payload.current_path}`]);
        }
      }
    })
      .then((fn) => {
        if (disposed) {
          fn();
        } else {
          unlistenBackup = fn;
        }
      })
      .catch(() => {});

    void scanListenerPromise.then(() => {
      if (!disposed) {
        void runScan([], [], 50);
      }
    });

    return () => {
      disposed = true;
      unlistenScan?.();
      unlistenBackup?.();
    };
  }, []);

  const items = scanResult?.items ?? [];

  const selectedItems = useMemo(
    () => items.filter((item) => selectedItemIds.has(item.id)),
    [items, selectedItemIds],
  );

  const selectedTotalBytes = useMemo(
    () => selectedItems.reduce((sum, item) => sum + item.size_bytes, 0),
    [selectedItems],
  );

  const sensitiveSelectedItems = useMemo(
    () => selectedItems.filter((item) => item.sensitivity === "sensitive"),
    [selectedItems],
  );

  const hasSensitiveSelected = sensitiveSelectedItems.length > 0;

  const sensitiveItemNames = useMemo(
    () => sensitiveSelectedItems.map((item) => item.name),
    [sensitiveSelectedItems],
  );

  const hasBrowserSelected = useMemo(
    () => selectedItems.some((item) => item.category === "browsers"),
    [selectedItems],
  );

  const isSearching = searchQuery.trim().length > 0;

  const visibleItems = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const filtered = items.filter((item) => {
      if (!isSearching && item.category !== activeCategory) {
        return false;
      }
      if (selectedOnly && !selectedItemIds.has(item.id)) {
        return false;
      }
      if (!q) {
        return true;
      }
      return (
        item.name.toLowerCase().includes(q) ||
        item.id.toLowerCase().includes(q) ||
        item.source_paths.some((p) => p.toLowerCase().includes(q)) ||
        (item.notes ?? "").toLowerCase().includes(q)
      );
    });
    return [...filtered].sort((a, b) =>
      sortMode === "size" ? b.size_bytes - a.size_bytes : a.name.localeCompare(b.name),
    );
  }, [items, isSearching, activeCategory, selectedOnly, selectedItemIds, searchQuery, sortMode]);

  const focusedItem: DiscoveredItem | null = useMemo(
    () => items.find((item) => item.id === focusedItemId) ?? visibleItems[0] ?? null,
    [items, focusedItemId, visibleItems],
  );

  const categoryStats = useMemo(() => {
    const map = new Map<ItemCategory, { total: number; selected: number; state: TriState }>();
    for (const cat of ALL_CATEGORIES) {
      const catItems = items.filter((i) => i.category === cat);
      const sel = catItems.filter((i) => selectedItemIds.has(i.id)).length;
      const state: TriState =
        catItems.length === 0 || sel === 0
          ? "unchecked"
          : sel === catItems.length
            ? "checked"
            : "indeterminate";
      map.set(cat, { total: catItems.length, selected: sel, state });
    }
    return map;
  }, [items, selectedItemIds]);

  const toggleItem = (id: string) => {
    setHasUserChangedSelection(true);
    setSelectedItemIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  };

  const toggleCategory = (cat: ItemCategory) => {
    const catItems = items.filter((item) => item.category === cat);
    if (catItems.length === 0) {
      return;
    }
    setHasUserChangedSelection(true);
    setSelectedItemIds((prev) => {
      const allSelected = catItems.every((item) => prev.has(item.id));
      const next = new Set(prev);
      for (const item of catItems) {
        if (allSelected) {
          next.delete(item.id);
        } else {
          next.add(item.id);
        }
      }
      return next;
    });
  };

  const selectAllVisible = () => {
    setHasUserChangedSelection(true);
    setSelectedItemIds((prev) => {
      const next = new Set(prev);
      for (const item of visibleItems) {
        next.add(item.id);
      }
      return next;
    });
  };

  const clearAllVisible = () => {
    setHasUserChangedSelection(true);
    setSelectedItemIds((prev) => {
      const next = new Set(prev);
      for (const item of visibleItems) {
        next.delete(item.id);
      }
      return next;
    });
  };

  const focusRowByIndex = (targetIdx: number) => {
    const targetItem = visibleItems[targetIdx];
    if (!targetItem) {
      return;
    }
    setFocusedItemId(targetItem.id);
    const el = document.getElementById(`backup-row-checkbox-${targetItem.id}`);
    el?.focus();
  };

  const handleRowKeyDown = (
    event: ReactKeyboardEvent<HTMLDivElement>,
    idx: number,
    item: DiscoveredItem,
  ) => {
    const target = event.target as HTMLElement;
    const isRowCheckbox = target.id === `backup-row-checkbox-${item.id}`;
    if (target !== event.currentTarget && !isRowCheckbox) {
      return;
    }
    if (event.key === "ArrowDown" && idx < visibleItems.length - 1) {
      event.preventDefault();
      focusRowByIndex(idx + 1);
    } else if (event.key === "ArrowUp" && idx > 0) {
      event.preventDefault();
      focusRowByIndex(idx - 1);
    } else if (event.key === "Home" && visibleItems.length > 0) {
      event.preventDefault();
      focusRowByIndex(0);
    } else if (event.key === "End" && visibleItems.length > 0) {
      event.preventDefault();
      focusRowByIndex(visibleItems.length - 1);
    } else if (event.key === " ") {
      event.preventDefault();
      toggleItem(item.id);
    } else if (event.key === "Enter") {
      event.preventDefault();
      if (item.category === "apps_toolchains") {
        setAppPickerOpen(true);
      } else {
        toggleItem(item.id);
      }
    }
  };

  const handleAddCustomFolder = async () => {
    if (scanning || pickingFolderRef.current) {
      return;
    }
    pickingFolderRef.current = true;
    try {
      const picked = await pickFolderDialog(t("backup.customFolderBtn"));
      if (!picked || !mountedRef.current) {
        return;
      }
      setHasUserChangedSelection(true);
      hasUserPickedCategoryRef.current = true;
      setActiveCategory("personal_cloud");
      setSearchQuery("");
      const next = Array.from(new Set([...customFoldersRef.current, picked]));
      customFoldersRef.current = next;
      setCustomFolders(next);
      await runScan(next, extraEnvRootsRef.current, steamScreenshotCapMbRef.current);
    } finally {
      pickingFolderRef.current = false;
    }
  };

  const handleRemoveCustomFolder = async (folder: string) => {
    if (scanning) {
      return;
    }
    setHasUserChangedSelection(true);
    const next = customFoldersRef.current.filter((entry) => entry !== folder);
    customFoldersRef.current = next;
    setCustomFolders(next);
    await runScan(next, extraEnvRootsRef.current, steamScreenshotCapMbRef.current);
  };

  const handleAddEnvRoot = async () => {
    if (scanning || pickingFolderRef.current) {
      return;
    }
    pickingFolderRef.current = true;
    try {
      const picked = await pickFolderDialog(t("backup.envRootBtn"));
      if (!picked || !mountedRef.current) {
        return;
      }
      setHasUserChangedSelection(true);
      const next = Array.from(new Set([...extraEnvRootsRef.current, picked]));
      extraEnvRootsRef.current = next;
      setExtraEnvRoots(next);
      await runScan(customFoldersRef.current, next, steamScreenshotCapMbRef.current);
    } finally {
      pickingFolderRef.current = false;
    }
  };

  const handleRemoveEnvRoot = async (root: string) => {
    if (scanning) {
      return;
    }
    setHasUserChangedSelection(true);
    const next = extraEnvRootsRef.current.filter((entry) => entry !== root);
    extraEnvRootsRef.current = next;
    setExtraEnvRoots(next);
    await runScan(customFoldersRef.current, next, steamScreenshotCapMbRef.current);
  };

  const handleRefreshDrives = async () => {
    setRefreshingDrives(true);
    setRefreshDrivesError(null);
    try {
      const summary = await getSystemSummary();
      if (!mountedRef.current) {
        return;
      }
      setScanResult((prev) => (prev ? { ...prev, drives: summary.drives } : prev));
      const prevDrive = destinationDriveRef.current;
      const currentDrive = summary.drives.find((d) => d.drive_letter === prevDrive) ?? null;
      const currentIsSafe = Boolean(
        currentDrive &&
          !currentDrive.is_system_drive &&
          !currentDrive.same_physical_disk_as_system &&
          currentDrive.physical_disk_number != null,
      );
      if (!currentIsSafe) {
        const safe = summary.drives.find(
          (drive) =>
            !drive.is_system_drive &&
            !drive.same_physical_disk_as_system &&
            drive.physical_disk_number != null,
        );
        if (safe) {
          setDestinationDrive(safe.drive_letter);
          setAllowSystemDisk(false);
        } else if (!currentDrive) {
          setDestinationDrive("");
          setAllowSystemDisk(false);
        }
      }
    } catch (err) {
      if (mountedRef.current) {
        setRefreshDrivesError(parseIpcError(err).message);
      }
    } finally {
      if (mountedRef.current) {
        setRefreshingDrives(false);
      }
    }
  };

  const safeDriveCount = useMemo(
    () =>
      (scanResult?.drives ?? []).filter(
        (drive) =>
          !drive.is_system_drive &&
          !drive.same_physical_disk_as_system &&
          drive.physical_disk_number != null,
      ).length,
    [scanResult],
  );

  const selectedDriveObj = useMemo(
    () => scanResult?.drives.find((d) => d.drive_letter === destinationDrive) ?? null,
    [scanResult, destinationDrive],
  );

  const driveIsCloud = Boolean(selectedDriveObj && selectedDriveObj.physical_disk_number == null);

  const driveIsUnsafe = Boolean(
    selectedDriveObj &&
      (selectedDriveObj.is_system_drive || selectedDriveObj.same_physical_disk_as_system),
  );

  const requiredBackupBytes = useMemo(() => {
    let total = selectedTotalBytes;
    if (encrypt) {
      total += Math.max(ENCRYPTION_MIN_OVERHEAD_BYTES, Math.ceil(selectedTotalBytes * 0.02));
    }
    if (copySelf) {
      total += COPY_SELF_OVERHEAD_BYTES;
    }
    return total;
  }, [selectedTotalBytes, encrypt, copySelf]);

  const cardOnSelectedDrive = useMemo(() => {
    if (!encrypt || !keySavedPath || !destinationDrive) {
      return false;
    }
    const normCard = keySavedPath.trim().replace(/\//g, "\\").toUpperCase();
    const normDrive = destinationDrive.trim().replace(/[\\/]+$/, "").toUpperCase();
    return normCard === normDrive || normCard.startsWith(`${normDrive}\\`);
  }, [encrypt, keySavedPath, destinationDrive]);

  const currentCardPair =
    encrypt && keySavedPath && destinationDrive ? `${keySavedPath}\0${destinationDrive}` : null;
  const cardValidationPending =
    currentCardPair !== null && validatedCardPair !== currentCardPair;

  useEffect(() => {
    if (!currentCardPair || !keySavedPath || !destinationDrive) {
      setValidatedCardPair(null);
      return;
    }
    let cancelled = false;
    void validateRecoveryKeyCardPath(keySavedPath, `${destinationDrive}\\`)
      .then((validation) => {
        if (cancelled || !mountedRef.current) {
          return;
        }
        if (validation.safe) {
          setValidatedCardPair(currentCardPair);
        } else {
          setValidatedCardPair(null);
        }
      })
      .catch(() => {
        if (!cancelled && mountedRef.current) {
          setValidatedCardPair(null);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [currentCardPair, keySavedPath, destinationDrive]);

  const driveHasEnoughSpace = Boolean(
    selectedDriveObj && selectedDriveObj.free_bytes >= requiredBackupBytes,
  );

  const cardGateBlocked =
    encrypt && !keyExternalSaved && (cardOnSelectedDrive || cardValidationPending);

  const step1Valid = selectedItemIds.size > 0;
  const step2Valid =
    step1Valid &&
    Boolean(selectedDriveObj) &&
    !driveIsCloud &&
    driveHasEnoughSpace &&
    (!driveIsUnsafe || allowSystemDisk) &&
    !cardGateBlocked &&
    (encrypt ? Boolean(recoveryKey.trim()) && keyVerified : !hasSensitiveSelected || unencryptedAck);

  const step2DisabledReason = useMemo(() => {
    if (!step1Valid) {
      return t("backup.disabledReasons.noItems");
    }
    if (!selectedDriveObj) {
      return t("backup.disabledReasons.noDrive");
    }
    if (driveIsCloud) {
      return t("backup.disabledReasons.cloudDrive");
    }
    if (driveIsUnsafe && !allowSystemDisk) {
      return t("backup.disabledReasons.unsafeDrive");
    }
    if (!driveHasEnoughSpace) {
      return t("backup.destLowSpace");
    }
    if (encrypt && cardOnSelectedDrive && !keyExternalSaved) {
      return t("backup.disabledReasons.verifyKey");
    }
    if (encrypt && cardValidationPending && !keyExternalSaved) {
      return t("backup.disabledReasons.validatingKeyCard");
    }
    if (encrypt && (!recoveryKey.trim() || !keyVerified)) {
      return t("backup.disabledReasons.verifyKey");
    }
    if (!encrypt && hasSensitiveSelected && !unencryptedAck) {
      return t("backup.disabledReasons.unencryptedRisk");
    }
    return null;
  }, [
    step1Valid,
    selectedDriveObj,
    driveIsCloud,
    driveIsUnsafe,
    allowSystemDisk,
    driveHasEnoughSpace,
    encrypt,
    cardOnSelectedDrive,
    cardValidationPending,
    keyExternalSaved,
    recoveryKey,
    keyVerified,
    hasSensitiveSelected,
    unencryptedAck,
    t,
  ]);

  const executeBackupRun = async () => {
    if (!selectedDriveObj || execStatus === "running") {
      return;
    }
    const copySelfSnapshot = copySelf;
    runStartedAtRef.current = Date.now();
    setStep(3);
    setExecStatus("running");
    setCopiedSelfOnRun(copySelfSnapshot);
    setCancelling(false);
    setExecError(null);
    setBackupResponse(null);
    setChecklist({});
    setProgress(null);
    setPathCopied(false);
    setOpenFolderError(null);
    setLogs([t("backup.logStarting", { dest: `${selectedDriveObj.drive_letter}\\` })]);

    try {
      const selectedCustomFolderPaths = new Set(
        selectedItems
          .filter((item) => item.id.startsWith("custom_folder_"))
          .flatMap((item) => item.source_paths.map(normalizePathForMatch)),
      );
      const effectiveCustomFolders = customFolders.filter((folder) =>
        selectedCustomFolderPaths.has(normalizePathForMatch(folder)),
      );
      const hasAppsToolchainSelected = selectedItems.some(
        (item) =>
          item.category === "apps_toolchains" ||
          item.id === "apps_packages_inventory",
      );
      const backupPromise = startBackup({
        destination_root: `${selectedDriveObj.drive_letter}\\`,
        selected_item_ids: Array.from(selectedItemIds),
        selected_package_ids: hasAppsToolchainSelected ? selectedPackageIds : [],
        custom_folders: effectiveCustomFolders,
        extra_env_roots: extraEnvRoots,
        include_essential_runtimes: hasAppsToolchainSelected ? includeEssentialRuntimes : false,
        steam_screenshot_cap_mb: steamScreenshotCapMb,
        user_note: userNote.trim() || null,
        encrypt,
        recovery_key: encrypt ? recoveryKey : null,
        copy_self: copySelfSnapshot,
        verify: verifyAfter,
        allow_system_disk: allowSystemDisk,
      });
      activeBackupPromiseRef.current = backupPromise;
      const response = await backupPromise;
      if (!mountedRef.current) {
        return;
      }
      setBackupResponse(response);
      setChecklist(loadPersistedChecklist(response.backup_dir));
      setRecoveryKey("");
      setKeyVerified(false);
      setKeyLastFour("");
      setKeyCopied(false);
      setKeySavedPath(null);
      setKeyExternalSaved(false);
      setCancelling(false);
      setExecStatus("complete");
      onBackupFinished();
    } catch (err) {
      if (!mountedRef.current) {
        return;
      }
      const parsed = parseIpcError(err);
      setCancelling(false);
      if (parsed.code === "cancelled") {
        setExecStatus("cancelled");
      } else {
        setExecError(parsed.message);
        setExecStatus("failed");
      }
    } finally {
      activeBackupPromiseRef.current = null;
    }
  };

  const handleStartBackupClick = async () => {
    if (!step2Valid || startingBackupRef.current || execStatus === "running") {
      return;
    }
    startingBackupRef.current = true;
    setCheckingLocks(true);
    let shouldRunBackup = true;
    try {
      const watchedProcesses = Array.from(
        new Set(selectedItems.flatMap((item) => item.process_names)),
      );
      const samplePaths = selectedItems.flatMap((item) => item.source_paths).slice(0, 12);
      if (watchedProcesses.length > 0 || samplePaths.length > 0) {
        try {
          const result = await checkLockingProcesses(watchedProcesses, samplePaths);
          if (!mountedRef.current) {
            return;
          }
          if (result.running.length > 0 || result.locking.length > 0) {
            setLockedModal(result);
            shouldRunBackup = false;
          }
        } catch {
          shouldRunBackup = true;
        }
      }
      setCheckingLocks(false);
      if (shouldRunBackup && mountedRef.current) {
        await executeBackupRun();
      }
    } finally {
      startingBackupRef.current = false;
      if (mountedRef.current) {
        setCheckingLocks(false);
      }
    }
  };

  const handleRetryLockedCheck = async () => {
    if (checkingLocks || startingBackupRef.current || execStatus === "running") {
      return;
    }
    setLockedModal(null);
    await handleStartBackupClick();
  };

  const handleSkipLockedAndContinue = async () => {
    if (checkingLocks || startingBackupRef.current || execStatus === "running") {
      return;
    }
    startingBackupRef.current = true;
    setLockedModal(null);
    try {
      await executeBackupRun();
    } finally {
      startingBackupRef.current = false;
    }
  };

  const handleExitClick = () => {
    if (
      execStatus === "complete" ||
      (step === 1 && execStatus === "idle" && !hasUserChangedSelection)
    ) {
      onExit();
      return;
    }
    setExitModalOpen(true);
  };

  const handleOpenBackupFolder = async () => {
    if (!backupResponse?.backup_dir) {
      return;
    }
    setOpenFolderError(null);
    try {
      await openFolderInExplorer(backupResponse.backup_dir);
    } catch (err) {
      if (mountedRef.current) {
        setOpenFolderError(parseIpcError(err).message);
      }
    }
  };

  const handleCopyBackupPath = async () => {
    if (!backupResponse?.backup_dir) {
      return;
    }
    try {
      await navigator.clipboard.writeText(backupResponse.backup_dir);
      if (!mountedRef.current) {
        return;
      }
      setPathCopied(true);
      if (pathCopiedTimerRef.current !== null) {
        window.clearTimeout(pathCopiedTimerRef.current);
      }
      pathCopiedTimerRef.current = window.setTimeout(() => {
        if (mountedRef.current) {
          setPathCopied(false);
        }
        pathCopiedTimerRef.current = null;
      }, 2000);
    } catch {
      return;
    }
  };

  const handleConfirmExit = async () => {
    if (exiting) {
      return;
    }
    setExiting(true);
    try {
      if (execStatus === "running") {
        setCancelling(true);
        let cancelAccepted = false;
        try {
          cancelAccepted = await cancelActiveOperation();
        } catch {
          if (mountedRef.current) {
            setCancelling(false);
          }
        }
        const pendingRun = activeBackupPromiseRef.current;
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

  const handleConfirmCancelBackup = async () => {
    setCancelModalOpen(false);
    setCancelling(true);
    try {
      const accepted = await cancelActiveOperation();
      if (!mountedRef.current) {
        return;
      }
      if (!accepted) {
        setCancelling(false);
        setLogs((prev) => [...prev.slice(-120), t("backup.cancelNotActive")]);
      } else {
        setLogs((prev) => [...prev.slice(-120), t("backup.cancellingLog")]);
      }
    } catch (err) {
      if (mountedRef.current) {
        setCancelling(false);
        setExecError(parseIpcError(err).message);
      }
    }
  };

  const deduplicatedLockedProcesses = useMemo(() => {
    if (!lockedModal) {
      return [];
    }
    const byPid = new Map<number, { pid: number; label: string; rawName: string | null }>();
    for (const proc of lockedModal.running) {
      const display = formatProcessDisplayName(proc.name);
      byPid.set(proc.pid, {
        pid: proc.pid,
        label: display.label,
        rawName: display.rawName,
      });
    }
    for (const proc of lockedModal.locking) {
      const existing = byPid.get(proc.pid);
      const display = formatProcessDisplayName(proc.app_name);
      byPid.set(proc.pid, {
        pid: proc.pid,
        label: display.label,
        rawName: existing?.rawName ?? display.rawName,
      });
    }
    const byLabel = new Map<string, { label: string; rawNames: Set<string>; pids: number[] }>();
    for (const entry of byPid.values()) {
      const key = entry.label.toLowerCase();
      const group = byLabel.get(key) ?? { label: entry.label, rawNames: new Set<string>(), pids: [] };
      if (entry.rawName && entry.rawName.toLowerCase() !== entry.label.toLowerCase()) {
        group.rawNames.add(entry.rawName);
      }
      group.pids.push(entry.pid);
      byLabel.set(key, group);
    }
    return Array.from(byLabel.values()).map((group) => ({
      label: group.label,
      detailTitle: [
        ...Array.from(group.rawNames),
        ...group.pids.map((pid) => t("app.pidLabel", { pid })),
      ].join(" · "),
    }));
  }, [lockedModal, t]);

  const progressPercent =
    execStatus === "complete"
      ? 100
      : progress && progress.total_bytes_estimated > 0
        ? Math.min(100, Math.round((progress.bytes_processed / progress.total_bytes_estimated) * 100))
        : progress && progress.total_files_estimated > 0
          ? Math.min(100, Math.round((progress.files_processed / progress.total_files_estimated) * 100))
          : 0;

  const progressSpeedAndEta = useMemo(() => {
    if (!progress || progress.bytes_processed <= 0 || !runStartedAtRef.current) {
      return null;
    }
    const elapsedSec = Math.max(0.5, (Date.now() - runStartedAtRef.current) / 1000);
    const bytesPerSec = progress.bytes_processed / elapsedSec;
    const speedUnit = i18n.language.toLowerCase().startsWith("tr") ? "/sn" : "/s";
    const speedLabel = `${formatBytes(bytesPerSec, i18n.language)}${speedUnit}`;
    if (progress.total_bytes_estimated > progress.bytes_processed && bytesPerSec > 0) {
      const etaSec = (progress.total_bytes_estimated - progress.bytes_processed) / bytesPerSec;
      return `${speedLabel} · ${t("backup.etaLabel", { eta: formatDuration(etaSec, i18n.language) })}`;
    }
    return speedLabel;
  }, [progress, i18n.language, t]);

  const scanPercent = scanProgress ? Math.max(0, Math.min(100, Math.round(scanProgress.percent))) : 0;
  const steamCapStale = scanResult !== null && steamScreenshotCapMb !== scannedSteamCapMb;
  const activeRowId = visibleItems.some((item) => item.id === focusedItemId)
    ? focusedItemId
    : (visibleItems[0]?.id ?? null);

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
            {t("backup.exitWizard")}
          </button>
          <h1
            tabIndex={-1}
            className="truncate text-[13.5px] font-semibold outline-none"
            style={{ color: "var(--ink-1)" }}
          >
            {t("backup.title")}
          </h1>
        </div>

        <nav aria-label={t("backup.stepsNav")} className="flex min-w-0 shrink items-center gap-1 overflow-x-auto">
          {([1, 2, 3] as const).map((stepNum) => {
            const active = step === stepNum;
            const completed = stepNum < step || (stepNum === 3 && execStatus === "complete");
            const canJump =
              execStatus === "complete"
                ? stepNum === 3
                : execStatus !== "running" &&
                  (stepNum === 1 ||
                    (stepNum === 2 && step1Valid) ||
                    (stepNum === 3 && step2Valid && execStatus !== "idle"));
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
                    if (canJump) {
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
                  {t(`backup.step${stepNum}`)}
                </button>
              </div>
            );
          })}
        </nav>

        {topControls && <div className="flex shrink-0 items-center gap-1">{topControls}</div>}
      </header>

      <main id="main-content" className="flex min-h-0 flex-1 flex-col overflow-hidden">
      {step === 1 && (
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
          {!dpapiBannerDismissed && (hasBrowserSelected || activeCategory === "browsers") && (
            <div
              className="flex shrink-0 items-center justify-between gap-2 border-b px-3.5 py-1.5 text-[12px]"
              style={{ backgroundColor: "var(--warn-soft)", borderColor: "var(--warn-border)" }}
            >
              <div className="flex min-w-0 items-center gap-2" style={{ color: "var(--ink-1)" }}>
                <Info size={14} aria-hidden="true" className="shrink-0" style={{ color: "var(--warn-fg)" }} />
                <span>{t("backup.dpapiBanner")}</span>
              </div>
              <button
                type="button"
                aria-label={t("app.close")}
                onClick={() => setDpapiBannerDismissed(true)}
                className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-[6px] border-0 bg-transparent p-0 transition-colors"
                style={{ color: "var(--ink-2)", cursor: "pointer" }}
              >
                <X size={14} aria-hidden="true" />
              </button>
            </div>
          )}

          <div className="flex min-h-0 flex-1 overflow-hidden">
            <aside
              aria-label={t("backup.categoriesNav")}
              className="rc-scroll flex w-[248px] shrink-0 flex-col border-r p-2"
              style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--line-1)" }}
            >
              <div className="space-y-0.5">
                {ALL_CATEGORIES.map((category) => {
                  const stat = categoryStats.get(category) ?? {
                    total: 0,
                    selected: 0,
                    state: "unchecked" as TriState,
                  };
                  const isActive = !isSearching && activeCategory === category;
                  const isEmpty = stat.total === 0;
                  const CategoryIcon = CATEGORY_ICONS[category];
                  return (
                    <div
                      key={category}
                      data-empty={isEmpty ? "true" : undefined}
                      className={
                        isActive
                          ? "flex items-center gap-1.5 rounded-[7px] border border-[var(--acc-border)] bg-[var(--acc-soft)] px-1.5 py-1.5 shadow-[inset_3px_0_0_var(--acc-fg)] transition-colors"
                          : "flex items-center gap-1.5 rounded-[7px] border border-transparent px-1.5 py-1.5 transition-colors hover:bg-[var(--bg-hover)]"
                      }
                    >
                      <TriStateCheckbox
                        state={stat.state}
                        onChange={() => toggleCategory(category)}
                        ariaLabel={t(`categories.${category}`)}
                        disabled={isEmpty}
                      />
                      <button
                        type="button"
                        aria-current={isActive ? "true" : undefined}
                        title={t(`categories.${category}`)}
                        onClick={() => {
                          hasUserPickedCategoryRef.current = true;
                          setActiveCategory(category);
                          if (isSearching) {
                            setSearchQuery("");
                          }
                        }}
                        className="flex min-w-0 flex-1 items-center justify-between gap-1.5 border-0 bg-transparent p-0 text-left"
                        style={{
                          color: isActive ? "var(--acc-fg)" : isEmpty ? "var(--ink-3)" : "var(--ink-1)",
                          cursor: "pointer",
                        }}
                      >
                        <span className="flex min-w-0 items-center gap-1.5">
                          <CategoryIcon
                            size={14}
                            aria-hidden="true"
                            className="shrink-0"
                            style={{ color: isActive ? "var(--acc-fg)" : "var(--ink-3)" }}
                          />
                          <span
                            className={
                              isEmpty && !isActive
                                ? "truncate text-[12.5px] font-normal"
                                : "truncate text-[12.5px] font-medium"
                            }
                          >
                            {t(`categories.${category}`)}
                          </span>
                        </span>
                        <span className="tabular shrink-0 text-[12px]" style={{ color: "var(--ink-3)" }}>
                          {stat.selected}/{stat.total}
                        </span>
                      </button>
                    </div>
                  );
                })}
              </div>

              <div
                className="mt-auto space-y-2 border-t pt-2.5"
                style={{ borderColor: "var(--line-1)" }}
              >
                <div className="flex flex-col gap-1.5">
                  <button
                    type="button"
                    className="rc-btn rc-btn-sm justify-start"
                    disabled={scanning}
                    onClick={() => void handleAddCustomFolder()}
                  >
                    <FolderPlus size={14} aria-hidden="true" />
                    {t("backup.customFolderBtn")}
                  </button>
                </div>

                {customFolders.length > 0 && (
                  <div className="space-y-1.5">
                    <div className="text-[12px]" style={{ color: "var(--ink-3)" }}>
                      {t("backup.customFoldersActive", {
                        count: customFolders.length,
                      })}
                    </div>
                    <div className="flex flex-wrap gap-1">
                      {customFolders.map((folder) => (
                        <span
                          key={`cf-${folder}`}
                          className="rc-badge rc-badge-neutral max-w-full gap-1 py-0.5 pe-0.5"
                          title={folder}
                        >
                          <span className="truncate">{folder.split(/[\\/]/).pop() || folder}</span>
                          <button
                            type="button"
                            disabled={scanning}
                            aria-label={t("backup.removeCustomPath", { path: folder })}
                            onClick={() => void handleRemoveCustomFolder(folder)}
                            className="inline-flex h-6 w-6 min-h-6 shrink-0 items-center justify-center rounded border-0 bg-transparent p-0 disabled:cursor-not-allowed disabled:opacity-45"
                            style={{ color: "var(--ink-2)", cursor: scanning ? "not-allowed" : "pointer" }}
                          >
                            <X size={12} aria-hidden="true" />
                          </button>
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </aside>

            <section className="flex min-h-0 flex-1 flex-col overflow-hidden">
              <div
                className="flex shrink-0 flex-col gap-1.5 border-b px-2.5 py-1.5"
                style={{ backgroundColor: "var(--bg-app)", borderColor: "var(--line-1)" }}
              >
                <div className="flex items-center gap-1.5">
                  <div className="relative min-w-0 flex-1">
                    <Search
                      size={14}
                      aria-hidden="true"
                      className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2"
                      style={{ color: "var(--ink-3)" }}
                    />
                    <input
                      ref={searchRef}
                      type="search"
                      value={searchQuery}
                      onChange={(event) => setSearchQuery(event.target.value)}
                      placeholder={t("backup.searchPlaceholder")}
                      aria-label={t("backup.searchPlaceholder")}
                      className="rc-input min-h-[30px] pl-8 text-[12px]"
                    />
                  </div>

                  <button
                    type="button"
                    className="rc-btn rc-btn-sm shrink-0"
                    onClick={() => setSortMode((prev) => (prev === "size" ? "name" : "size"))}
                  >
                    {sortMode === "size" ? t("backup.sortSize") : t("backup.sortName")}
                  </button>

                  <div ref={scanOptionsRef} className="relative shrink-0">
                    <button
                      ref={scanOptionsTriggerRef}
                      type="button"
                      aria-expanded={scanOptionsOpen}
                      aria-haspopup="dialog"
                      className={
                        scanOptionsOpen
                          ? "rc-btn rc-btn-soft-acc rc-btn-sm"
                          : "rc-btn rc-btn-sm"
                      }
                      onClick={() => setScanOptionsOpen((prev) => !prev)}
                    >
                      <SlidersHorizontal size={13} aria-hidden="true" />
                      <span>{t("backup.scanSettings")}</span>
                      {steamCapStale && (
                        <span
                          aria-hidden="true"
                          className="h-2 w-2 rounded-full"
                          style={{ backgroundColor: "var(--warn-fg)" }}
                        />
                      )}
                    </button>

                    {scanOptionsOpen && (
                      <div
                        ref={scanOptionsDialogRef}
                        role="dialog"
                        aria-label={t("backup.scanSettings")}
                        tabIndex={-1}
                        className="rc-animate-popover absolute right-0 top-full z-30 mt-1.5 w-[264px] space-y-2.5 rounded-[10px] border p-3"
                        style={{
                          backgroundColor: "var(--bg-panel)",
                          borderColor: "var(--line-1)",
                          boxShadow: "var(--shadow-modal)",
                        }}
                      >
                        <div className="space-y-1">
                          <label
                            htmlFor={steamCapId}
                            className="block text-[12px] font-medium"
                            style={{ color: "var(--ink-2)" }}
                          >
                            {t("backup.steamCapLabel")}
                          </label>
                          <input
                            id={steamCapId}
                            type="number"
                            min={0}
                            max={5000}
                            value={steamScreenshotCapMb}
                            onChange={(event) => {
                              setHasUserChangedSelection(true);
                              setSteamScreenshotCapMb(Math.max(0, Number(event.target.value) || 0));
                            }}
                            className="rc-input tabular min-h-[30px] py-0.5 text-[12px]"
                          />
                        </div>
                        {steamCapStale && (
                          <div
                            className="flex items-center justify-between gap-2 rounded-[7px] border px-2.5 py-1.5 text-[12px]"
                            style={{
                              backgroundColor: "var(--warn-soft)",
                              borderColor: "var(--warn-border)",
                              color: "var(--warn-fg)",
                            }}
                          >
                            <span>{t("backup.sizesStaleNotice")}</span>
                            <button
                              type="button"
                              className="rc-btn rc-btn-xs shrink-0"
                              disabled={scanning}
                              onClick={() => {
                                setScanOptionsOpen(false);
                                void runScan(customFolders, extraEnvRoots, steamScreenshotCapMb);
                              }}
                            >
                              {t("backup.rescan")}
                            </button>
                          </div>
                        )}
                      </div>
                    )}
                  </div>

                  <button
                    type="button"
                    className="rc-btn rc-btn-sm shrink-0"
                    disabled={scanning}
                    aria-label={t("backup.rescan")}
                    title={t("backup.rescan")}
                    onClick={() => void runScan(customFolders, extraEnvRoots, steamScreenshotCapMb)}
                  >
                    <RefreshCw size={13} aria-hidden="true" />
                    <span className="hidden lg:inline">{t("backup.rescan")}</span>
                  </button>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-1.5">
                  <button
                    type="button"
                    aria-pressed={selectedOnly}
                    className={
                      selectedOnly
                        ? "rc-btn rc-btn-primary rc-btn-xs shrink-0"
                        : "rc-btn rc-btn-xs shrink-0"
                    }
                    onClick={() => setSelectedOnly((prev) => !prev)}
                  >
                    {t("backup.selectedOnly")}
                  </button>

                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      className="rc-btn rc-btn-xs shrink-0"
                      onClick={selectAllVisible}
                    >
                      {t("backup.selectVisible")}
                    </button>

                    <button
                      type="button"
                      className="rc-btn rc-btn-xs shrink-0"
                      onClick={clearAllVisible}
                    >
                      {t("backup.clearVisible")}
                    </button>
                  </div>
                </div>
              </div>

              {!isSearching && activeCategory === "dev_ai" && (
                <div
                  className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b px-3 py-2"
                  style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--line-1)" }}
                >
                  <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                    <span className="text-[12px]" style={{ color: "var(--ink-2)" }}>
                      {t("backup.envRootTooltip")}
                    </span>
                    {extraEnvRoots.length > 0 && (
                      <div className="flex flex-wrap items-center gap-1">
                        {extraEnvRoots.map((root) => (
                          <span
                            key={`env-${root}`}
                            className="rc-badge rc-badge-acc max-w-full gap-1 py-0.5 pe-0.5"
                            title={root}
                          >
                            <span className="truncate">.env: {root.split(/[\\/]/).pop() || root}</span>
                            <button
                              type="button"
                              disabled={scanning}
                              aria-label={t("backup.removeCustomPath", { path: root })}
                              onClick={() => void handleRemoveEnvRoot(root)}
                              className="inline-flex h-6 w-6 min-h-6 shrink-0 items-center justify-center rounded border-0 bg-transparent p-0 disabled:cursor-not-allowed disabled:opacity-45"
                              style={{ color: "var(--acc-fg)", cursor: scanning ? "not-allowed" : "pointer" }}
                            >
                              <X size={12} aria-hidden="true" />
                            </button>
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                  <button
                    type="button"
                    className="rc-btn rc-btn-sm shrink-0"
                    disabled={scanning}
                    title={t("backup.envRootTooltip")}
                    onClick={() => void handleAddEnvRoot()}
                  >
                    <FolderPlus size={14} aria-hidden="true" />
                    {t("backup.envRootBtn")}
                  </button>
                </div>
              )}

              {isSearching && (
                <div
                  className="flex shrink-0 items-center justify-between gap-2 border-b px-3 py-1.5 text-[12px]"
                  style={{
                    backgroundColor: "var(--acc-soft)",
                    borderColor: "var(--line-1)",
                    color: "var(--acc-fg)",
                  }}
                >
                  <span className="font-medium">
                    {t("backup.searchAcrossAll", { count: visibleItems.length })}
                  </span>
                  <button
                    type="button"
                    className="rc-btn rc-btn-ghost h-6 px-2 text-[12px]"
                    onClick={() => {
                      setSearchQuery("");
                      setSelectedOnly(false);
                    }}
                  >
                    {t("backup.clearFilters")}
                  </button>
                </div>
              )}

              <div className="rc-scroll min-h-0 flex-1 p-2">
                {scanning ? (
                  <div aria-live="polite" className="space-y-2.5 p-4">
                    <div className="flex items-center justify-between gap-2 text-[12.5px]" style={{ color: "var(--ink-2)" }}>
                      <div className="flex items-center gap-2">
                        <Loader2 size={16} aria-hidden="true" className="animate-spin" style={{ color: "var(--acc-fg)" }} />
                        <span>
                          {scanProgress
                            ? scanProgress.stage === "starting"
                              ? t("backup.scanStageStarting", {
                                  defaultValue: "Scanning drives and system configuration…",
                                })
                              : scanProgress.stage === "complete"
                                ? t("backup.scanStageComplete", {
                                    defaultValue: "Scan complete",
                                  })
                                : t("backup.scanStageScanning", {
                                    defaultValue: "Scanning apps, browsers, games, and settings…",
                                  })
                            : t("backup.scanning")}
                        </span>
                      </div>
                      <span className="tabular text-[12px] font-medium" style={{ color: "var(--ink-3)" }}>
                        {scanPercent}%
                      </span>
                    </div>
                    <div
                      role="progressbar"
                      aria-label={t("backup.scanning")}
                      aria-valuemin={0}
                      aria-valuemax={100}
                      aria-valuenow={scanPercent}
                      className="h-2 w-full overflow-hidden rounded-full"
                      style={{ backgroundColor: "var(--bg-raised)" }}
                    >
                      <div
                        className="h-full w-full origin-left rounded-full transition-transform duration-200"
                        style={{
                          transform: `scaleX(${scanPercent / 100})`,
                          backgroundColor: "var(--acc-fill)",
                        }}
                      />
                    </div>
                  </div>
                ) : scanError ? (
                  <div
                    role="alert"
                    className="m-2 flex items-center justify-between gap-3 rounded-[8px] border p-3 text-[12.5px]"
                    style={{
                      backgroundColor: "var(--err-soft)",
                      borderColor: "var(--err-border)",
                      color: "var(--err-fg)",
                    }}
                  >
                    <span>{scanError}</span>
                    <button
                      type="button"
                      className="rc-btn h-7 shrink-0 px-2.5 text-[12px]"
                      onClick={() => void runScan(customFolders, extraEnvRoots, steamScreenshotCapMb)}
                    >
                      <RefreshCw size={14} aria-hidden="true" />
                      {t("common.retry")}
                    </button>
                  </div>
                ) : visibleItems.length === 0 ? (
                  <div className="flex flex-col items-center justify-center gap-2 py-12 text-center">
                    {isSearching || selectedOnly ? (
                      <>
                        <p className="text-[13px]" style={{ color: "var(--ink-2)" }}>
                          {t("backup.noMatchingItems")}
                        </p>
                        <button
                          type="button"
                          className="rc-btn h-7 px-3 text-[12px]"
                          onClick={() => {
                            setSearchQuery("");
                            setSelectedOnly(false);
                          }}
                        >
                          {t("backup.clearFilters")}
                        </button>
                      </>
                    ) : (
                      <p className="text-[13px]" style={{ color: "var(--ink-2)" }}>
                        {t("backup.noItemsInCategory", {
                          defaultValue: "No items found in this category on this PC.",
                        })}
                      </p>
                    )}
                  </div>
                ) : (
                  <div
                    className="space-y-1"
                    role="list"
                    aria-label={t("backup.discoveredItemsLabel")}
                  >
                    {visibleItems.map((item, idx) => {
                      const checked = selectedItemIds.has(item.id);
                      const isFocused = focusedItem?.id === item.id;
                      const isActiveTabStop = activeRowId === item.id;
                      const isAppsInventory = item.category === "apps_toolchains";
                      return (
                        <div
                          key={item.id}
                          id={`backup-row-${item.id}`}
                          role="listitem"
                          onFocus={() => setFocusedItemId(item.id)}
                          onClick={(event) => {
                            setFocusedItemId(item.id);
                            if ((event.target as HTMLElement).closest("button, input, a, label")) {
                              return;
                            }
                            toggleItem(item.id);
                          }}
                          onKeyDown={(event) => handleRowKeyDown(event, idx, item)}
                          className="rc-row rc-virtual-row flex items-center gap-2.5 border px-2.5 py-2"
                          style={{
                            borderColor: isFocused ? "var(--acc-border)" : "transparent",
                            backgroundColor: isFocused ? "var(--bg-raised)" : "transparent",
                            cursor: "pointer",
                          }}
                        >
                          <TriStateCheckbox
                            id={`backup-row-checkbox-${item.id}`}
                            state={checked ? "checked" : "unchecked"}
                            onChange={() => {
                              setFocusedItemId(item.id);
                              toggleItem(item.id);
                            }}
                            ariaLabel={item.name}
                            tabIndex={isActiveTabStop ? 0 : -1}
                          />

                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="truncate font-medium" style={{ color: "var(--ink-1)" }}>
                                {item.name}
                              </span>
                              {isSearching && (
                                <span className="rc-badge rc-badge-neutral">
                                  {t(`categories.${item.category}`)}
                                </span>
                              )}
                              {item.sensitivity === "sensitive" && (
                                <span className="rc-badge rc-badge-warn">
                                  {t("app.sensitiveBadge")}
                                </span>
                              )}
                              {item.sensitivity === "dpapi_warning" && (
                                <span className="rc-badge rc-badge-warn">
                                  {t("app.dpapiBadge")}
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
                              {item.os_compat === "win10_only" && (
                                <span className="rc-badge rc-badge-warn">
                                  {t("app.win10OnlyBadge")}
                                </span>
                              )}
                              {item.os_compat === "win11_only" && (
                                <span className="rc-badge rc-badge-warn">
                                  {t("app.win11OnlyBadge")}
                                </span>
                              )}
                            </div>
                            <MiddleEllipsisPath
                              path={formatSoftPathToken(
                                item.source_paths[0] ?? item.restore_target,
                                t("pending.userFolderToken"),
                                t("pending.steamLibraryToken"),
                              )}
                              maxChars={64}
                            />
                          </div>

                          {isAppsInventory && scanResult && (
                            <button
                              type="button"
                              className="rc-btn rc-btn-sm shrink-0"
                              onClick={(event) => {
                                event.stopPropagation();
                                setAppPickerOpen(true);
                              }}
                            >
                              <Package size={13} aria-hidden="true" />
                              {t("backup.perAppPicker", {
                                selected: selectedPackageIds.length,
                                total: scanResult.packages.entries.length,
                              })}
                            </button>
                          )}

                          <div className="tabular w-[86px] shrink-0 text-right text-[12px] font-medium" style={{ color: "var(--ink-2)" }}>
                            {formatBytes(item.size_bytes, i18n.language)}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              <div
                className="flex max-h-[56px] shrink-0 items-center overflow-hidden border-t px-3.5 py-2 text-[12px]"
                style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--line-1)" }}
              >
                {focusedItem ? (
                  <div className="flex min-w-0 flex-1 items-center gap-4 overflow-hidden">
                    <span
                      className="max-w-[220px] shrink-0 truncate font-semibold"
                      title={focusedItem.name}
                      style={{ color: "var(--ink-1)" }}
                    >
                      {focusedItem.name}
                    </span>
                    <div className="flex min-w-0 max-w-[280px] items-center gap-1">
                      <span className="shrink-0" style={{ color: "var(--ink-3)" }}>
                        {t("backup.inspectorTarget")}:
                      </span>
                      <MiddleEllipsisPath
                        path={formatSoftPathToken(
                          focusedItem.restore_target,
                          t("pending.userFolderToken"),
                          t("pending.steamLibraryToken"),
                        )}
                        maxChars={44}
                      />
                    </div>
                    {focusedItem.process_names.length > 0 && (
                      <div className="hidden shrink-0 items-center gap-1 lg:flex">
                        <span style={{ color: "var(--ink-3)" }}>{t("backup.inspectorProcesses")}:</span>
                        <span
                          className="max-w-[180px] truncate"
                          title={focusedItem.process_names.join(", ")}
                          style={{ color: "var(--ink-2)" }}
                        >
                          {Array.from(
                            new Set(
                              focusedItem.process_names.map(
                                (proc) => formatProcessDisplayName(proc).label,
                              ),
                            ),
                          ).join(", ")}
                        </span>
                      </div>
                    )}
                    {focusedItem.notes && (
                      <span className="min-w-0 truncate" title={focusedItem.notes} style={{ color: "var(--ink-2)" }}>
                        {focusedItem.notes}
                      </span>
                    )}
                  </div>
                ) : (
                  <span style={{ color: "var(--ink-3)" }}>{t("backup.inspectorEmpty")}</span>
                )}
              </div>
            </section>
          </div>

          <footer
            className="flex h-12 shrink-0 items-center justify-between gap-3 border-t px-4"
            style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--line-1)" }}
          >
            <div className="flex min-w-0 items-center gap-3 text-[12px]">
              <span className="tabular shrink-0 whitespace-nowrap font-medium" style={{ color: "var(--ink-1)" }}>
                {t("backup.selectedSummary", {
                  count: selectedItemIds.size,
                  size: formatBytes(selectedTotalBytes, i18n.language),
                })}
              </span>
              {scanResult && scanResult.excluded_estimate_bytes > 0 && (
                <span className="tabular truncate" style={{ color: "var(--ink-3)" }}>
                  {t("backup.excludedSummary", {
                    size: formatBytes(scanResult.excluded_estimate_bytes, i18n.language),
                  })}
                </span>
              )}
            </div>
            <div className="flex min-w-0 items-center gap-3">
              {!step1Valid && (
                <span className="truncate text-[12px] font-medium" style={{ color: "var(--warn-fg)" }}>
                  {t("backup.disabledReasons.noItems")}
                </span>
              )}
              <button
                type="button"
                className="rc-btn rc-btn-primary h-8 shrink-0 px-4"
                disabled={!step1Valid}
                onClick={() => setStep(2)}
              >
                {t("backup.nextTarget")}
              </button>
            </div>
          </footer>
        </div>
      )}

      {step === 2 && (
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
          <div className="rc-scroll flex-1 p-4">
            <div className="mx-auto max-w-[920px] space-y-3.5">
              <section className="rc-panel space-y-3 p-4">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <h2 className="text-[14px] font-semibold" style={{ color: "var(--ink-1)" }}>
                      {t("backup.destTitle")}
                    </h2>
                    <p className="mt-0.5 text-[12px]" style={{ color: "var(--ink-2)" }}>
                      {t("backup.destHint")}
                    </p>
                  </div>
                  <button
                    type="button"
                    className="rc-btn rc-btn-sm shrink-0"
                    disabled={refreshingDrives}
                    onClick={() => void handleRefreshDrives()}
                  >
                    <RefreshCw
                      size={13}
                      aria-hidden="true"
                      className={refreshingDrives ? "animate-spin" : undefined}
                    />
                    {t("backup.refreshDrives")}
                  </button>
                </div>

                {refreshDrivesError && (
                  <div
                    role="alert"
                    className="flex items-center gap-2 rounded-[6px] border px-2.5 py-2 text-[12px]"
                    style={{
                      backgroundColor: "var(--err-soft)",
                      borderColor: "var(--err-border)",
                      color: "var(--err-fg)",
                    }}
                  >
                    <AlertTriangle size={14} aria-hidden="true" className="shrink-0" />
                    <span>{refreshDrivesError}</span>
                  </div>
                )}

                {safeDriveCount === 0 && (
                  <div
                    role="status"
                    className="flex items-start gap-2 rounded-[7px] border px-3 py-2.5 text-[12.5px]"
                    style={{
                      backgroundColor: "var(--acc-soft)",
                      borderColor: "var(--acc-border)",
                      color: "var(--ink-1)",
                    }}
                  >
                    <Usb
                      size={15}
                      aria-hidden="true"
                      className="mt-0.5 shrink-0"
                      style={{ color: "var(--acc-fg)" }}
                    />
                    <span>
                      {t("backup.noSafeDriveBanner", {
                        defaultValue:
                          "No USB or external drive found. Plug one in and click Refresh Drives.",
                      })}
                    </span>
                  </div>
                )}

                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  {(scanResult?.drives ?? []).map((drive) => {
                    const selected = drive.drive_letter === destinationDrive;
                    const isVirtualCloud = drive.physical_disk_number == null;
                    const unsafe =
                      drive.is_system_drive || drive.same_physical_disk_as_system || isVirtualCloud;
                    const enough = drive.free_bytes >= requiredBackupBytes;
                    const totalBytes = Math.max(1, drive.total_bytes);
                    const usedBytes = Math.max(0, drive.total_bytes - drive.free_bytes);
                    const usedPct = Math.min(100, (usedBytes / totalBytes) * 100);
                    const projectedPct = Math.min(
                      Math.max(0, 100 - usedPct),
                      (requiredBackupBytes / totalBytes) * 100,
                    );
                    return (
                      <button
                        key={drive.drive_letter}
                        type="button"
                        aria-pressed={selected}
                        onClick={() => {
                          setDestinationDrive(drive.drive_letter);
                          setAllowSystemDisk(false);
                        }}
                        className="flex flex-col items-start gap-1.5 rounded-[8px] border p-3 text-left transition-colors"
                        style={{
                          backgroundColor: selected ? "var(--acc-soft)" : "var(--bg-raised)",
                          borderColor: selected ? "var(--acc-border)" : "var(--line-1)",
                          cursor: "pointer",
                        }}
                      >
                        <div className="flex w-full items-center justify-between gap-2">
                          <div className="flex min-w-0 items-center gap-2">
                            <HardDrive
                              size={16}
                              aria-hidden="true"
                              className="shrink-0"
                              style={{ color: selected ? "var(--acc-fg)" : "var(--ink-2)" }}
                            />
                            <span className="truncate font-semibold" style={{ color: "var(--ink-1)" }}>
                              {drive.drive_letter} {drive.label}
                            </span>
                            <span className="rc-badge rc-badge-neutral shrink-0">{drive.file_system}</span>
                          </div>
                          <span className="tabular shrink-0 text-[12px]" style={{ color: "var(--ink-2)" }}>
                            {t("backup.diskUsedOf", {
                              free: formatBytes(drive.free_bytes, i18n.language),
                              total: formatBytes(drive.total_bytes, i18n.language),
                            })}
                          </span>
                        </div>
                        <div
                          aria-hidden="true"
                          className="flex h-1.5 w-full overflow-hidden rounded-full"
                          style={{ backgroundColor: "var(--bg-input)" }}
                        >
                          <div
                            className="h-full shrink-0"
                            style={{ width: `${usedPct}%`, backgroundColor: "var(--ink-3)", opacity: 0.45 }}
                          />
                          {projectedPct > 0 && (
                            <div
                              className="h-full shrink-0"
                              style={{
                                width: `${projectedPct}%`,
                                backgroundColor: enough ? "var(--acc-fill)" : "var(--err-fg)",
                              }}
                            />
                          )}
                        </div>
                        <div
                          className="text-[12px] font-medium"
                          style={{ color: unsafe ? "var(--warn-fg)" : "var(--ok-fg)" }}
                        >
                          {isVirtualCloud
                            ? t("backup.virtualCloudDrive")
                            : drive.is_system_drive
                              ? t("backup.destSystemWarn")
                              : drive.same_physical_disk_as_system
                                ? t("backup.destSameDiskWarn", { disk: drive.physical_disk_number })
                                : t("backup.destSafe", { disk: drive.physical_disk_number })}
                        </div>
                        {!enough && (
                          <div className="text-[12px] font-semibold" style={{ color: "var(--err-fg)" }}>
                            {t("backup.destLowSpace")}
                          </div>
                        )}
                      </button>
                    );
                  })}
                </div>

                {driveIsUnsafe && !driveIsCloud && (
                  <label
                    htmlFor={allowSysDiskId}
                    className="flex cursor-pointer items-center gap-2 rounded-[7px] border px-3 py-2 text-[12.5px] font-medium"
                    style={{
                      backgroundColor: "var(--warn-soft)",
                      borderColor: "var(--warn-border)",
                      color: "var(--ink-1)",
                    }}
                  >
                    <input
                      id={allowSysDiskId}
                      type="checkbox"
                      checked={allowSystemDisk}
                      onChange={(event) => setAllowSystemDisk(event.target.checked)}
                      className="h-4 w-4 accent-[var(--acc-bg)]"
                    />
                    <span>{t("backup.allowSystemDiskLabel")}</span>
                  </label>
                )}
              </section>

              <RecoveryKeyCeremony
                encrypt={encrypt}
                onEncryptChange={(next) => {
                  setEncrypt(next);
                  if (!next) {
                    setKeyVerified(false);
                  }
                }}
                hasSensitiveSelected={hasSensitiveSelected}
                sensitiveItemNames={sensitiveItemNames}
                unencryptedAcknowledged={unencryptedAck}
                onUnencryptedAcknowledgedChange={setUnencryptedAck}
                backupDest={destinationDrive ? `${destinationDrive}\\` : ""}
                recoveryKey={recoveryKey}
                keyLastFour={keyLastFour}
                onKeyGenerated={(formatted, lastFour) => {
                  setRecoveryKey(formatted);
                  setKeyLastFour(lastFour);
                  setKeyVerified(false);
                  setKeyCopied(false);
                  setKeySavedPath(null);
                  setKeyExternalSaved(false);
                }}
                keyVerified={keyVerified}
                onKeyVerifiedChange={setKeyVerified}
                copied={keyCopied}
                onCopiedChange={setKeyCopied}
                savedPath={keySavedPath}
                onSavedPathChange={setKeySavedPath}
                externalSaved={keyExternalSaved}
                onExternalSavedChange={setKeyExternalSaved}
                hasSecondSafeDrive={safeDriveCount >= 2}
                safeDriveCount={safeDriveCount}
                disabled={execStatus === "complete"}
              />

              <section className="rc-panel space-y-3 p-4">
                <div>
                  <label htmlFor={noteId} className="block text-[12.5px] font-semibold" style={{ color: "var(--ink-1)" }}>
                    {t("backup.noteTitle")}
                  </label>
                  <textarea
                    id={noteId}
                    rows={3}
                    value={userNote}
                    onChange={(event) => setUserNote(event.target.value)}
                    placeholder={t("backup.notePlaceholder")}
                    className="rc-input mt-1.5 min-h-[72px] resize-y"
                  />
                </div>

                <div className="space-y-2">
                  <label htmlFor={copySelfId} className="flex cursor-pointer items-center gap-2.5 text-[12.5px]">
                    <input
                      id={copySelfId}
                      type="checkbox"
                      checked={copySelf}
                      onChange={(event) => setCopySelf(event.target.checked)}
                      className="h-4 w-4 accent-[var(--acc-bg)]"
                    />
                    <span>{t("backup.copySelfLabel")}</span>
                  </label>
                  <label htmlFor={verifyId} className="flex cursor-pointer items-center gap-2.5 text-[12.5px]">
                    <input
                      id={verifyId}
                      type="checkbox"
                      checked={verifyAfter}
                      onChange={(event) => setVerifyAfter(event.target.checked)}
                      className="h-4 w-4 accent-[var(--acc-bg)]"
                    />
                    <span>{t("backup.verifyAfterLabel")}</span>
                  </label>
                </div>
              </section>
            </div>
          </div>

          <footer
            className="flex h-12 shrink-0 items-center justify-between gap-3 border-t px-4"
            style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--line-1)" }}
          >
            <button type="button" className="rc-btn h-8 shrink-0" onClick={() => setStep(1)}>
              {t("backup.backSelect")}
            </button>
            <div className="flex min-w-0 items-center gap-3">
              {!step2Valid && step2DisabledReason && (
                <span className="truncate text-[12px] font-medium" style={{ color: "var(--warn-fg)" }}>
                  {step2DisabledReason}
                </span>
              )}
              <button
                type="button"
                className="rc-btn rc-btn-primary h-8 shrink-0 px-4"
                disabled={!step2Valid || checkingLocks || execStatus === "running"}
                onClick={() => void handleStartBackupClick()}
              >
                {checkingLocks && <Loader2 size={14} aria-hidden="true" className="animate-spin" />}
                {t("backup.startBackupCta")}
              </button>
            </div>
          </footer>
        </div>
      )}

      {step === 3 && (
        <div className="rc-scroll flex-1 p-4">
          <div className="mx-auto max-w-[860px] space-y-3.5">
            {execStatus === "running" && (
              <section className="rc-panel space-y-3 p-4">
                <div className="flex items-center justify-between gap-3">
                  <div className="flex items-center gap-2">
                    <Loader2 size={16} aria-hidden="true" className="animate-spin" style={{ color: "var(--acc-fg)" }} />
                    <h2
                      aria-live="polite"
                      className="text-[14px] font-semibold"
                      style={{ color: "var(--ink-1)" }}
                    >
                      {progress?.stage === "verifying"
                        ? t("backup.progressVerifying")
                        : progress?.stage === "copying"
                          ? t("backup.progressCopying")
                          : t("backup.progressPreparing")}
                    </h2>
                  </div>
                  <button
                    type="button"
                    className="rc-btn rc-btn-err rc-btn-sm"
                    disabled={cancelling}
                    onClick={() => setCancelModalOpen(true)}
                  >
                    {cancelling ? t("backup.cancellingBtn") : t("app.cancel")}
                  </button>
                </div>

                <div
                  role="progressbar"
                  aria-label={t("backup.title")}
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-valuenow={progressPercent}
                  className="h-2.5 w-full overflow-hidden rounded-full"
                  style={{ backgroundColor: "var(--bg-raised)" }}
                >
                  <div
                    className="h-full w-full origin-left rounded-full transition-transform duration-200"
                    style={{
                      transform: `scaleX(${progressPercent / 100})`,
                      backgroundColor: "var(--acc-fill)",
                    }}
                  />
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 text-[12px]" style={{ color: "var(--ink-2)" }}>
                  <span className="tabular">
                    {progress
                      ? `${progressPercent}% · ${t("backup.progressFiles", {
                          processed: progress.files_processed,
                          total: progress.total_files_estimated,
                        })} · ${formatBytes(progress.bytes_processed, i18n.language)} / ${formatBytes(progress.total_bytes_estimated, i18n.language)}${progressSpeedAndEta ? ` · ${progressSpeedAndEta}` : ""}`
                      : `${progressPercent}%`}
                  </span>
                  {progress?.current_path && <MiddleEllipsisPath path={progress.current_path} maxChars={52} />}
                </div>

                <div>
                  <button
                    type="button"
                    aria-expanded={showLog}
                    className="rc-btn rc-btn-ghost h-7 px-2 text-[12px]"
                    onClick={() => setShowLog((prev) => !prev)}
                  >
                    {showLog ? <ChevronUp size={14} aria-hidden="true" /> : <ChevronDown size={14} aria-hidden="true" />}
                    {showLog ? t("backup.hideLog") : t("backup.showLog")} ({logs.length})
                  </button>
                  {showLog && (
                    <pre
                      className="font-mono-code mt-2 max-h-[180px] overflow-y-auto rounded-[7px] border p-2.5 text-[12px]"
                      style={{ backgroundColor: "var(--bg-input)", borderColor: "var(--line-1)", color: "var(--ink-2)" }}
                    >
                      {logs.join("\n")}
                    </pre>
                  )}
                </div>
              </section>
            )}

            {(execStatus === "failed" || execStatus === "cancelled") && (
              <section
                role="alert"
                className="rounded-[10px] border p-4 space-y-2.5"
                style={{ backgroundColor: "var(--err-soft)", borderColor: "var(--err-border)" }}
              >
                <div className="flex items-center gap-2 font-semibold" style={{ color: "var(--err-fg)" }}>
                  <XCircle size={18} aria-hidden="true" />
                  <span>
                    {execStatus === "cancelled"
                      ? t("backup.progressCancelled")
                      : t("backup.progressFailed")}
                  </span>
                </div>
                {execError && (
                  <p className="text-[12.5px]" style={{ color: "var(--ink-1)" }}>
                    {execError}
                  </p>
                )}
                <div className="flex gap-2">
                  <button
                    type="button"
                    className="rc-btn"
                    disabled={checkingLocks}
                    onClick={() => setStep(2)}
                  >
                    {t("backup.backDestination", { defaultValue: "Back to Drive & Protection" })}
                  </button>
                  <button
                    type="button"
                    className="rc-btn rc-btn-primary"
                    disabled={checkingLocks}
                    onClick={() => void handleStartBackupClick()}
                  >
                    {checkingLocks && <Loader2 size={14} aria-hidden="true" className="animate-spin" />}
                    {t("app.retry")}
                  </button>
                </div>
              </section>
            )}

            {execStatus === "complete" && backupResponse && (
              <>
                <section
                  role={backupResponse.verify_report?.ok === false ? "alert" : "status"}
                  aria-live="polite"
                  className="rounded-[10px] border p-4 space-y-3"
                  style={
                    backupResponse.verify_report?.ok === false
                      ? { backgroundColor: "var(--err-soft)", borderColor: "var(--err-border)" }
                      : backupResponse.skipped_files.length > 0
                        ? { backgroundColor: "var(--warn-soft)", borderColor: "var(--warn-border)" }
                        : { backgroundColor: "var(--ok-soft)", borderColor: "var(--ok-border)" }
                  }
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      {backupResponse.verify_report?.ok === false ? (
                        <XCircle size={18} aria-hidden="true" style={{ color: "var(--err-fg)" }} />
                      ) : backupResponse.skipped_files.length > 0 ? (
                        <AlertTriangle size={18} aria-hidden="true" style={{ color: "var(--warn-fg)" }} />
                      ) : (
                        <CheckCircle2 size={18} aria-hidden="true" style={{ color: "var(--ok-fg)" }} />
                      )}
                      <h2
                        className="text-[15px] font-semibold"
                        style={{
                          color:
                            backupResponse.verify_report?.ok === false
                              ? "var(--err-fg)"
                              : backupResponse.skipped_files.length > 0
                                ? "var(--warn-fg)"
                                : "var(--ok-fg)",
                        }}
                      >
                        {backupResponse.verify_report?.ok === false
                          ? t("backup.summaryTitleVerifyFailed")
                          : backupResponse.verify_report?.ok
                            ? t("backup.summaryTitle")
                            : t("backup.summaryTitleUnverified")}
                      </h2>
                    </div>

                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        className="rc-btn rc-btn-soft-acc rc-btn-sm"
                        onClick={() => void handleOpenBackupFolder()}
                      >
                        <FolderOpen size={13} aria-hidden="true" />
                        {t("backup.openFolder")}
                      </button>
                      <button
                        type="button"
                        className="rc-btn rc-btn-sm"
                        onClick={() => void handleCopyBackupPath()}
                      >
                        {pathCopied ? (
                          <Check size={13} aria-hidden="true" />
                        ) : (
                          <Copy size={13} aria-hidden="true" />
                        )}
                        {pathCopied ? t("backup.pathCopied") : t("backup.copyPath")}
                      </button>
                    </div>
                  </div>

                  {openFolderError && (
                    <div className="text-[12px] font-medium" style={{ color: "var(--err-fg)" }}>
                      {openFolderError}
                    </div>
                  )}

                  <dl className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                    <div className="rc-panel p-2.5 sm:col-span-2">
                      <dt className="text-[12px]" style={{ color: "var(--ink-3)" }}>
                        {t("backup.summaryDir")}
                      </dt>
                      <dd className="mt-0.5">
                        <MiddleEllipsisPath path={backupResponse.backup_dir} maxChars={44} />
                      </dd>
                    </div>
                    <div className="rc-panel p-2.5">
                      <dt className="text-[12px]" style={{ color: "var(--ink-3)" }}>
                        {t("backup.summaryFiles")}
                      </dt>
                      <dd className="mt-0.5 tabular font-semibold" style={{ color: "var(--ink-1)" }}>
                        {backupResponse.total_files}
                      </dd>
                    </div>
                    <div className="rc-panel p-2.5">
                      <dt className="text-[12px]" style={{ color: "var(--ink-3)" }}>
                        {t("backup.summaryBytes")}
                      </dt>
                      <dd className="mt-0.5 tabular font-semibold" style={{ color: "var(--ink-1)" }}>
                        {formatBytes(backupResponse.total_bytes, i18n.language)}
                      </dd>
                    </div>
                  </dl>

                  <div className="flex flex-wrap items-center gap-2 text-[12px]">
                    <span className="rc-badge rc-badge-acc">
                      {backupResponse.encrypted
                        ? t("backup.summaryEncrypted", { suffix: backupResponse.key_last_four ?? "????" })
                        : t("backup.summaryPlain")}
                    </span>
                    {backupResponse.verify_report && (
                      <span
                        className={
                          backupResponse.verify_report.ok
                            ? "rc-badge rc-badge-ok"
                            : "rc-badge rc-badge-err"
                        }
                      >
                        {backupResponse.verify_report.ok
                          ? t("backup.summaryVerifyOk", {
                              verified: backupResponse.verify_report.verified_files,
                              total: backupResponse.verify_report.total_files,
                            })
                          : t("backup.summaryVerifyFail", {
                              count: backupResponse.verify_report.failures.length,
                            })}
                      </span>
                    )}
                    {copiedSelfOnRun && (
                      <span className="rc-badge rc-badge-ok">
                        <CheckCircle2 size={12} aria-hidden="true" />
                        {t("backup.selfCopiedBadge")}
                      </span>
                    )}
                    {backupResponse.skipped_files.length > 0 && (
                      <span className="rc-badge rc-badge-warn">
                        {t("backup.summarySkipped", { count: backupResponse.skipped_files.length })}
                      </span>
                    )}
                  </div>

                  {backupResponse.verify_report &&
                    !backupResponse.verify_report.ok &&
                    backupResponse.verify_report.failures.length > 0 && (
                      <div className="space-y-1.5">
                        <div className="text-[12px] font-semibold" style={{ color: "var(--err-fg)" }}>
                          {t("backup.verifyFailuresHeading", {
                            count: backupResponse.verify_report.failures.length,
                          })}
                        </div>
                        <ul
                          className="max-h-[160px] space-y-1 overflow-y-auto rounded-[7px] border p-2.5 text-[12px]"
                          style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--line-1)" }}
                        >
                          {backupResponse.verify_report.failures.map((failure, idx) => (
                            <li key={`${failure.path}-${idx}`} className="flex flex-wrap items-center gap-2">
                              <span className="rc-badge rc-badge-err">
                                {t(`verify.failureKinds.${failure.kind}`)}
                              </span>
                              <MiddleEllipsisPath path={failure.path} maxChars={52} />
                              <span style={{ color: "var(--ink-2)" }}>{failure.message}</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}

                  {backupResponse.skipped_files.length > 0 && (
                    <div className="space-y-1.5">
                      <div className="text-[12px] font-semibold" style={{ color: "var(--warn-fg)" }}>
                        {t("backup.skippedFilesHeading", {
                          count: backupResponse.skipped_files.length,
                        })}
                      </div>
                      <ul
                        className="max-h-[180px] space-y-1.5 overflow-y-auto rounded-[7px] border p-2.5 text-[12px]"
                        style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--line-1)" }}
                      >
                        {backupResponse.skipped_files.map((skipped, idx) => (
                          <li key={`${skipped.path}-${idx}`} className="space-y-0.5">
                            <MiddleEllipsisPath path={skipped.path} maxChars={64} />
                            <div className="text-[12px]" style={{ color: "var(--ink-2)" }}>
                              {skipped.reason}
                              {skipped.locking_processes.length > 0
                                ? ` (${Array.from(
                                    new Set(
                                      skipped.locking_processes.map(
                                        (proc) => formatProcessDisplayName(proc).label,
                                      ),
                                    ),
                                  ).join(", ")})`
                                : ""}
                            </div>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </section>

                {(() => {
                  const applicableItems = backupResponse.encrypted
                    ? PRE_FORMAT_ITEMS
                    : PRE_FORMAT_ITEMS.filter((item) => item.id !== 2);
                  const checkedCount = applicableItems.reduce(
                    (count, item) => count + (checklist[item.id] ? 1 : 0),
                    0,
                  );
                  const allChecked = checkedCount === applicableItems.length;
                  const verifyFailed = Boolean(
                    backupResponse.verify_report && !backupResponse.verify_report.ok,
                  );
                  const readyToFormat = allChecked && !verifyFailed;
                  return (
                    <section className="rc-panel space-y-3.5 p-4">
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="flex items-start gap-2.5">
                          <span
                            className="flex h-8 w-8 shrink-0 items-center justify-center rounded-[8px] border"
                            style={{
                              backgroundColor: verifyFailed
                                ? "var(--err-soft)"
                                : readyToFormat
                                  ? "var(--ok-soft)"
                                  : "var(--acc-soft)",
                              borderColor: verifyFailed
                                ? "var(--err-border)"
                                : readyToFormat
                                  ? "var(--ok-border)"
                                  : "var(--acc-border)",
                              color: verifyFailed
                                ? "var(--err-fg)"
                                : readyToFormat
                                  ? "var(--ok-fg)"
                                  : "var(--acc-fg)",
                            }}
                          >
                            <ListChecks size={16} aria-hidden="true" />
                          </span>
                          <div className="space-y-0.5">
                            <h3 className="text-[13.5px] font-semibold" style={{ color: "var(--ink-1)" }}>
                              {t("backup.preFormatTitle")}
                            </h3>
                            <p className="text-[12px]" style={{ color: "var(--ink-3)" }}>
                              {t("backup.preFormatSubtitle")}
                            </p>
                          </div>
                        </div>
                        <span
                          className="inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11.5px] font-semibold tabular"
                          style={
                            verifyFailed
                              ? {
                                  backgroundColor: "var(--err-soft)",
                                  borderColor: "var(--err-border)",
                                  color: "var(--err-fg)",
                                }
                              : readyToFormat
                                ? {
                                    backgroundColor: "var(--ok-soft)",
                                    borderColor: "var(--ok-border)",
                                    color: "var(--ok-fg)",
                                  }
                                : checkedCount > 0
                                  ? {
                                      backgroundColor: "var(--acc-soft)",
                                      borderColor: "var(--acc-border)",
                                      color: "var(--acc-fg)",
                                    }
                                  : {
                                      backgroundColor: "var(--bg-raised)",
                                      borderColor: "var(--line-1)",
                                      color: "var(--ink-2)",
                                    }
                          }
                        >
                          {verifyFailed ? (
                            <>
                              <AlertTriangle size={13} aria-hidden="true" />
                              {t("backup.preFormatVerifyFailed")}
                            </>
                          ) : readyToFormat ? (
                            <>
                              <CheckCircle2 size={13} aria-hidden="true" />
                              {t("backup.preFormatReady")}
                            </>
                          ) : (
                            t("backup.preFormatProgress", {
                              checked: checkedCount,
                              total: applicableItems.length,
                            })
                          )}
                        </span>
                      </div>

                      <div
                        className="h-1.5 w-full overflow-hidden rounded-full"
                        style={{ backgroundColor: "var(--bg-raised)" }}
                        aria-hidden="true"
                      >
                        <div
                          className="h-full w-full origin-left rounded-full transition-transform duration-200"
                          style={{
                            transform: `scaleX(${checkedCount / applicableItems.length})`,
                            backgroundColor: verifyFailed
                              ? "var(--err-fg)"
                              : readyToFormat
                                ? "var(--ok-fg)"
                                : "var(--acc-fill)",
                          }}
                        />
                      </div>

                      {verifyFailed && (
                        <div
                          role="alert"
                          className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border px-3 py-2 text-[12.5px]"
                          style={{
                            backgroundColor: "var(--err-soft)",
                            borderColor: "var(--err-border)",
                            color: "var(--err-fg)",
                          }}
                        >
                          <span className="font-medium">
                            {t("backup.preFormatVerifyFailedWarning", {
                              defaultValue:
                                "Do not format yet — some backup files failed verification.",
                            })}
                          </span>
                          <button
                            type="button"
                            className="rc-btn rc-btn-sm shrink-0"
                            onClick={() => {
                              setRecoveryKey("");
                              setKeyVerified(false);
                              setKeyLastFour("");
                              setKeyCopied(false);
                              setKeySavedPath(null);
                              setKeyExternalSaved(false);
                              setExecStatus("idle");
                              setStep(2);
                            }}
                          >
                            {t("backup.backDestination", {
                              defaultValue: "Back to Drive & Protection",
                            })}
                          </button>
                        </div>
                      )}

                      <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
                        {applicableItems.map(({ id, icon: ItemIcon }) => {
                          const checked = Boolean(checklist[id]);
                          return (
                            <button
                              key={id}
                              type="button"
                              role="checkbox"
                              aria-checked={checked}
                              onClick={() =>
                                updateChecklist((prev) => ({ ...prev, [id]: !prev[id] }))
                              }
                              className={
                                checked
                                  ? "rc-checklist-card-checked flex w-full cursor-pointer items-start gap-2.5 rounded-[9px] border p-3 text-left transition-colors duration-150"
                                  : "flex w-full cursor-pointer items-start gap-2.5 rounded-[9px] border border-[var(--line-1)] bg-[var(--bg-raised)] p-3 text-left transition-colors duration-150 hover:border-[var(--line-control)] hover:bg-[var(--bg-hover)]"
                              }
                            >
                              <span
                                className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-[5px] border transition-colors duration-150"
                                style={
                                  checked
                                    ? {
                                        backgroundColor: "var(--ok-bg)",
                                        borderColor: "var(--ok-bg)",
                                        color: "var(--ok-on-bg)",
                                      }
                                    : {
                                        backgroundColor: "var(--bg-input)",
                                        borderColor: "var(--line-control)",
                                      }
                                }
                                aria-hidden="true"
                              >
                                {checked && <Check size={13} strokeWidth={2.75} />}
                              </span>
                              <span
                                className="mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-[6px] border"
                                style={{
                                  backgroundColor: "var(--bg-panel)",
                                  borderColor: checked ? "var(--ok-border)" : "var(--line-1)",
                                  color: checked ? "var(--ok-fg)" : "var(--ink-2)",
                                }}
                                aria-hidden="true"
                              >
                                <ItemIcon size={13} />
                              </span>
                              <span className="min-w-0 flex-1 space-y-0.5">
                                <span
                                  className="block text-[12.5px] font-medium leading-snug"
                                  style={{ color: checked ? "var(--ink-2)" : "var(--ink-1)" }}
                                >
                                  {t(`backup.preFormat${id}`)}
                                </span>
                                <span
                                  className="block text-[12px] leading-snug"
                                  style={{ color: "var(--ink-3)" }}
                                >
                                  {t(`backup.preFormatHint${id}`)}
                                </span>
                              </span>
                            </button>
                          );
                        })}
                      </div>

                      <div className="flex items-center justify-between gap-2 pt-1">
                        <div>
                          {checkedCount > 0 && (
                            <button
                              type="button"
                              className="rc-btn rc-btn-ghost rc-btn-sm"
                              onClick={() => updateChecklist(() => ({}))}
                            >
                              {t("backup.preFormatReset")}
                            </button>
                          )}
                        </div>
                        <button
                          type="button"
                          className={readyToFormat ? "rc-btn rc-btn-ok" : "rc-btn rc-btn-primary"}
                          onClick={onExit}
                        >
                          {t("backup.doneHome")}
                        </button>
                      </div>
                    </section>
                  );
                })()}
              </>
            )}
          </div>
        </div>
      )}
      </main>

      <AppPickerDrawer
        open={appPickerOpen}
        packages={scanResult?.packages.entries ?? []}
        selectedPackageIds={selectedPackageIds}
        includeEssentialRuntimes={includeEssentialRuntimes}
        onCancel={() => setAppPickerOpen(false)}
        onSave={(ids, runtimes) => {
          setHasUserChangedSelection(true);
          setSelectedPackageIds(ids);
          setIncludeEssentialRuntimes(runtimes);
          setAppPickerOpen(false);
        }}
      />

      <Modal
        open={Boolean(lockedModal)}
        title={t("backup.lockedModalTitle")}
        preventEscape={checkingLocks}
        onClose={() => {
          if (!checkingLocks) {
            setLockedModal(null);
          }
        }}
        footer={
          <>
            <button
              type="button"
              className="rc-btn"
              disabled={checkingLocks || execStatus === "running"}
              onClick={() => void handleSkipLockedAndContinue()}
            >
              {t("backup.lockedSkip")}
            </button>
            <button
              type="button"
              className="rc-btn rc-btn-primary"
              disabled={checkingLocks || execStatus === "running"}
              onClick={() => void handleRetryLockedCheck()}
            >
              {checkingLocks && <Loader2 size={14} aria-hidden="true" className="animate-spin" />}
              {t("backup.lockedRetry")}
            </button>
          </>
        }
      >
        <div className="space-y-3">
          <div className="flex items-start gap-2.5 text-[12.5px]" style={{ color: "var(--ink-2)" }}>
            <AlertTriangle size={16} aria-hidden="true" className="mt-0.5 shrink-0" style={{ color: "var(--warn-fg)" }} />
            <p>{t("backup.lockedModalBody")}</p>
          </div>
          <ul
            className="space-y-1.5 rounded-[8px] border p-2.5 text-[12px]"
            style={{ backgroundColor: "var(--bg-input)", borderColor: "var(--line-1)" }}
          >
            {deduplicatedLockedProcesses.map((proc) => (
              <li
                key={proc.label}
                className="flex items-center justify-between gap-2"
                title={proc.detailTitle || undefined}
              >
                <span className="font-medium" style={{ color: "var(--ink-1)" }}>
                  {proc.label}
                </span>
              </li>
            ))}
          </ul>
        </div>
      </Modal>

      <Modal
        open={exitModalOpen}
        title={t("backup.exitConfirmTitle")}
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
              {t("backup.exitConfirmCta")}
            </button>
          </>
        }
      >
        <div className="flex items-start gap-2.5 text-[13px]" style={{ color: "var(--ink-2)" }}>
          <ShieldAlert size={16} aria-hidden="true" className="mt-0.5 shrink-0" style={{ color: "var(--warn-fg)" }} />
          <p>
            {execStatus === "running"
              ? t("backup.exitConfirmRunning")
              : t("backup.exitConfirmIdle")}
          </p>
        </div>
      </Modal>

      <Modal
        open={cancelModalOpen}
        title={t("backup.cancelBackupTitle")}
        onClose={() => setCancelModalOpen(false)}
        footer={
          <>
            <button type="button" className="rc-btn" onClick={() => setCancelModalOpen(false)}>
              {t("common.keepRunning")}
            </button>
            <button
              type="button"
              className="rc-btn rc-btn-err"
              onClick={() => void handleConfirmCancelBackup()}
            >
              {t("backup.cancelBackupCta")}
            </button>
          </>
        }
      >
        <p className="text-[13px]" style={{ color: "var(--ink-2)" }}>
          {t("backup.cancelBackupBody")}
        </p>
      </Modal>
    </div>
  );
}
