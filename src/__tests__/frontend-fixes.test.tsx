import { StrictMode, useState } from "react";
import { describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { Modal } from "../components/Modal";
import { TopBar } from "../components/TopBar";
import { App } from "../App";
import { AppPickerDrawer } from "../components/AppPickerDrawer";
import { HardwareReportDrawer } from "../components/HardwareReportDrawer";
import { RecoveryKeyCeremony, extractRecoveryKeyFromText } from "../components/RecoveryKeyCeremony";
import { BackupWizard } from "../views/BackupWizard";
import { RestoreWizard } from "../views/RestoreWizard";
import { isAdminRollbackOp, RollbackView } from "../views/RollbackView";
import { VerifyView } from "../views/VerifyView";
import { PendingView } from "../views/PendingView";
import { HomeView } from "../views/HomeView";
import { formatBytes, formatDuration, isValidRecoveryKey, parseIpcError } from "../lib/format";
import * as tauri from "../lib/tauri";
import {
  listRollbacks as listMockRollbacks,
  resetMockState,
  undoRollback as undoMockRollback,
} from "../lib/mockBackend";
import {
  createMockManifest,
  MOCK_CURRENT_OS,
  MOCK_ENCRYPTED_BACKUP_PATH,
  MOCK_HARDWARE,
  MOCK_PLAIN_BACKUP_PATH,
  MOCK_RECOVERY_KEY_FORMATTED,
  MOCK_RECOVERY_KEY_LAST_FOUR,
  MOCK_SCAN_RESULT,
  MOCK_SYSTEM_SUMMARY,
} from "../lib/mockData";
import type {
  GuiBackupInspection,
  GuiDryRunReport,
  PackageEntry,
  RestoreProgressEvent,
} from "../types/reclaim";

describe("Frontend Audit Fixes", () => {
  it("traps Tab/Shift+Tab inside Modal and preserves focus across parent re-renders", async () => {
    function ModalHarness() {
      const [open, setOpen] = useState(true);
      const [tick, setTick] = useState(0);
      return (
        <div>
          <button type="button" onClick={() => setTick((t) => t + 1)}>
            Rerender {tick}
          </button>
          <Modal
            open={open}
            title="Focus Test"
            onClose={() => setOpen(false)}
            footer={
              <button type="button" data-testid="modal-last-btn" onClick={() => setTick((t) => t + 1)}>
                Action {tick}
              </button>
            }
          >
            <input data-testid="modal-input" type="text" defaultValue="" />
          </Modal>
        </div>
      );
    }

    const { container } = render(<ModalHarness />);
    const dialog = screen.getByRole("dialog");
    const closeBtn = within(dialog).getByRole("button", { name: "Close" });
    const input = screen.getByTestId("modal-input");
    const lastBtn = screen.getByTestId("modal-last-btn");

    await waitFor(() => {
      expect(document.activeElement).toBe(input);
    });
    expect(container).toHaveAttribute("inert", "");
    expect(container).toHaveAttribute("aria-hidden", "true");

    input.focus();
    expect(document.activeElement).toBe(input);

    fireEvent.click(lastBtn);
    lastBtn.focus();
    expect(document.activeElement).toBe(lastBtn);

    fireEvent.keyDown(window, { key: "Tab" });
    expect(document.activeElement).toBe(closeBtn);

    fireEvent.keyDown(window, { key: "Tab", shiftKey: true });
    expect(document.activeElement).toBe(lastBtn);

    input.focus();
    fireEvent.click(screen.getByRole("button", { name: /Rerender/, hidden: true }));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Rerender 2/, hidden: true })).toBeInTheDocument();
    });
    await new Promise((resolve) => setTimeout(resolve, 30));
    expect(document.activeElement).toBe(input);

    fireEvent.click(closeBtn);
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });
    expect(container).not.toHaveAttribute("inert");
    expect(container).not.toHaveAttribute("aria-hidden");
  });

  it("moves focus into TopBar Appearance popover and restores focus to trigger on Escape", async () => {
    render(
      <TopBar
        route="home"
        osInfo={MOCK_CURRENT_OS}
        isElevated={false}
        theme="dark"
        surface="warm"
        accent="terracotta"
        locale="en"
        onThemeChange={vi.fn()}
        onSurfaceChange={vi.fn()}
        onAccentChange={vi.fn()}
        onLocaleChange={vi.fn()}
        onNavigateHome={vi.fn()}
        onOpenTutorial={vi.fn()}
      />,
    );

    const trigger = screen.getByRole("button", { name: "Appearance" });
    fireEvent.click(trigger);

    const popover = await screen.findByRole("dialog", { name: "Appearance" });
    await waitFor(() => {
      expect(popover.contains(document.activeElement)).toBe(true);
    });

    fireEvent.keyDown(window, { key: "Escape" });
    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: "Appearance" })).not.toBeInTheDocument();
    });
    expect(document.activeElement).toBe(trigger);
  });

  it("renders RollbackView undo errors and admin_items inside the open modal and respects skipAdmin", async () => {
    const undoSpy = vi.spyOn(tauri, "undoRollback").mockRejectedValueOnce(
      JSON.stringify({
        code: "elevation_failed",
        message: "Administrator approval denied",
        admin_items: ["GoodbyeDPI Portable Service"],
      }),
    );

    render(<RollbackView onCountsChanged={vi.fn()} />);

    const sessionsAside = await screen.findByRole("complementary", { name: "Restore Sessions" });
    const sessionButtons = within(sessionsAside).getAllByRole("button");
    expect(sessionButtons[0]).toHaveAttribute("aria-current", "true");

    const skipAdminCheckbox = screen.getByLabelText("Skip items that require Admin permission");
    fireEvent.click(skipAdminCheckbox);

    const undoButtons = screen.getAllByRole("button", { name: "Undo Item" });
    expect(undoButtons[0]).toBeDisabled();

    expect(screen.queryByRole("button", { name: /Undo Group \d+/ })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Undo Windows, Network & App Settings" }));

    const dialog = await screen.findByRole("dialog");
    expect(dialog).not.toHaveTextContent("Admin permission required");
    expect(dialog).toHaveTextContent("Admin operation(s) will be skipped");

    const detailsToggle = within(dialog).getByRole("button", { name: "Show technical details" });
    expect(detailsToggle).toHaveAttribute("aria-expanded", "false");
    fireEvent.click(detailsToggle);
    expect(detailsToggle).toHaveAttribute("aria-expanded", "true");
    expect(dialog).toHaveTextContent("Skipped administrator operations");

    fireEvent.click(within(dialog).getByRole("button", { name: "Undo Restore" }));

    await waitFor(() => {
      expect(within(dialog).getByRole("alert")).toHaveTextContent("Administrator approval denied");
      expect(within(dialog).getByRole("alert")).toHaveTextContent("GoodbyeDPI Portable Service");
    });

    undoSpy.mockRestore();
  });

  it("displays skip_admin_required and skip_unsafe_target diff groups and handles restore progress/cancel", async () => {
    const dryRunSpy = vi.spyOn(tauri, "computeRestoreDryRun").mockResolvedValueOnce({
      report: {
        items: [
          {
            entry_id: "e1",
            item_id: "goodbyedpi",
            item_name: "GoodbyeDPI Service",
            category: "network_vpn",
            restore_phase: 1,
            resolved_target: "C:\\Tools\\goodbyedpi",
            action: "skip_admin_required",
            requires_admin: true,
            os_compat: "common",
            size_bytes: 2048,
            reason: "Skipped due to --skip-admin",
          },
          {
            entry_id: "e2",
            item_id: "unsafe_item",
            item_name: "Suspicious Target",
            category: "app_settings_mods",
            restore_phase: 3,
            resolved_target: "C:\\Windows\\System32\\evil.dll",
            action: "skip_unsafe_target",
            requires_admin: false,
            os_compat: "common",
            size_bytes: 512,
            reason: "Blocked unsafe system path",
          },
        ],
        create_count: 0,
        overwrite_count: 0,
        pending_count: 0,
        os_mismatch_count: 0,
        admin_required_count: 0,
        total_bytes: 2560,
        conflicting_processes: [],
      },
      selected_package_count: 0,
      admin_package_count: 0,
      include_runtimes: true,
      requires_elevation: false,
      admin_items: [],
      current_os: MOCK_CURRENT_OS,
      source_os: MOCK_CURRENT_OS,
      cross_os: false,
    });

    let rejectRestore: ((reason?: unknown) => void) | null = null;
    const executeSpy = vi.spyOn(tauri, "executeRestore").mockImplementationOnce(
      () =>
        new Promise((_, reject) => {
          rejectRestore = reject;
        }),
    );
    const cancelSpy = vi.spyOn(tauri, "cancelActiveOperation").mockResolvedValueOnce(true);

    render(
      <RestoreWizard
        initialBackupDir="F:\\ReclaimBackup_2026-12-18_1430"
        detectedBackups={[]}
        currentHardwareSummary={MOCK_HARDWARE.summary}
        onExit={vi.fn()}
        onOpenVerify={vi.fn()}
        onOpenPending={vi.fn()}
        onOpenRollback={vi.fn()}
        onRestoreFinished={vi.fn()}
      />,
    );

    const dryRunBtn = await screen.findByRole("button", { name: "Preview Changes" });
    fireEvent.click(dryRunBtn);

    expect(await screen.findByText("GoodbyeDPI Service")).toBeInTheDocument();
    expect(screen.getByText("Suspicious Target")).toBeInTheDocument();
    expect(screen.getByText("Admin Skipped")).toBeInTheDocument();
    expect(screen.getByText("Unsafe Blocked")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Start Restore" }));

    expect(await screen.findByRole("progressbar")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    const cancelDialog = await screen.findByRole("dialog");
    fireEvent.click(within(cancelDialog).getByRole("button", { name: "Stop Restore" }));

    await waitFor(() => {
      expect(cancelSpy).toHaveBeenCalledTimes(1);
    });

    await act(async () => {
      rejectRestore?.(JSON.stringify({ code: "cancelled", message: "Cancelled" }));
    });

    expect(await screen.findByText("Restore Cancelled")).toBeInTheDocument();

    dryRunSpy.mockRestore();
    executeSpy.mockRestore();
    cancelSpy.mockRestore();
  });

  it("clears stale inspection when editing backupDir in RestoreWizard and offers Return to Home when done", async () => {
    const onExit = vi.fn();
    render(
      <RestoreWizard
        initialBackupDir=""
        detectedBackups={[]}
        currentHardwareSummary={MOCK_HARDWARE.summary}
        onExit={onExit}
        onOpenVerify={vi.fn()}
        onOpenPending={vi.fn()}
        onOpenRollback={vi.fn()}
        onRestoreFinished={vi.fn()}
      />,
    );

    const dirInput = screen.getByLabelText("Backup Folder Path");
    fireEvent.change(dirInput, { target: { value: "E:\\ReclaimBackup_2026-12-19_2215" } });
    fireEvent.click(screen.getByRole("button", { name: "Inspect Backup" }));

    expect(await screen.findByText("Encrypted Backup Locked")).toBeInTheDocument();

    fireEvent.change(dirInput, { target: { value: "F:\\ReclaimBackup_2026-12-18_1430" } });
    expect(screen.queryByText("Encrypted Backup Locked")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Inspect Backup" }));
    const dryRunBtn = await screen.findByRole("button", { name: "Preview Changes" });
    fireEvent.click(dryRunBtn);

    const recheckBtn = await screen.findByRole("button", { name: "Check Again" });
    fireEvent.click(recheckBtn);
    await waitFor(() => {
      expect(screen.getByText("Brave Browser")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: "Check Again" }));

    const startBtn = await screen.findByRole("button", { name: "Start Restore" });
    await waitFor(() => {
      expect(startBtn).toBeEnabled();
    });
    fireEvent.click(startBtn);

    const doneHomeBtn = await screen.findByRole("button", { name: "Return to Home" });
    fireEvent.click(doneHomeBtn);
    expect(onExit).toHaveBeenCalledTimes(1);
  });

  it("caps rendered Dry-Run diff rows per group at 200 and expands via Show more", async () => {
    const manyItems = Array.from({ length: 250 }, (_, idx) => ({
      entry_id: `ov-${idx}`,
      item_id: `item-${idx}`,
      item_name: `Config File ${idx}`,
      category: "app_settings_mods" as const,
      restore_phase: 3,
      resolved_target: `C:\\Users\\alex\\AppData\\Roaming\\App\\file_${idx}.json`,
      action: "overwrite" as const,
      requires_admin: false,
      os_compat: "common" as const,
      size_bytes: 1024,
      reason: null,
    }));

    const dryRunSpy = vi.spyOn(tauri, "computeRestoreDryRun").mockResolvedValueOnce({
      report: {
        items: manyItems,
        create_count: 0,
        overwrite_count: 250,
        pending_count: 0,
        os_mismatch_count: 0,
        admin_required_count: 0,
        total_bytes: 250 * 1024,
        conflicting_processes: [],
      },
      selected_package_count: 0,
      admin_package_count: 0,
      include_runtimes: true,
      requires_elevation: false,
      admin_items: [],
      current_os: MOCK_CURRENT_OS,
      source_os: MOCK_CURRENT_OS,
      cross_os: false,
    });

    render(
      <RestoreWizard
        initialBackupDir="F:\\ReclaimBackup_2026-12-18_1430"
        detectedBackups={[]}
        currentHardwareSummary={MOCK_HARDWARE.summary}
        onExit={vi.fn()}
        onOpenVerify={vi.fn()}
        onOpenPending={vi.fn()}
        onOpenRollback={vi.fn()}
        onRestoreFinished={vi.fn()}
      />,
    );

    const dryRunBtn = await screen.findByRole("button", { name: "Preview Changes" });
    fireEvent.click(dryRunBtn);

    const showMoreBtn = await screen.findByRole("button", { name: /Show 50 more \(50 remaining\)/ });
    expect(screen.getByText("Config File 199")).toBeInTheDocument();
    expect(screen.queryByText("Config File 200")).not.toBeInTheDocument();

    fireEvent.click(showMoreBtn);
    expect(await screen.findByText("Config File 249")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Show .* more/ })).not.toBeInTheDocument();

    dryRunSpy.mockRestore();
  });

  it("supports roving tabindex in BackupWizard, preserves RecoveryKeyCeremony state across steps, and sets aria-pressed on drives", async () => {
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText: vi.fn(async () => {}) },
      configurable: true,
      writable: true,
    });

    render(<BackupWizard onExit={vi.fn()} onBackupFinished={vi.fn()} />);

    const list = await screen.findByRole("list", { name: "Discovered items" });
    const rows = await within(list).findAllByRole("listitem");
    expect(rows.length).toBeGreaterThan(0);
    const checkboxes = rows.map((row) => within(row).getByRole("checkbox"));
    const firstCheckbox = checkboxes[0];
    expect(firstCheckbox).toHaveAttribute("aria-checked");
    expect(checkboxes.filter((cb) => cb.getAttribute("tabindex") === "0")).toHaveLength(1);

    const beforeChecked = firstCheckbox.getAttribute("aria-checked");
    fireEvent.click(rows[0]);
    expect(firstCheckbox.getAttribute("aria-checked")).not.toBe(beforeChecked);
    fireEvent.click(rows[0]);
    expect(firstCheckbox.getAttribute("aria-checked")).toBe(beforeChecked);

    fireEvent.click(screen.getByRole("button", { name: "Continue to Target" }));

    const driveE = await screen.findByRole("button", { name: /E: ArchiveSSD/ });
    expect(driveE).toHaveAttribute("aria-pressed", "true");

    expect(screen.getByRole("radio", { name: /Standard — No password needed/ })).toBeChecked();
    fireEvent.click(screen.getByRole("radio", { name: /Encrypted — Extra privacy/ }));

    fireEvent.click(await screen.findByRole("button", { name: "Copy Key" }));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Key copied" })).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: "Back to Selection" }));
    await screen.findByRole("list", { name: "Discovered items" });

    fireEvent.click(screen.getByRole("button", { name: "Continue to Target" }));
    expect(await screen.findByRole("button", { name: "Key copied" })).toBeInTheDocument();
  });

  it("filters uninstall_registry in AppPickerDrawer and prevents cross-source ID collisions", () => {
    const onSave = vi.fn();
    const pkgs: PackageEntry[] = [
      {
        id: "shared.tool",
        name: "Shared Tool (winget)",
        version: "1.0.0",
        source: "winget",
        selected: false,
        requires_admin: false,
      },
      {
        id: "shared.tool",
        name: "Shared Tool (Registry)",
        version: "1.0.0",
        source: "uninstall_registry",
        selected: false,
        requires_admin: false,
      },
    ];

    render(
      <AppPickerDrawer
        open={true}
        packages={pkgs}
        selectedPackageIds={[]}
        includeEssentialRuntimes={true}
        onCancel={vi.fn()}
        onSave={onSave}
      />,
    );

    const wingetBox = screen.getByLabelText(/Shared Tool \(winget\)/);
    const registryBox = screen.getByLabelText(/Shared Tool \(Registry\)/);

    fireEvent.click(wingetBox);
    expect(wingetBox).toBeChecked();
    expect(registryBox).not.toBeChecked();
    expect(screen.getByText("1 of 2 selected")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /^Registry/ }));
    expect(screen.queryByLabelText(/Shared Tool \(winget\)/)).not.toBeInTheDocument();
    expect(screen.getByLabelText(/Shared Tool \(Registry\)/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Save Selection" }));
    expect(onSave).toHaveBeenCalledWith(["winget:shared.tool"], true);
  });

  it("resets VerifyView state on path edit, submits on Enter, and shows expected/actual hashes", async () => {
    render(<VerifyView initialBackupDir="F:\\corrupt_backup" />);

    const folderInput = screen.getByLabelText("Backup Folder");
    fireEvent.submit(folderInput.closest("form") as HTMLFormElement);

    expect(await screen.findByText("SHA-256 digest mismatch")).toBeInTheDocument();
    expect(
      screen.queryByText(/Expected check value: 9f86d081884c7d659a2feaa0c55ad015/),
    ).not.toBeInTheDocument();

    const detailsToggle = screen.getByRole("button", { name: "Show technical details" });
    expect(detailsToggle).toHaveAttribute("aria-expanded", "false");
    fireEvent.click(detailsToggle);
    expect(detailsToggle).toHaveAttribute("aria-expanded", "true");
    expect(
      screen.getByText(/Expected check value: 9f86d081884c7d659a2feaa0c55ad015/),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Actual check value: 1b4f0e9851971998e732078544c96b36/),
    ).toBeInTheDocument();

    fireEvent.change(folderInput, { target: { value: "F:\\other_backup" } });
    expect(await screen.findByText("Ready to verify")).toBeInTheDocument();
  });

  it("handles Enter to save and Escape to cancel in PendingView inline remap", async () => {
    render(<PendingView onCountsChanged={vi.fn()} />);

    const remapButtons = await screen.findAllByRole("button", { name: "Choose Folder" });
    fireEvent.click(remapButtons[0]);

    const remapInput = screen.getByLabelText("Enter or browse destination folder…");
    fireEvent.change(remapInput, { target: { value: "D:\\CanceledPath" } });
    fireEvent.keyDown(remapInput, { key: "Escape" });
    expect(screen.queryByLabelText("Enter or browse destination folder…")).not.toBeInTheDocument();

    fireEvent.click(remapButtons[0]);
    const remapInputAgain = screen.getByLabelText("Enter or browse destination folder…");
    fireEvent.change(remapInputAgain, { target: { value: "D:\\Games\\CS2" } });
    fireEvent.keyDown(remapInputAgain, { key: "Enter" });

    await waitFor(() => {
      expect(screen.queryByLabelText("Enter or browse destination folder…")).not.toBeInTheDocument();
    });
    expect(screen.getByText("D:\\Games\\CS2")).toBeInTheDocument();
  });

  it("renders peer h2 cards in HomeView, styles unlicensed status as error, and scans real drivers in drawer", async () => {
    const unlicensedSummary = {
      ...MOCK_SYSTEM_SUMMARY,
      license: {
        ...MOCK_SYSTEM_SUMMARY.license,
        status: "Unlicensed",
      },
    };

    render(
      <HomeView
        summary={unlicensedSummary}
        loading={false}
        error={null}
        onRetry={vi.fn()}
        onNavigate={vi.fn()}
      />,
    );

    const h2s = screen.getAllByRole("heading", { level: 2 });
    expect(h2s.map((h) => h.textContent)).toContain("Create Backup");
    expect(h2s.map((h) => h.textContent)).toContain("Restore Backup");

    const licenseEl = screen.getByText("Unlicensed");
    expect(licenseEl.style.color).toBe("var(--err-fg)");

    fireEvent.click(screen.getByRole("button", { name: "Hardware & Drivers" }));
    const drawer = await screen.findByRole("dialog");
    expect(drawer).toHaveTextContent("Run a system scan to inspect installed 3rd-party drivers");

    fireEvent.click(within(drawer).getByRole("button", { name: "Scan Drivers" }));
    expect(await within(drawer).findByText("NVIDIA GeForce RTX 5070")).toBeInTheDocument();
  });

  it("offers Restore This Backup CTA after VerifyView succeeds", async () => {
    const onRestoreBackup = vi.fn();
    render(
      <VerifyView
        initialBackupDir={"F:\\ReclaimBackup_2026-12-18_1430"}
        onRestoreBackup={onRestoreBackup}
      />,
    );

    const folderInput = screen.getByLabelText("Backup Folder");
    fireEvent.submit(folderInput.closest("form") as HTMLFormElement);

    const restoreBtn = await screen.findByRole("button", { name: "Restore This Backup" });
    fireEvent.click(restoreBtn);
    expect(onRestoreBackup).toHaveBeenCalledWith("F:\\ReclaimBackup_2026-12-18_1430");
  });

  it("hides PendingView recovery key input when no pending entries exist", async () => {
    const listSpy = vi.spyOn(tauri, "listPending").mockResolvedValueOnce([]);
    render(<PendingView onCountsChanged={vi.fn()} />);

    expect(await screen.findByText("No pending restores")).toBeInTheDocument();
    expect(
      screen.queryByLabelText("Recovery Key (if source backup is encrypted)"),
    ).not.toBeInTheDocument();

    listSpy.mockRestore();
  });

  it("formats bytes and durations with locale-aware decimal formatting", () => {
    expect(formatBytes(0, "en")).toBe("0\u00A0B");
    expect(formatBytes(1536, "en")).toBe("1.50\u00A0KB");
    expect(formatBytes(1536, "tr")).toBe("1,50\u00A0KB");
    expect(formatDuration(95, "en")).toBe("1m 35s");
    expect(formatDuration(95, "tr")).toBe("1 dk 35 sn");
  });

  it("defaults appearance to dark/neutral/terracotta and toggles Dev Mode sandbox banner with mock backend override", async () => {
    window.localStorage.clear();
    const writeText = vi.fn(async () => {});
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
      writable: true,
    });

    render(<App />);

    await screen.findByRole("heading", { name: "Create Backup" });
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(document.documentElement.dataset.surface).toBe("neutral");
    expect(document.documentElement.dataset.accent).toBe("terracotta");

    const toggleBtn = screen.getByRole("button", { name: "Dev Mode" });
    expect(toggleBtn).toHaveAttribute("aria-pressed", "false");
    expect(tauri.isDevSimulation()).toBe(false);

    fireEvent.click(toggleBtn);
    await screen.findByRole("heading", { name: "Create Backup" });
    expect(tauri.isDevSimulation()).toBe(true);
    expect(toggleBtn).toHaveAttribute("aria-pressed", "true");
    expect(
      screen.getByText(
        "Simulation mode active — testing with mock data; no real disk or system changes will be made.",
      ),
    ).toBeInTheDocument();

    window.__TAURI_INTERNALS__ = {};
    try {
      const summary = await tauri.getSystemSummary();
      expect(summary.os.computer_name).toBe(MOCK_SYSTEM_SUMMARY.os.computer_name);
    } finally {
      delete window.__TAURI_INTERNALS__;
    }

    fireEvent.click(screen.getByRole("button", { name: "Copy Demo Key" }));
    await screen.findByRole("button", { name: "Copied" });
    expect(writeText).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole("button", { name: "Exit Dev Mode" }));
    await screen.findByRole("heading", { name: "Create Backup" });
    expect(tauri.isDevSimulation()).toBe(false);
    expect(
      screen.queryByText(
        "Simulation mode active — testing with mock data; no real disk or system changes will be made.",
      ),
    ).not.toBeInTheDocument();
  });

  it("preserves verified state on Show Key Again, confirms before Regenerate Key, unlocks via wrote-it-down, and parses key files", async () => {
    expect(extractRecoveryKeyFromText(`Reclaim Recovery Card\nKey: ${MOCK_RECOVERY_KEY_FORMATTED}\n`)).toBe(
      MOCK_RECOVERY_KEY_FORMATTED,
    );
    expect(extractRecoveryKeyFromText("no valid key here")).toBeNull();

    function CeremonyTestHarness() {
      const [key, setKey] = useState(MOCK_RECOVERY_KEY_FORMATTED);
      const [lastFour, setLastFour] = useState(MOCK_RECOVERY_KEY_LAST_FOUR);
      const [verified, setVerified] = useState(false);
      return (
        <div>
          <RecoveryKeyCeremony
            encrypt={true}
            onEncryptChange={vi.fn()}
            hasSensitiveSelected={false}
            unencryptedAcknowledged={false}
            onUnencryptedAcknowledgedChange={vi.fn()}
            backupDest="E:\\"
            recoveryKey={key}
            keyLastFour={lastFour}
            onKeyGenerated={(f, l) => {
              setKey(f);
              setLastFour(l);
            }}
            keyVerified={verified}
            onKeyVerifiedChange={setVerified}
          />
          <div data-testid="verified-flag">{verified ? "yes" : "no"}</div>
        </div>
      );
    }

    render(<CeremonyTestHarness />);
    const beginBtn = screen.getByRole("button", { name: "I've saved it, verify" });
    expect(beginBtn).toBeDisabled();

    fireEvent.click(
      screen.getByLabelText(
        "I saved this key outside this PC (second USB, phone photo, paper, or cloud note/email)",
      ),
    );
    expect(beginBtn).toBeEnabled();

    fireEvent.click(beginBtn);
    const verifyInput = screen.getByLabelText("Last 4 characters of recovery key");
    fireEvent.change(verifyInput, { target: { value: MOCK_RECOVERY_KEY_LAST_FOUR } });
    fireEvent.click(screen.getByRole("button", { name: "Confirm Key" }));

    expect(screen.getByTestId("verified-flag")).toHaveTextContent("yes");
    expect(screen.getByTestId("recovery-key-display").textContent).toContain("••••");

    fireEvent.click(screen.getByRole("button", { name: "Show Key Again" }));
    expect(screen.getByTestId("verified-flag")).toHaveTextContent("yes");
    expect(screen.getByTestId("recovery-key-display").textContent).toBe(MOCK_RECOVERY_KEY_FORMATTED);

    fireEvent.click(screen.getByRole("button", { name: "Hide Key" }));
    expect(screen.getByTestId("verified-flag")).toHaveTextContent("yes");
    expect(screen.getByTestId("recovery-key-display").textContent).toContain("••••");

    fireEvent.click(screen.getByRole("button", { name: "Regenerate Key" }));
    expect(
      screen.getByText("Replace this key? Your saved copy and verification will be cleared."),
    ).toBeInTheDocument();
    expect(screen.getByTestId("verified-flag")).toHaveTextContent("yes");

    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(
      screen.queryByText("Replace this key? Your saved copy and verification will be cleared."),
    ).not.toBeInTheDocument();
  });

  it("shows unencrypted sensitive risk reason in BackupWizard, scopes pre-format checklist per backup, omits key item when plain, and blocks ready badge on verify failure", async () => {
    window.localStorage.clear();
    const lockSpy = vi
      .spyOn(tauri, "checkLockingProcesses")
      .mockResolvedValue({ running: [], locking: [] });
    const startBackupSpy = vi.spyOn(tauri, "startBackup").mockResolvedValueOnce({
      backup_id: "bkp-test-1",
      backup_dir: "E:\\ReclaimBackup_Plain_VerifyFail",
      total_files: 12,
      total_bytes: 4096,
      encrypted: false,
      key_last_four: null,
      skipped_files: [],
      verify_report: {
        ok: false,
        total_files: 12,
        verified_files: 11,
        failures: [
          {
            path: "settings.json",
            kind: "hash_mismatch",
            expected_hash: "aaa",
            actual_hash: "bbb",
            message: "Digest mismatch",
          },
        ],
      },
    });

    render(<BackupWizard onExit={vi.fn()} onBackupFinished={vi.fn()} />);

    await screen.findByRole("list", { name: "Discovered items" });

    const scanTrigger = screen.getByRole("button", { name: "Scan options" });
    fireEvent.click(scanTrigger);
    expect(screen.getByRole("dialog", { name: "Scan options" })).toBeInTheDocument();
    fireEvent.keyDown(window, { key: "Escape" });
    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: "Scan options" })).not.toBeInTheDocument();
    });
    expect(document.activeElement).toBe(scanTrigger);

    fireEvent.click(screen.getByRole("button", { name: "Continue to Target" }));

    expect(
      await screen.findByRole("radio", { name: /Standard — No password needed/ }),
    ).toBeChecked();

    expect(
      screen.getByText("Confirm the unencrypted sensitive-data warning above"),
    ).toBeInTheDocument();

    fireEvent.click(
      screen.getByLabelText("I accept the risk of storing sensitive credentials without encryption."),
    );
    fireEvent.click(screen.getByRole("button", { name: "Start Backup" }));

    expect(await screen.findByText("Backup Completed with Verification Errors")).toBeInTheDocument();
    const checklistBoxes = screen.getAllByRole("checkbox");
    expect(checklistBoxes).toHaveLength(4);
    expect(
      screen.getByText("Safely eject and unplug your backup USB before formatting"),
    ).toBeInTheDocument();
    expect(
      screen.queryByText(
        "Confirm Recovery Key card is stored outside C: and outside the backup folder",
      ),
    ).not.toBeInTheDocument();

    for (const box of checklistBoxes) {
      fireEvent.click(box);
    }

    expect(screen.getByText("Verification failed")).toBeInTheDocument();
    expect(screen.queryByText("Ready to format")).not.toBeInTheDocument();
    expect(
      window.localStorage.getItem("reclaim.preFormatChecklist:E:\\ReclaimBackup_Plain_VerifyFail"),
    ).toContain("\"1\":true");

    lockSpy.mockRestore();
    startBackupSpy.mockRestore();
  });

  it("warns on invalid Crockford chars and keeps Detected on Drives accessible in RestoreWizard, and wires Home Refresh + Verify quick-picks", async () => {
    const onRefresh = vi.fn();
    const { unmount } = render(
      <HomeView
        summary={MOCK_SYSTEM_SUMMARY}
        loading={false}
        error={null}
        onRetry={vi.fn()}
        onRefresh={onRefresh}
        onNavigate={vi.fn()}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(onRefresh).toHaveBeenCalledTimes(1);
    unmount();

    const { unmount: unmountVerify } = render(
      <VerifyView
        initialBackupDir=""
        detectedBackups={MOCK_SYSTEM_SUMMARY.detected_backups}
      />,
    );
    const chip = screen.getByRole("button", {
      name: MOCK_SYSTEM_SUMMARY.detected_backups[0].folder_name,
    });
    fireEvent.click(chip);
    expect(screen.getByLabelText("Backup Folder")).toHaveValue(
      MOCK_SYSTEM_SUMMARY.detected_backups[0].path,
    );
    unmountVerify();

    render(
      <RestoreWizard
        initialBackupDir=""
        detectedBackups={MOCK_SYSTEM_SUMMARY.detected_backups}
        currentHardwareSummary={MOCK_HARDWARE.summary}
        onExit={vi.fn()}
        onOpenVerify={vi.fn()}
        onOpenPending={vi.fn()}
        onOpenRollback={vi.fn()}
        onRestoreFinished={vi.fn()}
      />,
    );

    const dirInput = screen.getByLabelText("Backup Folder Path");
    fireEvent.change(dirInput, { target: { value: "E:\\ReclaimBackup_2026-12-19_2215" } });
    fireEvent.click(screen.getByRole("button", { name: "Inspect Backup" }));

    const keyInput = await screen.findByLabelText("Full 54-character Recovery Key");
    fireEvent.change(keyInput, { target: { value: "ABCD-ILO1" } });
    expect(
      screen.getByText("Characters I, L, O are never used in Recovery Keys and were ignored."),
    ).toBeInTheDocument();
    expect(screen.getByText("Detected on Drives")).toBeInTheDocument();
  });

  it("auto-detects Turkish system locale on first launch and respects saved reclaim.locale", async () => {
    const originalLanguage = navigator.language;
    window.localStorage.clear();
    try {
      Object.defineProperty(navigator, "language", {
        value: "tr-TR",
        configurable: true,
      });

      const firstRender = render(<App />);
      await waitFor(() => {
        expect(document.documentElement.lang).toBe("tr");
      });
      firstRender.unmount();

      window.localStorage.setItem("reclaim.locale", "en");
      const secondRender = render(<App />);
      await waitFor(() => {
        expect(document.documentElement.lang).toBe("en");
      });
      secondRender.unmount();
    } finally {
      window.localStorage.clear();
      Object.defineProperty(navigator, "language", {
        value: originalLanguage,
        configurable: true,
      });
    }
  });

  it("renders dismissible first-launch guide banner in HomeView, opens tutorial, and persists dismissal", () => {
    window.localStorage.clear();
    const onOpenTutorial = vi.fn();

    const firstRender = render(
      <HomeView
        summary={MOCK_SYSTEM_SUMMARY}
        loading={false}
        error={null}
        onRetry={vi.fn()}
        onOpenTutorial={onOpenTutorial}
        onNavigate={vi.fn()}
      />,
    );

    const banner = screen.getByRole("region", { name: "First-time setup guide" });
    expect(banner).toHaveTextContent("First time formatting your PC?");

    fireEvent.click(within(banner).getByRole("button", { name: "Read 1-Minute Guide" }));
    expect(onOpenTutorial).toHaveBeenCalledTimes(1);

    fireEvent.click(within(banner).getByRole("button", { name: "Dismiss guide banner" }));
    expect(screen.queryByRole("region", { name: "First-time setup guide" })).not.toBeInTheDocument();
    expect(window.localStorage.getItem("reclaim.guideBannerDismissed")).toBe("1");
    firstRender.unmount();

    render(
      <HomeView
        summary={MOCK_SYSTEM_SUMMARY}
        loading={false}
        error={null}
        onRetry={vi.fn()}
        onOpenTutorial={onOpenTutorial}
        onNavigate={vi.fn()}
      />,
    );
    expect(screen.queryByRole("region", { name: "First-time setup guide" })).not.toBeInTheDocument();
    window.localStorage.clear();
  });

  it("orders everyday categories first in BackupWizard, marks empty categories, scopes .env button to dev_ai, shows browser reminder, and refreshes drives on Step 2", async () => {
    const scanSpy = vi.spyOn(tauri, "scanEnvironment").mockResolvedValueOnce({
      ...MOCK_SCAN_RESULT,
      items: MOCK_SCAN_RESULT.items.filter((item) => item.category !== "game_saves"),
    });
    const summarySpy = vi.spyOn(tauri, "getSystemSummary").mockResolvedValueOnce({
      ...MOCK_SYSTEM_SUMMARY,
      drives: [
        ...MOCK_SYSTEM_SUMMARY.drives,
        {
          drive_letter: "G:",
          label: "FreshUSB",
          file_system: "exFAT",
          total_bytes: 128_000_000_000,
          free_bytes: 120_000_000_000,
          physical_disk_number: 3,
          is_system_drive: false,
          same_physical_disk_as_system: false,
          is_removable: true,
        },
      ],
    });

    render(<BackupWizard onExit={vi.fn()} onBackupFinished={vi.fn()} />);

    await screen.findByRole("list", { name: "Discovered items" });

    const categoriesAside = screen.getByRole("complementary", { name: "Backup categories" });
    const categoryButtons = within(categoriesAside)
      .getAllByRole("button")
      .filter((btn) => btn.textContent !== "Add Custom Folder");
    expect(categoryButtons[0]).toHaveTextContent("Personal & Cloud");
    expect(categoryButtons[1]).toHaveTextContent("Browsers");
    expect(categoryButtons[categoryButtons.length - 1]).toHaveTextContent("Developer & AI");

    const emptyRow = within(categoriesAside)
      .getByRole("button", { name: /Game Saves & Configs/ })
      .closest("[data-empty]");
    expect(emptyRow).toHaveAttribute("data-empty", "true");

    expect(
      screen.getByText(/Important note about browser passwords/),
    ).toBeInTheDocument();

    expect(screen.queryByRole("button", { name: "Add .env Folder" })).not.toBeInTheDocument();
    fireEvent.click(within(categoriesAside).getByRole("button", { name: /Developer & AI/ }));
    expect(screen.getByRole("button", { name: "Add .env Folder" })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Continue to Target" }));
    const refreshBtn = await screen.findByRole("button", { name: "Refresh Drives" });
    expect(screen.queryByRole("button", { name: /G: FreshUSB/ })).not.toBeInTheDocument();

    fireEvent.click(refreshBtn);
    expect(await screen.findByRole("button", { name: /G: FreshUSB/ })).toBeInTheDocument();

    scanSpy.mockRestore();
    summarySpy.mockRestore();
  });

  it("hides 54-char key input in VerifyView for unencrypted quick-pick backups and reveals it on Enter a key anyway", () => {
    render(
      <VerifyView
        initialBackupDir=""
        detectedBackups={MOCK_SYSTEM_SUMMARY.detected_backups}
      />,
    );

    const plainBackup = MOCK_SYSTEM_SUMMARY.detected_backups[1];
    expect(plainBackup.encrypted).toBe(false);

    fireEvent.click(screen.getByRole("button", { name: plainBackup.folder_name }));
    expect(
      screen.queryByLabelText("Recovery Key (only for encrypted backups)"),
    ).not.toBeInTheDocument();
    expect(screen.getByText("Unencrypted backup — no recovery key needed.")).toBeInTheDocument();

    const enterAnywayBtn = screen.getByRole("button", { name: "Enter a key anyway" });
    fireEvent.click(enterAnywayBtn);
    expect(screen.getByLabelText("Recovery Key (only for encrypted backups)")).toBeInTheDocument();
  });

  it("leads with plain-language summaries in RollbackView and toggles technical details via aria-expanded", async () => {
    render(<RollbackView onCountsChanged={vi.fn()} />);

    const detailButtons = await screen.findAllByRole("button", { name: "Show technical details" });
    expect(detailButtons.length).toBeGreaterThan(1);
    expect(
      screen.getAllByText(
        "Restores 1 previous file(s) and removes 2 added file(s) · Reverts 1 system/network setting(s) · Removes 1 background service(s)",
      ).length,
    ).toBeGreaterThan(0);

    expect(screen.queryByText(/sess_/)).not.toBeInTheDocument();
    expect(screen.queryByText("DEL DIR")).not.toBeInTheDocument();

    expect(detailButtons[0]).toHaveAttribute("aria-expanded", "false");
    fireEvent.click(detailButtons[0]);
    expect(detailButtons[0]).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByText(/sess_/)).toBeInTheDocument();

    expect(detailButtons[1]).toHaveAttribute("aria-expanded", "false");
    fireEvent.click(detailButtons[1]);
    expect(detailButtons[1]).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByText("SERVICE")).toBeInTheDocument();
    expect(screen.getByText("DEL DIR")).toBeInTheDocument();

    fireEvent.click(detailButtons[1]);
    expect(detailButtons[1]).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByText("DEL DIR")).not.toBeInTheDocument();
  });

  it("renders friendly process names with raw exe tooltips in RestoreWizard conflict banner", async () => {
    const dryRunSpy = vi.spyOn(tauri, "computeRestoreDryRun").mockResolvedValueOnce({
      report: {
        items: [
          {
            entry_id: "e1",
            item_id: "browser_chrome",
            item_name: "Chrome Bookmarks",
            category: "browsers",
            restore_phase: 5,
            resolved_target: "C:\\Users\\alex\\AppData\\Local\\Google\\Chrome",
            action: "overwrite",
            requires_admin: false,
            os_compat: "common",
            size_bytes: 2048,
            reason: null,
          },
        ],
        create_count: 0,
        overwrite_count: 1,
        pending_count: 0,
        os_mismatch_count: 0,
        admin_required_count: 0,
        total_bytes: 2048,
        conflicting_processes: ["chrome.exe", "msedge.exe"],
      },
      selected_package_count: 0,
      admin_package_count: 0,
      include_runtimes: true,
      requires_elevation: false,
      admin_items: [],
      current_os: MOCK_CURRENT_OS,
      source_os: MOCK_CURRENT_OS,
      cross_os: false,
    });

    render(
      <RestoreWizard
        initialBackupDir="F:\\ReclaimBackup_2026-12-18_1430"
        detectedBackups={[]}
        currentHardwareSummary={MOCK_HARDWARE.summary}
        onExit={vi.fn()}
        onOpenVerify={vi.fn()}
        onOpenPending={vi.fn()}
        onOpenRollback={vi.fn()}
        onRestoreFinished={vi.fn()}
      />,
    );

    fireEvent.click(await screen.findByRole("button", { name: "Preview Changes" }));

    const alert = await screen.findByRole("alert");
    const chromeBadge = within(alert).getByText("Google Chrome");
    expect(chromeBadge).toHaveAttribute("title", "chrome.exe");
    const edgeBadge = within(alert).getByText("Microsoft Edge");
    expect(edgeBadge).toHaveAttribute("title", "msedge.exe");
    expect(within(alert).queryByText("chrome.exe")).not.toBeInTheDocument();

    dryRunSpy.mockRestore();
  });

  it("keeps empty selection empty across BackupWizard rescan and only selects newly added custom folder", async () => {
    const baseItems = MOCK_SCAN_RESULT.items
      .filter((item) => item.category === "personal_cloud")
      .slice(0, 2)
      .map((item) => ({ ...item, selected_by_default: true }));
    const customItem = {
      ...baseItems[0],
      id: "custom_folder_0",
      name: "CustomNotes",
      source_paths: ["D:\\CustomNotes"],
      restore_target: "D:\\CustomNotes",
      selected_by_default: true,
    };

    const scanSpy = vi
      .spyOn(tauri, "scanEnvironment")
      .mockImplementation(async (options) => ({
        ...MOCK_SCAN_RESULT,
        items:
          options?.customFolders && options.customFolders.length > 0
            ? [...baseItems, customItem]
            : baseItems,
      }));
    const pickSpy = vi.spyOn(tauri, "pickFolderDialog").mockResolvedValueOnce("D:\\CustomNotes");

    render(<BackupWizard onExit={vi.fn()} onBackupFinished={vi.fn()} />);

    const list = await screen.findByRole("list", { name: "Discovered items" });
    await within(list).findAllByRole("listitem");

    const continueBtn = screen.getByRole("button", { name: "Continue to Target" });
    expect(continueBtn).toBeEnabled();

    fireEvent.click(screen.getByRole("button", { name: "Clear visible" }));
    expect(continueBtn).toBeDisabled();

    fireEvent.click(screen.getByRole("button", { name: "Rescan" }));
    await waitFor(() => {
      expect(scanSpy).toHaveBeenCalledTimes(2);
    });
    expect(continueBtn).toBeDisabled();

    fireEvent.click(screen.getByRole("button", { name: "Add Custom Folder" }));
    expect(await within(list).findByText("CustomNotes")).toBeInTheDocument();
    expect(continueBtn).toBeEnabled();

    const rows = within(list).getAllByRole("listitem");
    const checkedRows = rows.filter(
      (row) => within(row).getByRole("checkbox").getAttribute("aria-checked") === "true",
    );
    expect(checkedRows).toHaveLength(1);
    expect(checkedRows[0]).toHaveTextContent("CustomNotes");

    scanSpy.mockRestore();
    pickSpy.mockRestore();
  });

  it("hides PendingView recovery key input for unencrypted backups and reveals it via Enter a key anyway", async () => {
    const plainBackup = MOCK_SYSTEM_SUMMARY.detected_backups[1];
    expect(plainBackup.encrypted).toBe(false);

    const listSpy = vi.spyOn(tauri, "listPending").mockResolvedValueOnce([
      {
        id: "pend_plain_1",
        backup_id: "bkp_plain_test",
        backup_dir: plainBackup.path,
        entry_id: "entry_plain_1",
        item_id: "steam_userdata",
        item_name: "CS2 Autoexec & Video Config",
        original_target_token: "{STEAM_LIBRARY:730}\\game\\csgo\\cfg",
        resolved_target: "E:\\SteamLibrary\\steamapps\\common\\Counter-Strike Global Offensive\\game\\csgo\\cfg",
        remapped_target: null,
        reason: "Steam game library path detected on rescan",
        ready: true,
        created_at: new Date().toISOString(),
      },
    ]);

    render(
      <PendingView
        detectedBackups={MOCK_SYSTEM_SUMMARY.detected_backups}
        onCountsChanged={vi.fn()}
      />,
    );

    expect(await screen.findByText("CS2 Autoexec & Video Config")).toBeInTheDocument();
    expect(
      screen.queryByLabelText("Recovery Key (if source backup is encrypted)"),
    ).not.toBeInTheDocument();
    expect(screen.getByText("Unencrypted backup — no recovery key needed.")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Enter a key anyway" }));
    expect(
      screen.getByLabelText("Recovery Key (if source backup is encrypted)"),
    ).toBeInTheDocument();

    listSpy.mockRestore();
  });

  it("uses localized group names without orphaned numbers in RollbackView and avoids stuttering Admin warning", async () => {
    render(<RollbackView onCountsChanged={vi.fn()} />);

    const phaseBtn = await screen.findByRole("button", {
      name: "Undo Portable Tools & Background Services",
    });
    expect(screen.queryByRole("button", { name: /Undo Group \d+/ })).not.toBeInTheDocument();

    fireEvent.click(phaseBtn);
    const dialog = await screen.findByRole("dialog");
    expect(dialog).toHaveTextContent("Undo all active items in Portable Tools & Background Services");
    expect(dialog).toHaveTextContent("Admin permission required");
    expect(dialog).not.toHaveTextContent(/Admin\s*—\s*Admin/i);
  });

  it("omits unchecked custom folders and apps_toolchains packages from startBackup, and ignores Space on nested buttons", async () => {
    const appsItem = MOCK_SCAN_RESULT.items.find((item) => item.id === "apps_packages_inventory");
    const firefoxItem = MOCK_SCAN_RESULT.items.find((item) => item.id === "browser_firefox");
    expect(appsItem).toBeDefined();
    expect(firefoxItem).toBeDefined();
    if (!appsItem || !firefoxItem) {
      return;
    }

    const customItem = {
      ...firefoxItem,
      id: "custom_folder_0",
      name: "MyCustomFolder",
      category: "personal_cloud" as const,
      source_paths: ["D:\\MyCustomFolder"],
      restore_target: "D:\\MyCustomFolder",
      sensitivity: "normal" as const,
      selected_by_default: true,
    };

    const scanSpy = vi
      .spyOn(tauri, "scanEnvironment")
      .mockImplementation(async (options) => ({
        ...MOCK_SCAN_RESULT,
        items:
          options?.customFolders && options.customFolders.length > 0
            ? [appsItem, firefoxItem, customItem]
            : [appsItem, firefoxItem],
      }));
    const pickSpy = vi.spyOn(tauri, "pickFolderDialog").mockResolvedValueOnce("D:\\MyCustomFolder");
    const lockSpy = vi
      .spyOn(tauri, "checkLockingProcesses")
      .mockResolvedValue({ running: [], locking: [] });
    const startBackupSpy = vi.spyOn(tauri, "startBackup").mockResolvedValueOnce({
      backup_id: "bkp-custom-test",
      backup_dir: "E:\\ReclaimBackup_CustomTest",
      total_files: 4,
      total_bytes: 1024,
      encrypted: false,
      key_last_four: null,
      skipped_files: [],
      verify_report: {
        ok: true,
        total_files: 4,
        verified_files: 4,
        failures: [],
      },
    });

    render(<BackupWizard onExit={vi.fn()} onBackupFinished={vi.fn()} />);

    const list = await screen.findByRole("list", { name: "Discovered items" });
    fireEvent.click(screen.getByRole("button", { name: "Add Custom Folder" }));

    const customRow = (await within(list).findByText("MyCustomFolder")).closest(
      "[role='listitem']",
    ) as HTMLElement;
    expect(within(customRow).getByRole("checkbox")).toHaveAttribute("aria-checked", "true");
    fireEvent.click(customRow);
    expect(within(customRow).getByRole("checkbox")).toHaveAttribute("aria-checked", "false");

    const categoriesAside = screen.getByRole("complementary", { name: "Backup categories" });
    fireEvent.click(within(categoriesAside).getByRole("button", { name: /Apps & Tools/ }));

    const appsRow = (
      await within(list).findByText("Installed Apps & Toolchains Inventory")
    ).closest("[role='listitem']") as HTMLElement;
    const appsCheckbox = within(appsRow).getByRole("checkbox");
    expect(appsCheckbox).toHaveAttribute("aria-checked", "true");

    const selectAppsBtn = within(appsRow).getByRole("button", { name: /Select Apps/ });
    fireEvent.keyDown(selectAppsBtn, { key: " " });
    expect(appsCheckbox).toHaveAttribute("aria-checked", "true");

    fireEvent.click(appsRow);
    expect(appsCheckbox).toHaveAttribute("aria-checked", "false");

    fireEvent.click(screen.getByRole("button", { name: "Continue to Target" }));
    fireEvent.click(await screen.findByRole("button", { name: "Start Backup" }));

    await waitFor(() => {
      expect(startBackupSpy).toHaveBeenCalledTimes(1);
    });
    expect(startBackupSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        custom_folders: [],
        selected_package_ids: [],
        include_essential_runtimes: false,
      }),
    );

    scanSpy.mockRestore();
    pickSpy.mockRestore();
    lockSpy.mockRestore();
    startBackupSpy.mockRestore();
  });

  it("does not auto-select C: and displays noSafeDriveBanner when zero safe drives exist in BackupWizard", async () => {
    const unsafeDrives = MOCK_SCAN_RESULT.drives.filter(
      (drive) => drive.is_system_drive || drive.same_physical_disk_as_system,
    );
    const scanSpy = vi.spyOn(tauri, "scanEnvironment").mockResolvedValueOnce({
      ...MOCK_SCAN_RESULT,
      drives: unsafeDrives,
    });

    render(<BackupWizard onExit={vi.fn()} onBackupFinished={vi.fn()} />);

    await screen.findByRole("list", { name: "Discovered items" });
    fireEvent.click(screen.getByRole("button", { name: "Continue to Target" }));

    expect(
      await screen.findByText(
        "No USB or external drive found. Plug one in and click Refresh Drives.",
      ),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /C: Windows/ })).toHaveAttribute(
      "aria-pressed",
      "false",
    );
    expect(screen.getByRole("button", { name: /D: SystemSplit/ })).toHaveAttribute(
      "aria-pressed",
      "false",
    );
    expect(screen.getByRole("button", { name: "Start Backup" })).toBeDisabled();

    scanSpy.mockRestore();
  });

  it("keeps Step 3 active and blocks jumping back to Step 2 after completing an encrypted backup", async () => {
    const lockSpy = vi
      .spyOn(tauri, "checkLockingProcesses")
      .mockResolvedValue({ running: [], locking: [] });
    const genKeySpy = vi.spyOn(tauri, "generateRecoveryKey").mockResolvedValue({
      formatted: MOCK_RECOVERY_KEY_FORMATTED,
      last_four: MOCK_RECOVERY_KEY_LAST_FOUR,
    });
    const startBackupSpy = vi.spyOn(tauri, "startBackup").mockResolvedValueOnce({
      backup_id: "bkp-enc-done",
      backup_dir: "E:\\ReclaimBackup_EncryptedDone",
      total_files: 6,
      total_bytes: 2048,
      encrypted: true,
      key_last_four: MOCK_RECOVERY_KEY_LAST_FOUR,
      skipped_files: [],
      verify_report: {
        ok: true,
        total_files: 6,
        verified_files: 6,
        failures: [],
      },
    });

    render(<BackupWizard onExit={vi.fn()} onBackupFinished={vi.fn()} />);

    await screen.findByRole("list", { name: "Discovered items" });
    fireEvent.click(screen.getByRole("button", { name: "Continue to Target" }));

    fireEvent.click(
      await screen.findByRole("radio", { name: /Encrypted — Extra privacy/ }),
    );
    fireEvent.click(
      await screen.findByLabelText(
        "I saved this key outside this PC (second USB, phone photo, paper, or cloud note/email)",
      ),
    );
    fireEvent.click(screen.getByRole("button", { name: "I've saved it, verify" }));
    fireEvent.change(screen.getByLabelText("Last 4 characters of recovery key"), {
      target: { value: MOCK_RECOVERY_KEY_LAST_FOUR },
    });
    fireEvent.click(screen.getByRole("button", { name: "Confirm Key" }));

    const startBtn = screen.getByRole("button", { name: "Start Backup" });
    await waitFor(() => {
      expect(startBtn).toBeEnabled();
    });
    fireEvent.click(startBtn);

    expect(await screen.findByText("Backup Complete & Verified")).toBeInTheDocument();

    const stepsNav = screen.getByRole("navigation", { name: "Backup steps" });
    const step1Btn = within(stepsNav).getByRole("button", { name: "1. Scan & Select" });
    const step2Btn = within(stepsNav).getByRole("button", { name: "2. Drive & Protection" });
    const step3Btn = within(stepsNav).getByRole("button", { name: "3. Run & Verify" });

    expect(step1Btn).toBeDisabled();
    expect(step2Btn).toBeDisabled();
    expect(step3Btn).toHaveAttribute("aria-current", "step");

    fireEvent.click(step2Btn);
    expect(step3Btn).toHaveAttribute("aria-current", "step");
    expect(screen.getByText("Backup Complete & Verified")).toBeInTheDocument();

    lockSpy.mockRestore();
    genKeySpy.mockRestore();
    startBackupSpy.mockRestore();
  });

  it("renders Phase 2 package summary exactly once in RestoreWizard for packages-only manifests", async () => {
    const baseManifest = createMockManifest(false);
    const packagesOnlyManifest = {
      ...baseManifest,
      entries: [],
      packages: baseManifest.packages.slice(0, 2),
      total_bytes: 0,
      total_files: 0,
    };

    const inspectSpy = vi.spyOn(tauri, "inspectBackup").mockResolvedValueOnce({
      backup_dir: "F:\\ReclaimBackup_PackagesOnly",
      locked: false,
      header: {
        format_version: 1,
        encrypted: false,
        created_at: packagesOnlyManifest.created_at,
        source_os_summary: "Windows 11 Pro 24H2 (26100)",
      },
      manifest: packagesOnlyManifest,
      current_os: MOCK_CURRENT_OS,
      cross_os: false,
      compatible_count: 0,
      mismatched_items: [],
    });

    render(
      <RestoreWizard
        initialBackupDir="F:\\ReclaimBackup_PackagesOnly"
        detectedBackups={[]}
        currentHardwareSummary={MOCK_HARDWARE.summary}
        onExit={vi.fn()}
        onOpenVerify={vi.fn()}
        onOpenPending={vi.fn()}
        onOpenRollback={vi.fn()}
        onRestoreFinished={vi.fn()}
      />,
    );

    const summaries = await screen.findAllByText(
      "Apps to install: 2 selected · Essential Runtimes: Enabled",
    );
    expect(summaries).toHaveLength(1);

    inspectSpy.mockRestore();
  });

  it("shows recovery key input and undetectedBackupNotice in PendingView when backup_dir is absent from detectedBackups", async () => {
    const listSpy = vi.spyOn(tauri, "listPending").mockResolvedValueOnce([
      {
        id: "pend_missing_usb",
        backup_id: "bkp_unmounted",
        backup_dir: "Z:\\UnmountedUSB\\ReclaimBackup_2026-12-20",
        entry_id: "entry_99",
        item_id: "steam_userdata",
        item_name: "Unmounted Backup Item",
        original_target_token: "{STEAM_LIBRARY:730}\\game\\csgo\\cfg",
        resolved_target: null,
        remapped_target: null,
        reason: "Waiting for backup drive",
        ready: false,
        created_at: new Date().toISOString(),
      },
    ]);

    render(
      <PendingView
        detectedBackups={MOCK_SYSTEM_SUMMARY.detected_backups}
        onCountsChanged={vi.fn()}
      />,
    );

    expect(await screen.findByText("Unmounted Backup Item")).toBeInTheDocument();
    expect(
      screen.getByLabelText("Recovery Key (if source backup is encrypted)"),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "Connect your backup USB drive to apply pending items. If the backup is encrypted, enter your Recovery Key below.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.queryByText("Unencrypted backup — no recovery key needed."),
    ).not.toBeInTheDocument();

    listSpy.mockRestore();
  });

  it("clears stale recoveryKey when editing backupDir in RestoreWizard and passes null key on inspect", async () => {
    const lockedResponse = (dir: string) => ({
      backup_dir: dir,
      locked: true,
      header: {
        format_version: 1,
        encrypted: true,
        created_at: new Date().toISOString(),
        source_os_summary: "Windows 11 Pro 24H2 (26100)",
      },
      manifest: null,
      current_os: MOCK_CURRENT_OS,
      cross_os: false,
      compatible_count: 0,
      mismatched_items: [],
    });

    const inspectSpy = vi
      .spyOn(tauri, "inspectBackup")
      .mockResolvedValueOnce(lockedResponse("E:\\ReclaimBackup_EncA"))
      .mockResolvedValueOnce(lockedResponse("E:\\ReclaimBackup_EncB"));

    try {
      render(
        <RestoreWizard
          initialBackupDir=""
          detectedBackups={[]}
          currentHardwareSummary={MOCK_HARDWARE.summary}
          onExit={vi.fn()}
          onOpenVerify={vi.fn()}
          onOpenPending={vi.fn()}
          onOpenRollback={vi.fn()}
          onRestoreFinished={vi.fn()}
        />,
      );

      const dirInput = screen.getByLabelText("Backup Folder Path");
      fireEvent.change(dirInput, { target: { value: "E:\\ReclaimBackup_EncA" } });
      fireEvent.click(screen.getByRole("button", { name: "Inspect Backup" }));

      const keyInput = await screen.findByLabelText("Full 54-character Recovery Key");
      fireEvent.change(keyInput, { target: { value: MOCK_RECOVERY_KEY_FORMATTED } });
      expect(keyInput).toHaveValue(MOCK_RECOVERY_KEY_FORMATTED);

      fireEvent.change(dirInput, { target: { value: "E:\\ReclaimBackup_EncB" } });
      fireEvent.click(screen.getByRole("button", { name: "Inspect Backup" }));

      const nextKeyInput = await screen.findByLabelText("Full 54-character Recovery Key");
      expect(nextKeyInput).toHaveValue("");
      expect(inspectSpy).toHaveBeenNthCalledWith(2, "E:\\ReclaimBackup_EncB", null);
    } finally {
      inspectSpy.mockRestore();
    }
  });

  it("locks Step 1 and Step 2 in the RestoreWizard header stepper after restore completes", async () => {
    const manifest = createMockManifest(true);
    const inspectSpy = vi.spyOn(tauri, "inspectBackup").mockResolvedValueOnce({
      backup_dir: "E:\\ReclaimBackup_EncryptedDone",
      locked: false,
      header: {
        format_version: 1,
        encrypted: true,
        created_at: manifest.created_at,
        source_os_summary: "Windows 11 Pro 24H2 (26100)",
      },
      manifest,
      current_os: MOCK_CURRENT_OS,
      cross_os: false,
      compatible_count: manifest.entries.length,
      mismatched_items: [],
    });
    const dryRunSpy = vi.spyOn(tauri, "computeRestoreDryRun").mockResolvedValueOnce({
      report: {
        items: [],
        create_count: 1,
        overwrite_count: 0,
        pending_count: 0,
        os_mismatch_count: 0,
        admin_required_count: 0,
        total_bytes: 1024,
        conflicting_processes: [],
      },
      selected_package_count: 0,
      admin_package_count: 0,
      include_runtimes: true,
      requires_elevation: false,
      admin_items: [],
      current_os: MOCK_CURRENT_OS,
      source_os: MOCK_CURRENT_OS,
      cross_os: false,
    });
    const executeSpy = vi.spyOn(tauri, "executeRestore").mockResolvedValueOnce({
      result: {
        session_id: "sess_enc_done",
        created_files: 1,
        overwritten_files: 0,
        enqueued_pending: 0,
        skipped_os_mismatch: 0,
        skipped_admin: 0,
        bytes_restored: 1024,
      },
      package_report: null,
      elevated_applied: false,
      elevated_warnings: [],
      skipped_admin_items: [],
      pending_count_added: 0,
    });

    try {
      render(
        <RestoreWizard
          initialBackupDir="E:\\ReclaimBackup_EncryptedDone"
          detectedBackups={[]}
          currentHardwareSummary={MOCK_HARDWARE.summary}
          onExit={vi.fn()}
          onOpenVerify={vi.fn()}
          onOpenPending={vi.fn()}
          onOpenRollback={vi.fn()}
          onRestoreFinished={vi.fn()}
        />,
      );

      fireEvent.click(await screen.findByRole("button", { name: "Preview Changes" }));
      const startBtn = await screen.findByRole("button", { name: "Start Restore" });
      await waitFor(() => {
        expect(startBtn).toBeEnabled();
      });
      fireEvent.click(startBtn);

      expect(await screen.findByText("Restore Completed")).toBeInTheDocument();

      const stepsNav = screen.getByRole("navigation", { name: "Restore steps" });
      const step1Btn = within(stepsNav).getByRole("button", { name: "1. Select & Unlock" });
      const step2Btn = within(stepsNav).getByRole("button", { name: "2. Inspect & Pick" });
      const step3Btn = within(stepsNav).getByRole("button", { name: "3. Preview & Apply" });

      expect(step1Btn).toBeDisabled();
      expect(step2Btn).toBeDisabled();
      expect(step3Btn).toHaveAttribute("aria-current", "step");

      fireEvent.click(step2Btn);
      expect(step3Btn).toHaveAttribute("aria-current", "step");
      expect(screen.getByText("Restore Completed")).toBeInTheDocument();
    } finally {
      inspectSpy.mockRestore();
      dryRunSpy.mockRestore();
      executeSpy.mockRestore();
    }
  });

  it("clears stale inspection when quick-picking another backup in RestoreWizard fails", async () => {
    const firstBackup = MOCK_SYSTEM_SUMMARY.detected_backups[0];
    const secondBackup = MOCK_SYSTEM_SUMMARY.detected_backups[1];
    const inspectSpy = vi
      .spyOn(tauri, "inspectBackup")
      .mockResolvedValueOnce({
        backup_dir: firstBackup.path,
        locked: true,
        header: {
          format_version: 1,
          encrypted: true,
          created_at: new Date().toISOString(),
          source_os_summary: firstBackup.source_os_summary,
        },
        manifest: null,
        current_os: MOCK_CURRENT_OS,
        cross_os: false,
        compatible_count: 0,
        mismatched_items: [],
      })
      .mockRejectedValueOnce(
        JSON.stringify({ code: "not_found", message: "Backup folder could not be read" }),
      );

    try {
      render(
        <RestoreWizard
          initialBackupDir=""
          detectedBackups={MOCK_SYSTEM_SUMMARY.detected_backups}
          currentHardwareSummary={MOCK_HARDWARE.summary}
          onExit={vi.fn()}
          onOpenVerify={vi.fn()}
          onOpenPending={vi.fn()}
          onOpenRollback={vi.fn()}
          onRestoreFinished={vi.fn()}
        />,
      );

      fireEvent.click(screen.getByRole("button", { name: new RegExp(firstBackup.folder_name) }));
      expect(await screen.findByText("Encrypted Backup Locked")).toBeInTheDocument();

      fireEvent.click(screen.getByRole("button", { name: new RegExp(secondBackup.folder_name) }));
      expect(await screen.findByRole("alert")).toHaveTextContent("Backup folder could not be read");
      expect(screen.queryByText("Encrypted Backup Locked")).not.toBeInTheDocument();
    } finally {
      inspectSpy.mockRestore();
    }
  });

  it("preserves surviving custom folder checked and unchecked state when removing FolderA in BackupWizard", async () => {
    const baseItem = MOCK_SCAN_RESULT.items.find((item) => item.category === "personal_cloud");
    expect(baseItem).toBeDefined();
    if (!baseItem) {
      return;
    }

    const scanSpy = vi.spyOn(tauri, "scanEnvironment").mockImplementation(async (options) => {
      const folders = options?.customFolders ?? [];
      const customItems = folders.map((folder, idx) => ({
        ...baseItem,
        id: `custom_folder_${idx}`,
        name: folder.split(/[\\/]/).pop() || folder,
        source_paths: [folder],
        restore_target: folder,
        sensitivity: "normal" as const,
        selected_by_default: true,
      }));
      return {
        ...MOCK_SCAN_RESULT,
        items: [baseItem, ...customItems],
      };
    });
    const pickSpy = vi
      .spyOn(tauri, "pickFolderDialog")
      .mockResolvedValueOnce("D:\\FolderA")
      .mockResolvedValueOnce("D:\\FolderB")
      .mockResolvedValueOnce("D:\\FolderC");

    try {
      render(<BackupWizard onExit={vi.fn()} onBackupFinished={vi.fn()} />);

      const list = await screen.findByRole("list", { name: "Discovered items" });

      fireEvent.click(screen.getByRole("button", { name: "Add Custom Folder" }));
      expect(await within(list).findByRole("checkbox", { name: "FolderA" })).toHaveAttribute(
        "aria-checked",
        "true",
      );

      fireEvent.click(screen.getByRole("button", { name: "Add Custom Folder" }));
      const folderBCheckbox = await within(list).findByRole("checkbox", { name: "FolderB" });
      expect(folderBCheckbox).toHaveAttribute("aria-checked", "true");

      fireEvent.click(folderBCheckbox);
      expect(folderBCheckbox).toHaveAttribute("aria-checked", "false");

      fireEvent.click(screen.getByRole("button", { name: /D:\\FolderA/ }));
      await waitFor(() => {
        expect(within(list).queryByRole("checkbox", { name: "FolderA" })).not.toBeInTheDocument();
      });
      expect(within(list).getByRole("checkbox", { name: "FolderB" })).toHaveAttribute(
        "aria-checked",
        "false",
      );

      fireEvent.click(screen.getByRole("button", { name: "Add Custom Folder" }));
      expect(await within(list).findByRole("checkbox", { name: "FolderC" })).toHaveAttribute(
        "aria-checked",
        "true",
      );

      fireEvent.click(screen.getByRole("button", { name: /D:\\FolderB/ }));
      await waitFor(() => {
        expect(within(list).queryByRole("checkbox", { name: "FolderB" })).not.toBeInTheDocument();
      });
      expect(within(list).getByRole("checkbox", { name: "FolderC" })).toHaveAttribute(
        "aria-checked",
        "true",
      );
    } finally {
      scanSpy.mockRestore();
      pickSpy.mockRestore();
    }
  });

  it("forwards recoveryKey in PendingView for mixed queues and respects entry.encrypted flags", async () => {
    const encryptedBackup = MOCK_SYSTEM_SUMMARY.detected_backups.find((b) => b.encrypted);
    const plainBackup = MOCK_SYSTEM_SUMMARY.detected_backups.find((b) => !b.encrypted);
    expect(encryptedBackup).toBeDefined();
    expect(plainBackup).toBeDefined();
    if (!encryptedBackup || !plainBackup) {
      return;
    }

    const mixedEntries = [
      {
        id: "pend_enc_mixed",
        backup_id: "bkp_enc",
        backup_dir: encryptedBackup.path,
        entry_id: "entry_enc",
        item_id: "ssh_keys",
        item_name: "Encrypted Pending Item",
        original_target_token: "{USERPROFILE}\\.ssh",
        resolved_target: "C:\\Users\\alex\\.ssh",
        remapped_target: null,
        reason: "Waiting for folder",
        ready: true,
        created_at: new Date().toISOString(),
        encrypted: true,
      },
      {
        id: "pend_plain_mixed",
        backup_id: "bkp_plain",
        backup_dir: plainBackup.path,
        entry_id: "entry_plain",
        item_id: "cs2_cfg",
        item_name: "Plain Pending Item",
        original_target_token: "{STEAM_LIBRARY:730}\\cfg",
        resolved_target: "E:\\SteamLibrary\\cfg",
        remapped_target: null,
        reason: "Steam folder ready",
        ready: true,
        created_at: new Date().toISOString(),
        encrypted: false,
      },
    ];

    const listSpy = vi.spyOn(tauri, "listPending").mockResolvedValue(mixedEntries);
    const applySpy = vi.spyOn(tauri, "applyPending").mockResolvedValue({
      applied_ids: ["pend_plain_mixed", "pend_enc_mixed"],
      failed: [],
      skipped_not_ready: 0,
      remaining_count: 0,
    });

    try {
      render(
        <PendingView
          detectedBackups={MOCK_SYSTEM_SUMMARY.detected_backups}
          onCountsChanged={vi.fn()}
        />,
      );

      expect(await screen.findByText("Plain Pending Item")).toBeInTheDocument();

      const keyInput = screen.getByLabelText("Recovery Key (if source backup is encrypted)");
      fireEvent.change(keyInput, { target: { value: MOCK_RECOVERY_KEY_FORMATTED } });

      fireEvent.click(screen.getByRole("button", { name: "Apply All Ready (2)" }));

      await waitFor(() => {
        expect(applySpy).toHaveBeenCalledTimes(1);
      });
      expect(applySpy).toHaveBeenNthCalledWith(1, {
        ids: ["pend_enc_mixed", "pend_plain_mixed"],
        recoveryKey: MOCK_RECOVERY_KEY_FORMATTED,
        allowOsMismatch: false,
        skipAdmin: false,
      });
    } finally {
      listSpy.mockRestore();
      applySpy.mockRestore();
    }
  });

  it("exposes checkbox role and aria-checked on keyboard-focused BackupWizard item rows with roving arrow navigation", async () => {
    render(<BackupWizard onExit={vi.fn()} onBackupFinished={vi.fn()} />);

    const list = await screen.findByRole("list", { name: "Discovered items" });
    const categoriesAside = screen.getByRole("complementary", { name: "Backup categories" });
    fireEvent.click(within(categoriesAside).getByRole("button", { name: /Browsers/ }));

    const rows = await within(list).findAllByRole("listitem");
    expect(rows.length).toBeGreaterThanOrEqual(2);

    const firstCheckbox = within(rows[0]).getByRole("checkbox");
    const secondCheckbox = within(rows[1]).getByRole("checkbox");

    expect(rows[0]).not.toHaveAttribute("tabindex");
    expect(firstCheckbox).toHaveAttribute("tabindex", "0");
    expect(secondCheckbox).toHaveAttribute("tabindex", "-1");

    act(() => {
      firstCheckbox.focus();
    });
    expect(document.activeElement).toBe(firstCheckbox);
    expect(document.activeElement).toHaveAttribute("role", "checkbox");
    expect(document.activeElement).toHaveAttribute("aria-checked");

    fireEvent.keyDown(firstCheckbox, { key: "ArrowDown" });
    expect(document.activeElement).toBe(secondCheckbox);
    expect(document.activeElement).toHaveAttribute("role", "checkbox");
    expect(secondCheckbox).toHaveAttribute("tabindex", "0");
    expect(firstCheckbox).toHaveAttribute("tabindex", "-1");

    const beforeChecked = secondCheckbox.getAttribute("aria-checked");
    fireEvent.keyDown(secondCheckbox, { key: " " });
    expect(secondCheckbox.getAttribute("aria-checked")).not.toBe(beforeChecked);

    fireEvent.keyDown(secondCheckbox, { key: "ArrowUp" });
    expect(document.activeElement).toBe(firstCheckbox);
  });

  it("generates recovery key and enables actions under StrictMode without deadlocking on ellipsis", async () => {
    let resolveFirst: ((value: { formatted: string; last_four: string }) => void) | null = null;
    let resolveSecond: ((value: { formatted: string; last_four: string }) => void) | null = null;
    const genSpy = vi
      .spyOn(tauri, "generateRecoveryKey")
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveFirst = resolve;
          }),
      )
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveSecond = resolve;
          }),
      );

    function StrictCeremonyHarness() {
      const [key, setKey] = useState("");
      const [lastFour, setLastFour] = useState("");
      const [verified, setVerified] = useState(false);
      return (
        <RecoveryKeyCeremony
          encrypt={true}
          onEncryptChange={vi.fn()}
          hasSensitiveSelected={false}
          unencryptedAcknowledged={false}
          onUnencryptedAcknowledgedChange={vi.fn()}
          backupDest="E:\\"
          recoveryKey={key}
          keyLastFour={lastFour}
          onKeyGenerated={(formatted, suffix) => {
            setKey(formatted);
            setLastFour(suffix);
          }}
          keyVerified={verified}
          onKeyVerifiedChange={setVerified}
        />
      );
    }

    try {
      render(
        <StrictMode>
          <StrictCeremonyHarness />
        </StrictMode>,
      );

      expect(genSpy).toHaveBeenCalledTimes(2);
      expect(screen.getByTestId("recovery-key-display")).toHaveTextContent("…");

      await act(async () => {
        resolveFirst?.({
          formatted: "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH-JJJJ-KKKK-MMMM-NNNN-PPPP-QQ",
          last_four: "PPQQ",
        });
        await Promise.resolve();
      });

      expect(screen.getByTestId("recovery-key-display")).toHaveTextContent("…");

      await act(async () => {
        resolveSecond?.({
          formatted: MOCK_RECOVERY_KEY_FORMATTED,
          last_four: MOCK_RECOVERY_KEY_LAST_FOUR,
        });
        await Promise.resolve();
      });

      await waitFor(() => {
        expect(screen.getByTestId("recovery-key-display")).toHaveTextContent(
          MOCK_RECOVERY_KEY_FORMATTED,
        );
      });
      expect(screen.getByRole("button", { name: "Copy Key" })).toBeEnabled();
      expect(screen.getByRole("button", { name: "Regenerate Key" })).toBeEnabled();
    } finally {
      genSpy.mockRestore();
    }
  });

  it("resets keyVerified and keeps Start Backup disabled after returning to Step 2 from a failed encrypted verification", async () => {
    const secondKeyFormatted =
      "1GMW-HH28-4YMG-CCPP-WD19-1RH8-Y0ZC-N0AW-YHD5-NDEF-MEZP-TMYS-RN3Y-P0";
    const secondKeyLastFour = "3YP0";
    const lockSpy = vi
      .spyOn(tauri, "checkLockingProcesses")
      .mockResolvedValue({ running: [], locking: [] });
    const genSpy = vi
      .spyOn(tauri, "generateRecoveryKey")
      .mockResolvedValueOnce({
        formatted: MOCK_RECOVERY_KEY_FORMATTED,
        last_four: MOCK_RECOVERY_KEY_LAST_FOUR,
      })
      .mockResolvedValueOnce({
        formatted: secondKeyFormatted,
        last_four: secondKeyLastFour,
      });
    const startBackupSpy = vi.spyOn(tauri, "startBackup").mockResolvedValueOnce({
      backup_id: "bkp-enc-verify-fail",
      backup_dir: "E:\\ReclaimBackup_Enc_VerifyFail",
      total_files: 10,
      total_bytes: 8192,
      encrypted: true,
      key_last_four: MOCK_RECOVERY_KEY_LAST_FOUR,
      skipped_files: [],
      verify_report: {
        ok: false,
        total_files: 10,
        verified_files: 9,
        failures: [
          {
            path: "secret.bin",
            kind: "hash_mismatch",
            expected_hash: "aaa",
            actual_hash: "bbb",
            message: "Digest mismatch",
          },
        ],
      },
    });

    try {
      render(<BackupWizard onExit={vi.fn()} onBackupFinished={vi.fn()} />);
      await screen.findByRole("list", { name: "Discovered items" });

      fireEvent.click(screen.getByRole("button", { name: "Continue to Target" }));
      fireEvent.click(
        await screen.findByRole("radio", { name: /Encrypted — Extra privacy/ }),
      );

      await waitFor(() => {
        expect(screen.getByTestId("recovery-key-display")).toHaveTextContent(
          MOCK_RECOVERY_KEY_FORMATTED,
        );
      });

      fireEvent.click(
        screen.getByLabelText(
          "I saved this key outside this PC (second USB, phone photo, paper, or cloud note/email)",
        ),
      );
      fireEvent.click(screen.getByRole("button", { name: "I've saved it, verify" }));
      fireEvent.change(screen.getByLabelText("Last 4 characters of recovery key"), {
        target: { value: MOCK_RECOVERY_KEY_LAST_FOUR },
      });
      fireEvent.click(screen.getByRole("button", { name: "Confirm Key" }));

      const startBtn = screen.getByRole("button", { name: "Start Backup" });
      expect(startBtn).toBeEnabled();
      fireEvent.click(startBtn);

      const backBtn = await screen.findByRole("button", { name: "Back to Drive & Protection" });
      fireEvent.click(backBtn);

      await waitFor(() => {
        expect(screen.getByTestId("recovery-key-display")).toHaveTextContent(secondKeyFormatted);
      });
      const startBtnAfterReturn = screen.getByRole("button", { name: "Start Backup" });
      expect(startBtnAfterReturn).toBeDisabled();
      expect(screen.queryByText("Recovery key verified")).not.toBeInTheDocument();

      fireEvent.click(
        screen.getByLabelText(
          "I saved this key outside this PC (second USB, phone photo, paper, or cloud note/email)",
        ),
      );
      fireEvent.click(screen.getByRole("button", { name: "I've saved it, verify" }));
      fireEvent.change(screen.getByLabelText("Last 4 characters of recovery key"), {
        target: { value: secondKeyLastFour },
      });
      fireEvent.click(screen.getByRole("button", { name: "Confirm Key" }));

      expect(startBtnAfterReturn).toBeEnabled();
    } finally {
      lockSpy.mockRestore();
      genSpy.mockRestore();
      startBackupSpy.mockRestore();
    }
  });

  it("auto-selects newly discovered dotenv items on rescan after adding an .env folder while preserving existing deselections", async () => {
    const existingDevItem = MOCK_SCAN_RESULT.items.find(
      (item) => item.category === "dev_ai" && item.selected_by_default,
    );
    expect(existingDevItem).toBeDefined();
    if (!existingDevItem) {
      return;
    }

    const scanSpy = vi.spyOn(tauri, "scanEnvironment").mockImplementation(async (options) => {
      const envRoots = options?.extraEnvRoots ?? [];
      const extraDotenvItems = envRoots.map((root, idx) => ({
        ...existingDevItem,
        id: `dotenv_extra_${idx}`,
        name: `${root.split(/[\\/]/).pop() || "project"}/.env`,
        source_paths: [`${root}\\.env`],
        restore_target: `${root}\\.env`,
        selected_by_default: true,
      }));
      return {
        ...MOCK_SCAN_RESULT,
        items: [existingDevItem, ...extraDotenvItems],
      };
    });
    const pickSpy = vi
      .spyOn(tauri, "pickFolderDialog")
      .mockResolvedValueOnce("D:\\code\\secret-app");

    try {
      render(<BackupWizard onExit={vi.fn()} onBackupFinished={vi.fn()} />);

      const existingCheckbox = await screen.findByRole("checkbox", {
        name: existingDevItem.name,
      });
      expect(existingCheckbox).toHaveAttribute("aria-checked", "true");

      fireEvent.click(existingCheckbox);
      expect(existingCheckbox).toHaveAttribute("aria-checked", "false");

      fireEvent.click(screen.getByRole("button", { name: "Add .env Folder" }));

      const dotenvCheckbox = await screen.findByRole("checkbox", {
        name: "secret-app/.env",
      });
      expect(dotenvCheckbox).toHaveAttribute("aria-checked", "true");
      expect(screen.getByRole("checkbox", { name: existingDevItem.name })).toHaveAttribute(
        "aria-checked",
        "false",
      );
    } finally {
      scanSpy.mockRestore();
      pickSpy.mockRestore();
    }
  });

  it("renders role=list only when items exist with direct role=listitem children and omits it during scanning, error, and empty states", async () => {
    let rejectFirstScan: ((reason?: unknown) => void) | null = null;
    const scanSpy = vi
      .spyOn(tauri, "scanEnvironment")
      .mockImplementationOnce(
        () =>
          new Promise((_, reject) => {
            rejectFirstScan = reject;
          }),
      )
      .mockResolvedValueOnce(MOCK_SCAN_RESULT);

    try {
      render(<BackupWizard onExit={vi.fn()} onBackupFinished={vi.fn()} />);

      expect(screen.getByRole("progressbar")).toBeInTheDocument();
      expect(screen.queryByRole("list", { name: "Discovered items" })).not.toBeInTheDocument();

      await waitFor(() => {
        expect(scanSpy).toHaveBeenCalledTimes(1);
      });

      await act(async () => {
        rejectFirstScan?.(JSON.stringify({ code: "scan_failed", message: "Scan failed" }));
        await Promise.resolve();
      });

      expect(await screen.findByRole("alert")).toHaveTextContent("Scan failed");
      expect(screen.queryByRole("list", { name: "Discovered items" })).not.toBeInTheDocument();

      fireEvent.click(screen.getByRole("button", { name: "Retry" }));

      const list = await screen.findByRole("list", { name: "Discovered items" });
      const directChildren = Array.from(list.children);
      expect(directChildren.length).toBeGreaterThan(0);
      expect(directChildren.every((child) => child.getAttribute("role") === "listitem")).toBe(true);
      const listitems = within(list).getAllByRole("listitem");
      expect(listitems.every((item) => item.parentElement === list)).toBe(true);

      const searchInput = screen.getByRole("searchbox");
      fireEvent.change(searchInput, { target: { value: "___no_matching_item___" } });

      await waitFor(() => {
        expect(screen.queryByRole("list", { name: "Discovered items" })).not.toBeInTheDocument();
      });
    } finally {
      scanSpy.mockRestore();
    }
  });

  it("classifies mock plain backup on F: as unencrypted and mock encrypted backup on E: as locked", async () => {
    const plainInspection = await tauri.inspectBackup(MOCK_PLAIN_BACKUP_PATH);
    expect(plainInspection.locked).toBe(false);
    expect(plainInspection.manifest?.encrypted).toBe(false);

    const encryptedInspection = await tauri.inspectBackup(MOCK_ENCRYPTED_BACKUP_PATH);
    expect(encryptedInspection.locked).toBe(true);
    expect(encryptedInspection.header.encrypted).toBe(true);
  });

  it("excludes skip_os_mismatch and skip_unsafe_target admin items from RestoreWizard uac diff group", async () => {
    const dryRunSpy = vi.spyOn(tauri, "computeRestoreDryRun").mockResolvedValueOnce({
      report: {
        items: [
          {
            entry_id: "e-os",
            item_id: "win10_admin_tweak",
            item_name: "Win10 Admin Tweak",
            category: "network_vpn",
            restore_phase: 1,
            resolved_target: "HKLM\\SOFTWARE\\Example",
            action: "skip_os_mismatch",
            requires_admin: true,
            os_compat: "win10_only",
            size_bytes: 1024,
            reason: "Windows 10 only item skipped on Windows 11",
          },
          {
            entry_id: "e-unsafe",
            item_id: "unsafe_admin_target",
            item_name: "Unsafe Admin Target",
            category: "app_settings_mods",
            restore_phase: 3,
            resolved_target: "C:\\Windows\\System32\\blocked.dll",
            action: "skip_unsafe_target",
            requires_admin: true,
            os_compat: "common",
            size_bytes: 512,
            reason: "Blocked unsafe target path",
          },
        ],
        create_count: 0,
        overwrite_count: 0,
        pending_count: 0,
        os_mismatch_count: 1,
        admin_required_count: 0,
        total_bytes: 1536,
        conflicting_processes: [],
      },
      selected_package_count: 0,
      admin_package_count: 0,
      include_runtimes: true,
      requires_elevation: false,
      admin_items: [],
      current_os: MOCK_CURRENT_OS,
      source_os: MOCK_CURRENT_OS,
      cross_os: false,
    });

    try {
      render(
        <RestoreWizard
          initialBackupDir={MOCK_PLAIN_BACKUP_PATH}
          detectedBackups={[]}
          currentHardwareSummary={MOCK_HARDWARE.summary}
          onExit={vi.fn()}
          onOpenVerify={vi.fn()}
          onOpenPending={vi.fn()}
          onOpenRollback={vi.fn()}
          onRestoreFinished={vi.fn()}
        />,
      );

      fireEvent.click(await screen.findByRole("button", { name: "Preview Changes" }));

      expect(await screen.findByText("Skipped Due to OS Compatibility")).toBeInTheDocument();
      expect(screen.getByText("Blocked Unsafe Target Paths")).toBeInTheDocument();
      expect(screen.queryByText("Items Requiring Administrator Permission")).not.toBeInTheDocument();
    } finally {
      dryRunSpy.mockRestore();
    }
  });

  it("keeps an already-unlocked encrypted backup unlocked when returning to Step 1 and clicking Inspect Backup", async () => {
    render(
      <RestoreWizard
        initialBackupDir={MOCK_ENCRYPTED_BACKUP_PATH}
        detectedBackups={[]}
        currentHardwareSummary={MOCK_HARDWARE.summary}
        onExit={vi.fn()}
        onOpenVerify={vi.fn()}
        onOpenPending={vi.fn()}
        onOpenRollback={vi.fn()}
        onRestoreFinished={vi.fn()}
      />,
    );

    expect(await screen.findByText("Encrypted Backup Locked")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Full 54-character Recovery Key"), {
      target: { value: MOCK_RECOVERY_KEY_FORMATTED },
    });
    fireEvent.click(screen.getByRole("button", { name: "Unlock Backup" }));

    expect(await screen.findByRole("button", { name: "Preview Changes" })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Back to Backup Folder" }));
    fireEvent.click(await screen.findByRole("button", { name: "Inspect Backup" }));

    expect(await screen.findByRole("button", { name: "Preview Changes" })).toBeInTheDocument();
    expect(screen.queryByText("Encrypted Backup Locked")).not.toBeInTheDocument();
  });

  it("clears recoveryKey in VerifyView when editing folder path, browsing, or switching quick-pick backups", async () => {
    const secondEncryptedBackup = {
      path: "G:\\ReclaimBackup_2026-12-20_1000_enc",
      drive_letter: "G:",
      folder_name: "ReclaimBackup_2026-12-20_1000_enc",
      encrypted: true,
      created_at: new Date().toISOString(),
      source_os_summary: "Windows 11 Pro 24H2 (26100)",
    };
    const pickSpy = vi
      .spyOn(tauri, "pickFolderDialog")
      .mockResolvedValueOnce("H:\\ReclaimBackup_Picked_enc");

    try {
      render(
        <VerifyView
          initialBackupDir={MOCK_ENCRYPTED_BACKUP_PATH}
          detectedBackups={[...MOCK_SYSTEM_SUMMARY.detected_backups, secondEncryptedBackup]}
        />,
      );

      const folderInput = screen.getByLabelText("Backup Folder");
      const getKeyInput = () =>
        screen.getByLabelText("Recovery Key (only for encrypted backups)") as HTMLInputElement;

      fireEvent.change(getKeyInput(), { target: { value: MOCK_RECOVERY_KEY_FORMATTED } });
      expect(getKeyInput().value).toBe(MOCK_RECOVERY_KEY_FORMATTED);

      fireEvent.change(folderInput, { target: { value: "D:\\OtherBackup" } });
      expect(getKeyInput().value).toBe("");

      fireEvent.change(getKeyInput(), { target: { value: MOCK_RECOVERY_KEY_FORMATTED } });
      expect(getKeyInput().value).toBe(MOCK_RECOVERY_KEY_FORMATTED);

      fireEvent.click(screen.getByRole("button", { name: secondEncryptedBackup.folder_name }));
      expect(getKeyInput().value).toBe("");

      fireEvent.change(getKeyInput(), { target: { value: MOCK_RECOVERY_KEY_FORMATTED } });
      expect(getKeyInput().value).toBe(MOCK_RECOVERY_KEY_FORMATTED);

      fireEvent.click(screen.getByRole("button", { name: "Browse…" }));
      await waitFor(() => {
        expect((folderInput as HTMLInputElement).value).toBe("H:\\ReclaimBackup_Picked_enc");
      });
      expect(getKeyInput().value).toBe("");
    } finally {
      pickSpy.mockRestore();
    }
  });

  it("parses serialized JSON IPC errors in PendingView apply failures", async () => {
    const applySpy = vi.spyOn(tauri, "applyPending").mockResolvedValueOnce({
      applied_ids: [],
      skipped_not_ready: 0,
      failed: [
        {
          pending_id: "pend_cs2_cfg",
          item_id: "steam_userdata",
          message: JSON.stringify({
            code: "decrypt_failed",
            message: "Recovery key does not match this backup.",
          }),
        },
      ],
      remaining_count: 2,
    });

    try {
      render(<PendingView onCountsChanged={vi.fn()} />);

      const applyBtn = await screen.findByRole("button", { name: "Apply All Ready (1)" });
      fireEvent.click(applyBtn);

      const alert = await screen.findByRole("alert");
      expect(alert).toHaveTextContent("Recovery key does not match this backup.");
      expect(alert).not.toHaveTextContent("decrypt_failed");
    } finally {
      applySpy.mockRestore();
    }
  });

  it("leaves admin modules undone: false in mockBackend.undoRollback when skipAdmin is true", async () => {
    resetMockState();
    try {
      const sessionsBefore = await listMockRollbacks();
      const firstSession = sessionsBefore[0];
      expect(firstSession).toBeDefined();

      const phaseReport = await undoMockRollback({
        sessionId: firstSession.session_id,
        phase: 3,
        skipAdmin: true,
      });
      expect(phaseReport.undone_modules).toContain("recipe_obs");
      expect(phaseReport.undone_modules).not.toContain("recipe_windhawk");

      const afterPhase = (await listMockRollbacks())[0];
      expect(afterPhase.modules.find((m) => m.module_id === "recipe_obs")?.undone).toBe(true);
      expect(afterPhase.modules.find((m) => m.module_id === "recipe_windhawk")?.undone).toBe(false);
      expect(afterPhase.modules.find((m) => m.module_id === "win_goodbyedpi")?.undone).toBe(false);

      const adminModuleReport = await undoMockRollback({
        sessionId: firstSession.session_id,
        moduleId: "win_goodbyedpi",
        skipAdmin: true,
      });
      expect(adminModuleReport.undone_modules).toHaveLength(0);

      const afterModule = (await listMockRollbacks())[0];
      expect(afterModule.modules.find((m) => m.module_id === "win_goodbyedpi")?.undone).toBe(false);
    } finally {
      resetMockState();
    }
  });

  it("wraps Shift+Tab to the last focusable button when Modal container holds focus", async () => {
    render(
      <Modal
        open={true}
        title="Container Focus Trap"
        onClose={vi.fn()}
        footer={<button type="button">Confirm</button>}
      >
        <button type="button">First Body Action</button>
      </Modal>,
    );

    const dialog = screen.getByRole("dialog");
    const lastButton = within(dialog).getByRole("button", { name: "Confirm" });

    await waitFor(() => {
      expect(dialog.contains(document.activeElement)).toBe(true);
    });

    dialog.focus();
    expect(document.activeElement).toBe(dialog);

    const keyDownEvent = new KeyboardEvent("keydown", {
      key: "Tab",
      shiftKey: true,
      bubbles: true,
      cancelable: true,
    });
    const preventDefaultSpy = vi.spyOn(keyDownEvent, "preventDefault");

    act(() => {
      window.dispatchEvent(keyDownEvent);
    });

    expect(preventDefaultSpy).toHaveBeenCalledTimes(1);
    expect(keyDownEvent.defaultPrevented).toBe(true);
    expect(document.activeElement).toBe(lastButton);
  });

  it("resets recheckingProcesses when returning to Step 2 and running a fresh dry-run while recheck is in-flight", async () => {
    const conflictReport: GuiDryRunReport = {
      report: {
        items: [
          {
            entry_id: "e1",
            item_id: "brave_profile",
            item_name: "Brave Profile",
            category: "browsers",
            restore_phase: 5,
            resolved_target: "C:\\Users\\alex\\AppData\\Local\\BraveSoftware\\Brave-Browser\\User Data",
            action: "overwrite",
            requires_admin: false,
            os_compat: "common",
            size_bytes: 1024,
            reason: null,
          },
        ],
        create_count: 0,
        overwrite_count: 1,
        pending_count: 0,
        os_mismatch_count: 0,
        admin_required_count: 0,
        total_bytes: 1024,
        conflicting_processes: ["brave.exe"],
      },
      selected_package_count: 0,
      admin_package_count: 0,
      include_runtimes: true,
      requires_elevation: false,
      admin_items: [],
      current_os: MOCK_CURRENT_OS,
      source_os: MOCK_CURRENT_OS,
      cross_os: false,
    };

    let resolveCheck: ((value: { running: []; locking: [] }) => void) | null = null;
    const dryRunSpy = vi
      .spyOn(tauri, "computeRestoreDryRun")
      .mockResolvedValue(conflictReport);
    const checkSpy = vi.spyOn(tauri, "checkLockingProcesses").mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveCheck = resolve;
        }),
    );

    try {
      render(
        <RestoreWizard
          initialBackupDir={MOCK_PLAIN_BACKUP_PATH}
          detectedBackups={[]}
          currentHardwareSummary={MOCK_HARDWARE.summary}
          onExit={vi.fn()}
          onOpenVerify={vi.fn()}
          onOpenPending={vi.fn()}
          onOpenRollback={vi.fn()}
          onRestoreFinished={vi.fn()}
        />,
      );

      fireEvent.click(await screen.findByRole("button", { name: "Preview Changes" }));
      const recheckBtn = await screen.findByRole("button", { name: "Check Again" });
      expect(recheckBtn).toBeEnabled();

      fireEvent.click(recheckBtn);
      expect(recheckBtn).toBeDisabled();

      fireEvent.click(screen.getByRole("button", { name: "Back to Item Selection" }));
      fireEvent.click(await screen.findByRole("button", { name: "Preview Changes" }));

      const freshRecheckBtn = await screen.findByRole("button", { name: "Check Again" });
      expect(freshRecheckBtn).toBeEnabled();

      await act(async () => {
        resolveCheck?.({ running: [], locking: [] });
      });
      expect(freshRecheckBtn).toBeEnabled();
    } finally {
      dryRunSpy.mockRestore();
      checkSpy.mockRestore();
    }
  });

  it("disables Step 1 folder input while inspecting and invalidates in-flight inspect on change", async () => {
    let resolveInspect: ((value: GuiBackupInspection) => void) | null = null;
    const inspectSpy = vi.spyOn(tauri, "inspectBackup").mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveInspect = resolve;
        }),
    );

    try {
      render(
        <RestoreWizard
          initialBackupDir=""
          detectedBackups={[]}
          currentHardwareSummary={MOCK_HARDWARE.summary}
          onExit={vi.fn()}
          onOpenVerify={vi.fn()}
          onOpenPending={vi.fn()}
          onOpenRollback={vi.fn()}
          onRestoreFinished={vi.fn()}
        />,
      );

      const dirInput = screen.getByLabelText("Backup Folder Path");
      fireEvent.change(dirInput, { target: { value: MOCK_PLAIN_BACKUP_PATH } });
      fireEvent.click(screen.getByRole("button", { name: "Inspect Backup" }));

      expect(dirInput).toBeDisabled();

      fireEvent.change(dirInput, { target: { value: "G:\\ReclaimBackup_Other" } });
      expect(dirInput).toBeEnabled();

      const staleManifest = createMockManifest(false);
      await act(async () => {
        resolveInspect?.({
          backup_dir: MOCK_PLAIN_BACKUP_PATH,
          locked: false,
          header: {
            format_version: 2,
            encrypted: false,
            created_at: staleManifest.created_at,
            source_os_summary: "Windows 11 Pro 24H2 (26100)",
          },
          manifest: staleManifest,
          current_os: MOCK_CURRENT_OS,
          cross_os: false,
          compatible_count: staleManifest.entries.length,
          mismatched_items: [],
        });
      });

      expect(screen.queryByRole("button", { name: "Preview Changes" })).not.toBeInTheDocument();
      expect(screen.getByLabelText("Backup Folder Path")).toHaveValue("G:\\ReclaimBackup_Other");
    } finally {
      inspectSpy.mockRestore();
    }
  });

  it("renders phases.0 Preparing restore when restoreProgress stage is preparing with phase 1", async () => {
    let emitProgress: ((event: RestoreProgressEvent) => void) | null = null;
    const listenSpy = vi.spyOn(tauri, "listenRestoreProgress").mockImplementation(async (cb) => {
      emitProgress = cb;
      return () => {};
    });
    const dryRunSpy = vi.spyOn(tauri, "computeRestoreDryRun").mockResolvedValueOnce({
      report: {
        items: [
          {
            entry_id: "e1",
            item_id: "item_1",
            item_name: "Sample Config",
            category: "app_settings_mods",
            restore_phase: 1,
            resolved_target: "C:\\Users\\alex\\AppData\\Roaming\\Sample\\config.json",
            action: "create",
            requires_admin: false,
            os_compat: "common",
            size_bytes: 512,
            reason: null,
          },
        ],
        create_count: 1,
        overwrite_count: 0,
        pending_count: 0,
        os_mismatch_count: 0,
        admin_required_count: 0,
        total_bytes: 512,
        conflicting_processes: [],
      },
      selected_package_count: 0,
      admin_package_count: 0,
      include_runtimes: true,
      requires_elevation: false,
      admin_items: [],
      current_os: MOCK_CURRENT_OS,
      source_os: MOCK_CURRENT_OS,
      cross_os: false,
    });
    const executeSpy = vi
      .spyOn(tauri, "executeRestore")
      .mockImplementationOnce(() => new Promise(() => {}));

    try {
      render(
        <RestoreWizard
          initialBackupDir={MOCK_PLAIN_BACKUP_PATH}
          detectedBackups={[]}
          currentHardwareSummary={MOCK_HARDWARE.summary}
          onExit={vi.fn()}
          onOpenVerify={vi.fn()}
          onOpenPending={vi.fn()}
          onOpenRollback={vi.fn()}
          onRestoreFinished={vi.fn()}
        />,
      );

      fireEvent.click(await screen.findByRole("button", { name: "Preview Changes" }));
      fireEvent.click(await screen.findByRole("button", { name: "Start Restore" }));
      await screen.findByRole("progressbar");

      act(() => {
        emitProgress?.({
          stage: "preparing",
          phase: 1,
          current_item: "Initializing restore",
          current_target: "",
          files_processed: 0,
          total_files: 1,
          bytes_processed: 0,
        });
      });

      expect(screen.getAllByText("Preparing restore").length).toBeGreaterThan(0);
      expect(
        screen.queryByText(/Portable Tools & Background Services/),
      ).not.toBeInTheDocument();
    } finally {
      listenSpy.mockRestore();
      dryRunSpy.mockRestore();
      executeSpy.mockRestore();
    }
  });

  it("locks controls during RecoveryKeyCeremony savingCard and when disabled={true} (C-03, H-11)", async () => {
    let resolveDialog: ((path: string | null) => void) | null = null;
    const dialogSpy = vi.spyOn(tauri, "saveRecoveryCardDialog").mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveDialog = resolve;
        }),
    );

    try {
      const { rerender } = render(
        <RecoveryKeyCeremony
          encrypt={true}
          onEncryptChange={vi.fn()}
          hasSensitiveSelected={true}
          unencryptedAcknowledged={false}
          onUnencryptedAcknowledgedChange={vi.fn()}
          backupDest="E:\\"
          recoveryKey={MOCK_RECOVERY_KEY_FORMATTED}
          keyLastFour={MOCK_RECOVERY_KEY_LAST_FOUR}
          onKeyGenerated={vi.fn()}
          keyVerified={false}
          onKeyVerifiedChange={vi.fn()}
          safeDriveCount={2}
        />,
      );

      const saveCardBtn = screen.getByRole("button", { name: "Save Recovery Card…" });
      expect(saveCardBtn).toBeEnabled();

      fireEvent.click(saveCardBtn);

      expect(screen.getByRole("radio", { name: /Standard — No password needed/ })).toBeDisabled();
      expect(screen.getByRole("radio", { name: /Encrypted — Extra privacy/ })).toBeDisabled();
      expect(screen.getByRole("button", { name: "Regenerate Key" })).toBeDisabled();
      expect(screen.getByRole("button", { name: "Copy Key" })).toBeDisabled();
      expect(saveCardBtn).toBeDisabled();
      expect(
        screen.getByLabelText(
          "I saved this key outside this PC (second USB, phone photo, paper, or cloud note/email)",
        ),
      ).toBeDisabled();

      await act(async () => {
        resolveDialog?.("F:\\Reclaim_Recovery_Key.txt");
      });

      await waitFor(() => {
        expect(screen.getByRole("button", { name: "Regenerate Key" })).toBeEnabled();
      });

      rerender(
        <RecoveryKeyCeremony
          encrypt={true}
          onEncryptChange={vi.fn()}
          hasSensitiveSelected={true}
          unencryptedAcknowledged={false}
          onUnencryptedAcknowledgedChange={vi.fn()}
          backupDest="E:\\"
          recoveryKey={MOCK_RECOVERY_KEY_FORMATTED}
          keyLastFour={MOCK_RECOVERY_KEY_LAST_FOUR}
          onKeyGenerated={vi.fn()}
          keyVerified={true}
          onKeyVerifiedChange={vi.fn()}
          safeDriveCount={2}
          disabled={true}
        />,
      );

      expect(screen.getByRole("radio", { name: /Standard — No password needed/ })).toBeDisabled();
      expect(screen.getByRole("radio", { name: /Encrypted — Extra privacy/ })).toBeDisabled();
      expect(screen.getByRole("button", { name: "Regenerate Key" })).toBeDisabled();
      expect(screen.getByRole("button", { name: "Copy Key" })).toBeDisabled();
      expect(screen.getByRole("button", { name: "Save Recovery Card…" })).toBeDisabled();
      expect(screen.getByRole("button", { name: "Show Key Again" })).toBeDisabled();
    } finally {
      dialogSpy.mockRestore();
    }
  });

  it("locks TopBar navigation and Dev Mode reset/exit while operationBusy is active and focuses route h1 on navigation (H-12, M-17)", async () => {
    window.localStorage.clear();
    let resolveVerify: ((report: {
      ok: boolean;
      total_files: number;
      verified_files: number;
      failures: [];
    }) => void) | null = null;
    const verifySpy = vi.spyOn(tauri, "verifyBackup").mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveVerify = resolve;
        }),
    );

    try {
      render(<App />);

      await screen.findByRole("heading", { name: "Create Backup" });
      fireEvent.click(screen.getByRole("button", { name: "Dev Mode" }));
      await screen.findByText(/Simulation mode active/);

      fireEvent.click(screen.getByRole("button", { name: /Verify Backup/ }));

      const verifyHeading = await screen.findByRole("heading", {
        level: 1,
        name: "Verify Backup",
      });
      await waitFor(() => {
        expect(document.activeElement).toBe(verifyHeading);
      });

      const folderInput = screen.getByLabelText("Backup Folder");
      fireEvent.change(folderInput, { target: { value: MOCK_PLAIN_BACKUP_PATH } });
      fireEvent.click(screen.getByRole("button", { name: "Run Verification" }));

      await screen.findByText("Checking backup files…");

      const backHomeBtn = screen.getByRole("button", { name: "Home" });
      const devModeBtn = screen.getByRole("button", { name: "Dev Mode" });
      const resetDemoBtn = screen.getByRole("button", { name: "Reset Demo" });
      const exitDevModeBtn = screen.getByRole("button", { name: "Exit Dev Mode" });

      expect(backHomeBtn).toBeDisabled();
      expect(devModeBtn).toBeDisabled();
      expect(resetDemoBtn).toBeDisabled();
      expect(exitDevModeBtn).toBeDisabled();

      await act(async () => {
        resolveVerify?.({
          ok: true,
          total_files: 10,
          verified_files: 10,
          failures: [],
        });
      });

      await waitFor(() => {
        expect(backHomeBtn).toBeEnabled();
        expect(devModeBtn).toBeEnabled();
        expect(resetDemoBtn).toBeEnabled();
        expect(exitDevModeBtn).toBeEnabled();
      });
    } finally {
      verifySpy.mockRestore();
    }
  });

  it("exposes scrollable Modal body region with tabIndex=0 and maps Inactive / Not activated license statuses to unlicensed (H-13, M-12)", async () => {
    const { unmount } = render(
      <Modal open={true} title="Long Read-Only Notice" onClose={vi.fn()}>
        <p>Read-only scrollable modal body with no interactive children.</p>
      </Modal>,
    );

    const dialog = screen.getByRole("dialog", { name: "Long Read-Only Notice" });
    const scrollRegion = within(dialog).getByRole("region", { name: "Long Read-Only Notice" });
    expect(scrollRegion).toHaveAttribute("tabindex", "0");
    await waitFor(() => {
      expect(document.activeElement).toBe(scrollRegion);
    });
    unmount();

    for (const rawStatus of ["Inactive", "Not activated"]) {
      const { unmount: unmountDrawer } = render(
        <HardwareReportDrawer
          open={true}
          summary={MOCK_HARDWARE.summary}
          drivers={[]}
          license={{
            status: rawStatus,
            product_name: "Windows 11 Pro",
            partial_product_key: "3V66T",
            channel: "Retail",
          }}
          onClose={vi.fn()}
        />,
      );

      const drawer = screen.getByRole("dialog");
      const badge = within(drawer).getByText("Unlicensed");
      expect(badge).toHaveClass("rc-badge-err");
      expect(within(drawer).queryByText("Licensed")).not.toBeInTheDocument();
      unmountDrawer();

      const { unmount: unmountHome } = render(
        <HomeView
          summary={{
            ...MOCK_SYSTEM_SUMMARY,
            license: {
              ...MOCK_SYSTEM_SUMMARY.license,
              status: rawStatus,
            },
          }}
          loading={false}
          error={null}
          onRetry={vi.fn()}
          onNavigate={vi.fn()}
        />,
      );
      const homeStatus = screen.getByText("Unlicensed");
      expect(homeStatus.style.color).toBe("var(--err-fg)");
      unmountHome();
    }
  });

  it("enforces RestoreWizard opt-in checkboxes, granular allowed_os_mismatch_item_ids, Runtimes-only Step 2, low-space guard, and cancel error safety (H-03, H-14, C-02, L-03, M-14)", async () => {
    const dryRunSpy = vi.spyOn(tauri, "computeRestoreDryRun");
    const executeSpy = vi.spyOn(tauri, "executeRestore");

    try {
      const { unmount } = render(
        <RestoreWizard
          initialBackupDir={MOCK_PLAIN_BACKUP_PATH}
          detectedBackups={[]}
          currentHardwareSummary={MOCK_HARDWARE.summary}
          onExit={vi.fn()}
          onOpenVerify={vi.fn()}
          onOpenPending={vi.fn()}
          onOpenRollback={vi.fn()}
          onRestoreFinished={vi.fn()}
        />,
      );

      const startupCheckbox = await screen.findByLabelText(
        "Restore Windows startup entries (run automatically at sign-in)",
      );
      const tasksCheckbox = screen.getByLabelText(
        "Restore scheduled tasks (run background commands on triggers)",
      );
      const servicesCheckbox = screen.getByLabelText(
        "Register portable Windows services (elevated background binaries)",
      );

      expect(startupCheckbox).not.toBeChecked();
      expect(tasksCheckbox).not.toBeChecked();
      expect(servicesCheckbox).not.toBeChecked();
      expect(
        screen.getByText(/C:\\Tools\\sync-scenes\.exe --silent --profile main/),
      ).toBeInTheDocument();
      expect(screen.getByText(/GoodbyeDPI Service/)).toBeInTheDocument();

      fireEvent.click(startupCheckbox);
      expect(startupCheckbox).toBeChecked();

      const braveCheckbox = screen.getByRole("checkbox", {
        name: /Brave Browser/,
      });
      fireEvent.click(braveCheckbox);

      const taskbarCheckbox = screen.getByRole("checkbox", {
        name: "TaskbarX Desktop Shell Mod",
      });
      fireEvent.click(taskbarCheckbox);
      const riskModal = await screen.findByRole("dialog");
      fireEvent.click(within(riskModal).getByRole("button", { name: "Enable Despite Risk" }));
      expect(taskbarCheckbox).toHaveAttribute("aria-checked", "true");

      fireEvent.click(screen.getByRole("button", { name: "Preview Changes" }));
      await waitFor(() => {
        expect(dryRunSpy).toHaveBeenCalledWith(
          expect.objectContaining({
            allowOsMismatch: false,
            allowedOsMismatchItemIds: ["recipe_taskbarx"],
            allowStartupEntries: true,
            allowScheduledTasks: false,
            allowPortableServices: false,
          }),
        );
      });

      const startBtn = await screen.findByRole("button", { name: "Start Restore" });
      await waitFor(() => {
        expect(startBtn).toBeEnabled();
      });
      fireEvent.click(startBtn);

      await waitFor(() => {
        expect(executeSpy).toHaveBeenCalledWith(
          expect.objectContaining({
            allow_os_mismatch: false,
            allowed_os_mismatch_item_ids: ["recipe_taskbarx"],
            allow_startup_entries: true,
            allow_scheduled_tasks: false,
            allow_portable_services: false,
            allow_auto_start_services: false,
          }),
        );
      });
      unmount();

      // Runtimes-only Step 2 validity (L-03) + low-space guard (M-14) + cancel failure keeping running state (U-08)
      const emptyManifest = {
        ...createMockManifest(false),
        entries: [],
        packages: [],
        total_bytes: 0,
        total_files: 0,
      };
      const inspectEmptySpy = vi.spyOn(tauri, "inspectBackup").mockResolvedValueOnce({
        backup_dir: MOCK_PLAIN_BACKUP_PATH,
        locked: false,
        header: {
          format_version: 1,
          encrypted: false,
          created_at: emptyManifest.created_at,
          source_os_summary: "Windows 11 Pro 24H2 (26100)",
        },
        manifest: emptyManifest,
        current_os: MOCK_CURRENT_OS,
        cross_os: false,
        compatible_count: 0,
        mismatched_items: [],
      });
      const lowSpaceSummarySpy = vi.spyOn(tauri, "getSystemSummary").mockResolvedValueOnce({
        ...MOCK_SYSTEM_SUMMARY,
        drives: MOCK_SYSTEM_SUMMARY.drives.map((d) =>
          d.is_system_drive ? { ...d, free_bytes: 1024 } : d,
        ),
      });
      dryRunSpy.mockResolvedValueOnce({
        report: {
          items: [],
          create_count: 1,
          overwrite_count: 0,
          pending_count: 0,
          os_mismatch_count: 0,
          admin_required_count: 0,
          total_bytes: 50 * 1024 * 1024,
          conflicting_processes: [],
        },
        selected_package_count: 0,
        admin_package_count: 0,
        include_runtimes: true,
        requires_elevation: true,
        admin_items: [],
        current_os: MOCK_CURRENT_OS,
        source_os: MOCK_CURRENT_OS,
        cross_os: false,
      });
      let resolveSlowRestore: ((resp: {
        result: {
          session_id: string;
          created_files: number;
          overwritten_files: number;
          enqueued_pending: number;
          skipped_os_mismatch: number;
          skipped_admin: number;
          bytes_restored: number;
        };
        package_report: null;
        elevated_applied: boolean;
        elevated_warnings: string[];
        skipped_admin_items: string[];
        pending_count_added: number;
      }) => void) | null = null;
      executeSpy.mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveSlowRestore = resolve;
          }),
      );
      const cancelFailSpy = vi
        .spyOn(tauri, "cancelActiveOperation")
        .mockRejectedValueOnce(new Error("IPC channel busy"));

      render(
        <RestoreWizard
          initialBackupDir={MOCK_PLAIN_BACKUP_PATH}
          detectedBackups={[]}
          currentHardwareSummary={MOCK_HARDWARE.summary}
          onExit={vi.fn()}
          onOpenVerify={vi.fn()}
          onOpenPending={vi.fn()}
          onOpenRollback={vi.fn()}
          onRestoreFinished={vi.fn()}
        />,
      );

      const previewBtn = await screen.findByRole("button", { name: "Preview Changes" });
      expect(previewBtn).toBeEnabled();

      const skipAdminBox = screen.getByRole("checkbox", {
        name: /Skip items that require Administrator permission/,
      });
      fireEvent.click(skipAdminBox);
      expect(previewBtn).toBeDisabled();
      fireEvent.click(skipAdminBox);
      expect(previewBtn).toBeEnabled();

      fireEvent.click(previewBtn);

      expect(await screen.findByText("Low Free Disk Space on System Drive")).toBeInTheDocument();
      const gatedStartBtn = screen.getByRole("button", { name: "Start Restore" });
      expect(gatedStartBtn).toBeDisabled();

      fireEvent.click(
        screen.getByLabelText(/Continue anyway \(for example, if most files overwrite/),
      );
      expect(gatedStartBtn).toBeEnabled();

      fireEvent.click(gatedStartBtn);
      await screen.findByRole("progressbar");

      fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
      const cancelModal = await screen.findByRole("dialog");
      fireEvent.click(within(cancelModal).getByRole("button", { name: "Stop Restore" }));

      expect(
        await screen.findByText(/Could not cancel active restore: IPC channel busy/),
      ).toBeInTheDocument();
      expect(screen.getByRole("progressbar")).toBeInTheDocument();
      expect(screen.queryByText("Restore Interrupted or Admin Permission Failed")).not.toBeInTheDocument();

      await act(async () => {
        resolveSlowRestore?.({
          result: {
            session_id: "sess_runtimes_only",
            created_files: 0,
            overwritten_files: 0,
            enqueued_pending: 0,
            skipped_os_mismatch: 0,
            skipped_admin: 0,
            bytes_restored: 0,
          },
          package_report: null,
          elevated_applied: true,
          elevated_warnings: [],
          skipped_admin_items: [],
          pending_count_added: 0,
        });
      });

      expect(await screen.findByText("Restore Completed")).toBeInTheDocument();

      inspectEmptySpy.mockRestore();
      lowSpaceSummarySpy.mockRestore();
      cancelFailSpy.mockRestore();
    } finally {
      dryRunSpy.mockRestore();
      executeSpy.mockRestore();
    }
  });

  it("enforces verifyBackup encryption_downgrade and key_required, validates Crockford CRC-10 mock key, and checks per-op rollback admin rules (H-15, L-06, M-15)", async () => {
    expect(isValidRecoveryKey(MOCK_RECOVERY_KEY_FORMATTED)).toBe(true);
    expect(isValidRecoveryKey("7G4K-9M2P-Q8R5-W3X6-Y9Z2-4B7C-8D5E-2F6H-3J9K-6M4N-P8Q2-R5S7-T3V9-XK")).toBe(false);

    await expect(
      tauri.verifyBackup(MOCK_PLAIN_BACKUP_PATH, MOCK_RECOVERY_KEY_FORMATTED),
    ).rejects.toSatisfy((err: unknown) => parseIpcError(err).code === "encryption_downgrade");

    await expect(tauri.verifyBackup(MOCK_ENCRYPTED_BACKUP_PATH, null)).rejects.toSatisfy(
      (err: unknown) => parseIpcError(err).code === "key_required",
    );

    await expect(
      tauri.verifyBackup(
        MOCK_ENCRYPTED_BACKUP_PATH,
        "1GMW-HH28-4YMG-CCPP-WD19-1RH8-Y0ZC-N0AW-YHD5-NDEF-MEZP-TMYS-RN3Y-P0",
      ),
    ).rejects.toSatisfy((err: unknown) => parseIpcError(err).code === "invalid_recovery_key");

    const okReport = await tauri.verifyBackup(
      MOCK_ENCRYPTED_BACKUP_PATH,
      MOCK_RECOVERY_KEY_FORMATTED,
    );
    expect(okReport.ok).toBe(true);

    expect(
      isAdminRollbackOp({
        kind: "restore_registry_value",
        key_path: "HKLM\\SOFTWARE\\Contoso",
        value_name: "Enabled",
        previous_data: "1",
        previous_type: "REG_DWORD",
      }),
    ).toBe(true);
    expect(
      isAdminRollbackOp({
        kind: "restore_registry_value",
        key_path: "HKCU\\Software\\Contoso",
        value_name: "Enabled",
        previous_data: "1",
        previous_type: "REG_DWORD",
      }),
    ).toBe(false);
    expect(
      isAdminRollbackOp({
        kind: "delete_created_file",
        path: "C:\\Program Files\\Contoso\\app.exe",
      }),
    ).toBe(true);
    expect(
      isAdminRollbackOp({
        kind: "delete_created_file",
        path: "C:\\Users\\alex\\AppData\\Local\\Contoso\\app.exe",
      }),
    ).toBe(false);
  });

  it("subscribes to listenScanProgress before scanEnvironment and synchronously blocks Start Backup when switching to the card drive (M-14)", async () => {
    let resolveListen: ((unlisten: () => void) => void) | null = null;
    const listenSpy = vi.spyOn(tauri, "listenScanProgress").mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveListen = resolve;
        }),
    );
    const scanSpy = vi.spyOn(tauri, "scanEnvironment");
    let resolveDelayedValidation: ((res: { safe: boolean; reason: "inside_backup_destination" | null }) => void) | null = null;

    try {
      render(<BackupWizard onExit={vi.fn()} onBackupFinished={vi.fn()} />);

      expect(listenSpy).toHaveBeenCalledTimes(1);
      expect(scanSpy).not.toHaveBeenCalled();

      await act(async () => {
        resolveListen?.(() => {});
      });

      await waitFor(() => {
        expect(scanSpy).toHaveBeenCalledTimes(1);
      });
      expect(listenSpy.mock.invocationCallOrder[0]).toBeLessThan(
        scanSpy.mock.invocationCallOrder[0],
      );

      await screen.findByRole("list", { name: "Discovered items" });
      fireEvent.click(screen.getByRole("button", { name: "Continue to Target" }));

      fireEvent.click(
        await screen.findByRole("radio", { name: /Encrypted — Extra privacy/ }),
      );
      await waitFor(() => {
        expect(screen.getByTestId("recovery-key-display")).toHaveTextContent(
          MOCK_RECOVERY_KEY_FORMATTED,
        );
      });

      fireEvent.click(screen.getByRole("button", { name: "Save Recovery Card…" }));
      await waitFor(() => {
        expect(screen.getByRole("button", { name: "I've saved it, verify" })).toBeEnabled();
      });

      fireEvent.click(screen.getByRole("button", { name: "I've saved it, verify" }));
      fireEvent.change(screen.getByLabelText("Last 4 characters of recovery key"), {
        target: { value: MOCK_RECOVERY_KEY_LAST_FOUR },
      });
      fireEvent.click(screen.getByRole("button", { name: "Confirm Key" }));

      const startBackupBtn = screen.getByRole("button", { name: "Start Backup" });
      await waitFor(() => {
        expect(startBackupBtn).toBeEnabled();
      });

      const validateSpy = vi
        .spyOn(tauri, "validateRecoveryKeyCardPath")
        .mockImplementation(
          () =>
            new Promise((resolve) => {
              resolveDelayedValidation = resolve;
            }),
        );

      // Switch destination drive to F: where the recovery card was saved — Start Backup must disable synchronously!
      fireEvent.click(screen.getByRole("button", { name: /F: BackupUSB/ }));
      expect(startBackupBtn).toBeDisabled();

      await act(async () => {
        resolveDelayedValidation?.({ safe: false, reason: "inside_backup_destination" });
      });
      expect(startBackupBtn).toBeDisabled();

      validateSpy.mockRestore();
    } finally {
      listenSpy.mockRestore();
      scanSpy.mockRestore();
    }
  });

  it("guards VerifyView FileReader.onload while running and forwards recoveryKey in PendingView when forceShowKeyInput is active (U-08, L-03)", async () => {
    let resolveVerify: ((report: {
      ok: boolean;
      total_files: number;
      verified_files: number;
      failures: [];
    }) => void) | null = null;
    const verifySpy = vi.spyOn(tauri, "verifyBackup").mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveVerify = resolve;
        }),
    );

    const originalFileReader = window.FileReader;
    let capturedOnLoad: (() => void) | null = null;
    class DeferredFileReader {
      result: string | ArrayBuffer | null = `Key: ${MOCK_RECOVERY_KEY_FORMATTED}`;
      onload: (() => void) | null = null;
      onerror: (() => void) | null = null;
      readAsText() {
        capturedOnLoad = () => {
          this.onload?.();
        };
      }
    }
    Object.defineProperty(window, "FileReader", {
      value: DeferredFileReader,
      configurable: true,
      writable: true,
    });

    try {
      const { container, unmount } = render(
        <VerifyView initialBackupDir={MOCK_ENCRYPTED_BACKUP_PATH} />,
      );

      const fileInput = container.querySelector('input[type="file"]') as HTMLInputElement;
      const sampleFile = new File([`Key: ${MOCK_RECOVERY_KEY_FORMATTED}`], "key.txt", {
        type: "text/plain",
      });
      fireEvent.change(fileInput, { target: { files: [sampleFile] } });
      expect(capturedOnLoad).not.toBeNull();

      // Start verification before FileReader finishes reading
      fireEvent.click(screen.getByRole("button", { name: "Run Verification" }));
      expect(await screen.findByText("Checking backup files…")).toBeInTheDocument();

      // FileReader resolves mid-run: must NOT reset state to idle or overwrite recoveryKey
      act(() => {
        capturedOnLoad?.();
      });
      expect(screen.getByText("Checking backup files…")).toBeInTheDocument();
      expect(screen.queryByText("Ready to verify")).not.toBeInTheDocument();

      await act(async () => {
        resolveVerify?.({
          ok: true,
          total_files: 12,
          verified_files: 12,
          failures: [],
        });
      });
      expect(await screen.findByText("Backup Files Verified")).toBeInTheDocument();
      unmount();
    } finally {
      Object.defineProperty(window, "FileReader", {
        value: originalFileReader,
        configurable: true,
        writable: true,
      });
      verifySpy.mockRestore();
    }

    // PendingView: forceShowKeyInput forwards non-empty recoveryKey even when detectedBackups says plain
    const plainBackup = MOCK_SYSTEM_SUMMARY.detected_backups.find((b) => !b.encrypted);
    expect(plainBackup).toBeDefined();
    if (!plainBackup) {
      return;
    }
    const listSpy = vi.spyOn(tauri, "listPending").mockResolvedValue([
      {
        id: "pend_legacy_plain",
        backup_id: "bkp_legacy",
        backup_dir: plainBackup.path,
        entry_id: "entry_legacy",
        item_id: "steam_userdata",
        item_name: "Legacy Pending Item",
        original_target_token: "{STEAM_LIBRARY:730}\\cfg",
        resolved_target: "E:\\SteamLibrary\\cfg",
        remapped_target: null,
        reason: "Ready",
        ready: true,
        created_at: new Date().toISOString(),
      },
    ]);
    const applySpy = vi.spyOn(tauri, "applyPending").mockResolvedValue({
      applied_ids: ["pend_legacy_plain"],
      failed: [],
      skipped_not_ready: 0,
      remaining_count: 0,
    });

    try {
      render(
        <PendingView
          detectedBackups={MOCK_SYSTEM_SUMMARY.detected_backups}
          onCountsChanged={vi.fn()}
        />,
      );

      expect(await screen.findByText("Legacy Pending Item")).toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: "Enter a key anyway" }));

      const keyInput = screen.getByLabelText("Recovery Key (if source backup is encrypted)");
      fireEvent.change(keyInput, { target: { value: MOCK_RECOVERY_KEY_FORMATTED } });
      fireEvent.click(screen.getByRole("checkbox", { name: /Allow cross-Windows-version items/ }));

      fireEvent.click(screen.getByRole("button", { name: "Apply All Ready (1)" }));
      await waitFor(() => {
        expect(applySpy).toHaveBeenCalledWith({
          ids: ["pend_legacy_plain"],
          recoveryKey: MOCK_RECOVERY_KEY_FORMATTED,
          allowOsMismatch: true,
          skipAdmin: false,
        });
      });
    } finally {
      listSpy.mockRestore();
      applySpy.mockRestore();
    }
  });

  it("preserves AppPickerDrawer draft on parent re-render and stacks nested Modals with dynamic zIndex, inert, and rect filtering (M-11)", async () => {
    const pkgs: PackageEntry[] = [
      {
        id: "Git.Git",
        name: "Git",
        version: "2.48.1",
        source: "winget",
        selected: true,
        requires_admin: true,
      },
      {
        id: "VideoLAN.VLC",
        name: "VLC media player",
        version: "3.0.21",
        source: "winget",
        selected: false,
        requires_admin: true,
      },
    ];

    function ReRenderHarness() {
      const [tick, setTick] = useState(0);
      return (
        <div>
          <button type="button" onClick={() => setTick((t) => t + 1)}>
            Parent Tick {tick}
          </button>
          <AppPickerDrawer
            open={true}
            packages={pkgs.map((p) => ({ ...p }))}
            selectedPackageIds={["winget:Git.Git"]}
            includeEssentialRuntimes={true}
            onCancel={vi.fn()}
            onSave={vi.fn()}
          />
        </div>
      );
    }

    const { unmount } = render(<ReRenderHarness />);
    const searchInput = screen.getByPlaceholderText("Search apps by name…");
    fireEvent.change(searchInput, { target: { value: "vlc" } });
    const vlcBox = screen.getByLabelText(/VLC media player/i);
    fireEvent.click(vlcBox);
    expect(vlcBox).toBeChecked();

    fireEvent.click(screen.getByRole("button", { name: /Parent Tick 0/, hidden: true }));
    expect(screen.getByDisplayValue("vlc")).toBeInTheDocument();
    expect(screen.getByLabelText(/VLC media player/i)).toBeChecked();
    unmount();

    function NestedModalHarness() {
      const [secondOpen, setSecondOpen] = useState(true);
      return (
        <>
          <Modal open={true} title="Outer Modal" onClose={vi.fn()}>
            <button type="button">Outer Action</button>
          </Modal>
          <Modal open={secondOpen} title="Inner Modal" onClose={() => setSecondOpen(false)}>
            <button type="button" data-testid="hidden-zero-rect">
              Hidden Zero Rect
            </button>
            <button type="button" data-testid="visible-inner-btn">
              Visible Inner
            </button>
          </Modal>
        </>
      );
    }

    const origGetClientRects = HTMLElement.prototype.getClientRects;
    const fakeRect = {
      x: 0,
      y: 0,
      width: 100,
      height: 20,
      top: 0,
      right: 100,
      bottom: 20,
      left: 0,
      toJSON: () => ({}),
    } as DOMRect;
    const fakeRectList = Object.assign([fakeRect], { item: (i: number) => (i === 0 ? fakeRect : null) }) as unknown as DOMRectList;
    const emptyRectList = Object.assign([], { item: () => null }) as unknown as DOMRectList;

    HTMLElement.prototype.getClientRects = function getClientRectsMock(this: HTMLElement) {
      if (this.getAttribute("data-testid") === "hidden-zero-rect") {
        return emptyRectList;
      }
      return fakeRectList;
    };

    try {
      render(<NestedModalHarness />);
      const portals = Array.from(
        document.body.querySelectorAll<HTMLElement>('[data-reclaim-modal-portal="true"]'),
      );
      expect(portals).toHaveLength(2);
      expect(Number(portals[0].style.zIndex)).toBeLessThan(Number(portals[1].style.zIndex));
      expect(portals[0]).toHaveAttribute("inert", "");
      expect(portals[0]).toHaveAttribute("aria-hidden", "true");
      expect(portals[1]).not.toHaveAttribute("inert");
      expect(portals[1]).not.toHaveAttribute("aria-hidden");

      const visibleBtn = screen.getByTestId("visible-inner-btn");
      await waitFor(() => {
        expect(document.activeElement).toBe(visibleBtn);
      });
    } finally {
      HTMLElement.prototype.getClientRects = origGetClientRects;
    }
  });

  it("exposes aria-controls, aria-modal, and role=group on TopBar Appearance popover (M-17)", async () => {
    render(
      <TopBar
        route="home"
        osInfo={MOCK_CURRENT_OS}
        isElevated={false}
        theme="dark"
        surface="neutral"
        accent="terracotta"
        locale="en"
        onThemeChange={vi.fn()}
        onSurfaceChange={vi.fn()}
        onAccentChange={vi.fn()}
        onLocaleChange={vi.fn()}
        onNavigateHome={vi.fn()}
        onOpenTutorial={vi.fn()}
      />,
    );

    const trigger = screen.getByRole("button", { name: "Appearance" });
    expect(trigger).not.toHaveAttribute("aria-controls");
    fireEvent.click(trigger);

    const popover = await screen.findByRole("dialog", { name: "Appearance" });
    expect(popover).toHaveAttribute("aria-modal", "true");
    expect(trigger).toHaveAttribute("aria-controls", popover.id);
    expect(within(popover).getAllByRole("group")).toHaveLength(3);
  });

  it("auto-clears copied recovery key from clipboard after 60s only when clipboard still matches (U-05)", async () => {
    vi.useFakeTimers();
    let clipboardContent = "";
    const writeText = vi.fn(async (text: string) => {
      clipboardContent = text;
    });
    const readText = vi.fn(async () => clipboardContent);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText, readText },
      configurable: true,
      writable: true,
    });

    try {
      const { unmount } = render(
        <RecoveryKeyCeremony
          encrypt={true}
          onEncryptChange={vi.fn()}
          hasSensitiveSelected={false}
          unencryptedAcknowledged={false}
          onUnencryptedAcknowledgedChange={vi.fn()}
          backupDest="E:\\"
          recoveryKey={MOCK_RECOVERY_KEY_FORMATTED}
          keyLastFour={MOCK_RECOVERY_KEY_LAST_FOUR}
          onKeyGenerated={vi.fn()}
          keyVerified={false}
          onKeyVerifiedChange={vi.fn()}
          safeDriveCount={2}
        />,
      );

      await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: "Copy Key" }));
      });
      expect(clipboardContent).toBe(MOCK_RECOVERY_KEY_FORMATTED);

      await act(async () => {
        await vi.advanceTimersByTimeAsync(60_000);
      });
      expect(writeText).toHaveBeenLastCalledWith("");
      expect(clipboardContent).toBe("");

      await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: "Copy Key" }));
      });
      clipboardContent = "unrelated user text";
      writeText.mockClear();

      await act(async () => {
        await vi.advanceTimersByTimeAsync(60_000);
      });
      expect(writeText).not.toHaveBeenCalled();
      expect(clipboardContent).toBe("unrelated user text");
      unmount();
    } finally {
      vi.useRealTimers();
    }
  });

  it("waits for cancelled startBackup to settle before exiting BackupWizard on confirm exit (U-08)", async () => {
    const onExit = vi.fn();
    let rejectBackup: ((err: unknown) => void) | null = null;
    const lockSpy = vi
      .spyOn(tauri, "checkLockingProcesses")
      .mockResolvedValue({ running: [], locking: [] });
    const startSpy = vi.spyOn(tauri, "startBackup").mockImplementationOnce(
      () =>
        new Promise((_, reject) => {
          rejectBackup = reject;
        }),
    );
    const cancelSpy = vi.spyOn(tauri, "cancelActiveOperation").mockResolvedValueOnce(true);

    try {
      render(<BackupWizard onExit={onExit} onBackupFinished={vi.fn()} />);

      await screen.findByRole("list", { name: "Discovered items" });
      fireEvent.click(screen.getByRole("button", { name: "Continue to Target" }));
      fireEvent.click(
        screen.getByLabelText("I accept the risk of storing sensitive credentials without encryption."),
      );
      fireEvent.click(screen.getByRole("button", { name: "Start Backup" }));

      await screen.findByRole("progressbar");
      fireEvent.click(screen.getByRole("button", { name: "Exit" }));
      const exitDialog = await screen.findByRole("dialog");
      fireEvent.click(within(exitDialog).getByRole("button", { name: "Leave Wizard" }));

      await waitFor(() => {
        expect(cancelSpy).toHaveBeenCalledTimes(1);
      });
      expect(onExit).not.toHaveBeenCalled();

      await act(async () => {
        rejectBackup?.(JSON.stringify({ code: "cancelled", message: "Cancelled" }));
      });

      await waitFor(() => {
        expect(onExit).toHaveBeenCalledTimes(1);
      });
    } finally {
      lockSpy.mockRestore();
      startSpy.mockRestore();
      cancelSpy.mockRestore();
    }
  });
});
