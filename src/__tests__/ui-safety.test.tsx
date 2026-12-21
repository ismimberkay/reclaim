import { useState } from "react";
import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { RecoveryKeyCeremony } from "../components/RecoveryKeyCeremony";
import { AppPickerDrawer } from "../components/AppPickerDrawer";
import { RestoreWizard } from "../views/RestoreWizard";
import { RollbackView } from "../views/RollbackView";
import {
  MOCK_HARDWARE,
  MOCK_PACKAGES,
  MOCK_RECOVERY_KEY_FORMATTED,
  MOCK_RECOVERY_KEY_LAST_FOUR,
} from "../lib/mockData";

function RecoveryCeremonyHarness({
  initialEncrypt = true,
  hasSensitive = true,
  sensitiveItemNames,
  initialDest = "E:\\",
}: {
  initialEncrypt?: boolean;
  hasSensitive?: boolean;
  sensitiveItemNames?: string[];
  initialDest?: string;
}) {
  const [encrypt, setEncrypt] = useState(initialEncrypt);
  const [ack, setAck] = useState(false);
  const [dest, setDest] = useState(initialDest);
  const [key, setKey] = useState(MOCK_RECOVERY_KEY_FORMATTED);
  const [lastFour, setLastFour] = useState(MOCK_RECOVERY_KEY_LAST_FOUR);
  const [verified, setVerified] = useState(false);

  return (
    <div>
      <button type="button" onClick={() => setDest("F:\\")}>
        Switch Dest To F
      </button>
      <RecoveryKeyCeremony
        encrypt={encrypt}
        onEncryptChange={setEncrypt}
        hasSensitiveSelected={hasSensitive}
        sensitiveItemNames={sensitiveItemNames}
        unencryptedAcknowledged={ack}
        onUnencryptedAcknowledgedChange={setAck}
        backupDest={dest}
        recoveryKey={key}
        keyLastFour={lastFour}
        onKeyGenerated={(formatted, suffix) => {
          setKey(formatted);
          setLastFour(suffix);
        }}
        keyVerified={verified}
        onKeyVerifiedChange={setVerified}
      />
      <div data-testid="encrypt-state">{encrypt ? "yes" : "no"}</div>
      <div data-testid="verified-state">{verified ? "yes" : "no"}</div>
      <div data-testid="ack-state">{ack ? "yes" : "no"}</div>
    </div>
  );
}

function mockClipboardWrite(impl: (text: string) => Promise<void>) {
  Object.defineProperty(navigator, "clipboard", {
    value: { writeText: vi.fn(impl) },
    configurable: true,
    writable: true,
  });
}

describe("UI Safety Contracts", () => {
  it("keeps verification disabled after Copy Key with clipboard warning, unlocks via external-copy checkbox, masks key, has no placeholder hint, and enforces exact last 4 chars", async () => {
    mockClipboardWrite(async () => {});
    render(<RecoveryCeremonyHarness initialEncrypt={true} />);

    const beginVerifyBtn = screen.getByRole("button", { name: "I've saved it, verify" });
    expect(beginVerifyBtn).toBeDisabled();

    const keyBox = screen.getByTestId("recovery-key-display");
    expect(keyBox.textContent).toBe(MOCK_RECOVERY_KEY_FORMATTED);

    fireEvent.click(screen.getByRole("button", { name: "Copy Key" }));
    await screen.findByRole("button", { name: "Key copied" });
    expect(screen.getByRole("status")).toHaveTextContent("Clipboard is wiped when you reinstall Windows");
    expect(beginVerifyBtn).toBeDisabled();

    fireEvent.click(
      screen.getByLabelText(
        "I saved this key outside this PC (second USB, phone photo, paper, or cloud note/email)",
      ),
    );
    expect(beginVerifyBtn).toBeEnabled();

    fireEvent.click(beginVerifyBtn);

    expect(keyBox.textContent).not.toContain(MOCK_RECOVERY_KEY_LAST_FOUR);
    expect(keyBox.textContent).toContain("••••");

    const verifyInput = screen.getByLabelText("Last 4 characters of recovery key") as HTMLInputElement;
    expect(verifyInput.placeholder).toBe("");

    fireEvent.change(verifyInput, { target: { value: "0000" } });
    fireEvent.click(screen.getByRole("button", { name: "Confirm Key" }));

    expect(screen.getByRole("alert")).toHaveTextContent("Last 4 characters do not match");
    expect(screen.getByTestId("verified-state")).toHaveTextContent("no");

    fireEvent.change(verifyInput, { target: { value: MOCK_RECOVERY_KEY_LAST_FOUR.toLowerCase() } });
    fireEvent.click(screen.getByRole("button", { name: "Confirm Key" }));

    expect(screen.getByTestId("verified-state")).toHaveTextContent("yes");
    expect(screen.getByText("Recovery key verified")).toBeInTheDocument();
  });

  it("keeps verification disabled and alerts when clipboard write fails", async () => {
    mockClipboardWrite(async () => {
      throw new Error("Clipboard permission denied");
    });
    render(<RecoveryCeremonyHarness initialEncrypt={true} />);

    const beginVerifyBtn = screen.getByRole("button", { name: "I've saved it, verify" });
    expect(beginVerifyBtn).toBeDisabled();

    fireEvent.click(screen.getByRole("button", { name: "Copy Key" }));

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Clipboard write failed");
    expect(beginVerifyBtn).toBeDisabled();
  });

  it("re-validates saved recovery card path when backupDest changes to the card drive", async () => {
    render(<RecoveryCeremonyHarness initialEncrypt={true} initialDest="E:\\" />);

    const beginVerifyBtn = screen.getByRole("button", { name: "I've saved it, verify" });
    expect(beginVerifyBtn).toBeDisabled();

    fireEvent.click(screen.getByRole("button", { name: "Save Recovery Card…" }));
    await waitFor(() => {
      expect(beginVerifyBtn).toBeEnabled();
    });
    expect(screen.getByText(/Saved to F:\\Reclaim_Recovery_Key\.txt/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Switch Dest To F" }));

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(
      "Cannot save the recovery key on the same drive as your backup. Choose a second USB drive, or copy, photograph, or write down the key and check the box below.",
    );
    expect(beginVerifyBtn).toBeDisabled();
  });

  it("needs no warning in Standard mode without sensitive items, and lists triggering items with Switch to Encrypted when sensitive items are selected", () => {
    const { unmount } = render(
      <RecoveryCeremonyHarness initialEncrypt={false} hasSensitive={false} />,
    );
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(
      screen.queryByLabelText("I accept the risk of storing sensitive credentials without encryption."),
    ).not.toBeInTheDocument();
    unmount();

    render(
      <RecoveryCeremonyHarness
        initialEncrypt={false}
        hasSensitive={true}
        sensitiveItemNames={["SSH Keys", "Saved Wi-Fi Profiles"]}
      />,
    );

    const alert = screen.getByRole("alert");
    expect(alert).toHaveTextContent("Sensitive items are selected");
    expect(alert).toHaveTextContent("SSH Keys");
    expect(alert).toHaveTextContent("Saved Wi-Fi Profiles");
    expect(screen.getByTestId("ack-state")).toHaveTextContent("no");

    const ackCheckbox = screen.getByLabelText(
      "I accept the risk of storing sensitive credentials without encryption.",
    );
    expect(ackCheckbox).not.toBeChecked();

    fireEvent.click(ackCheckbox);
    expect(ackCheckbox).toBeChecked();
    expect(screen.getByTestId("ack-state")).toHaveTextContent("yes");

    fireEvent.click(within(alert).getByRole("button", { name: "Switch to Encrypted" }));
    expect(screen.getByTestId("encrypt-state")).toHaveTextContent("yes");
  });

  it("opens explicit risk confirmation modal before enabling win10_only items on Windows 11", async () => {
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

    const taskbarCheckbox = await screen.findByRole("checkbox", {
      name: "TaskbarX Desktop Shell Mod",
    });
    expect(taskbarCheckbox).toHaveAttribute("aria-checked", "false");

    fireEvent.click(taskbarCheckbox);

    const dialog = await screen.findByRole("dialog");
    expect(dialog).toHaveTextContent("Enable Windows 10 Only Item on Windows 11?");
    expect(dialog).toHaveTextContent("TaskbarX Desktop Shell Mod");

    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(taskbarCheckbox).toHaveAttribute("aria-checked", "false");

    fireEvent.click(taskbarCheckbox);
    const confirmDialog = await screen.findByRole("dialog");
    fireEvent.click(within(confirmDialog).getByRole("button", { name: "Enable Despite Risk" }));

    expect(taskbarCheckbox).toHaveAttribute("aria-checked", "true");
  });

  it("shows plain-language summary and Admin warning upfront in Rollback confirmation modal, revealing technical details on toggle", async () => {
    render(<RollbackView onCountsChanged={vi.fn()} />);

    const undoButtons = await screen.findAllByRole("button", { name: "Undo Item" });
    expect(undoButtons.length).toBeGreaterThan(0);

    fireEvent.click(undoButtons[0]);

    const dialog = await screen.findByRole("dialog");
    expect(dialog).toHaveTextContent("Confirm Undo");
    expect(dialog).toHaveTextContent("Admin permission required");
    expect(dialog).not.toHaveTextContent(/Admin\s*—\s*Admin/i);
    expect(dialog).toHaveTextContent("What this undo will do");
    expect(dialog).toHaveTextContent("Removes 1 added file(s) · Removes 1 background service(s)");
    expect(dialog).not.toHaveTextContent("C:\\Tools\\goodbyedpi");

    const detailsToggle = within(dialog).getByRole("button", { name: "Show technical details" });
    expect(detailsToggle).toHaveAttribute("aria-expanded", "false");
    fireEvent.click(detailsToggle);

    expect(detailsToggle).toHaveAttribute("aria-expanded", "true");
    expect(dialog).toHaveTextContent("GoodbyeDPI");
    expect(dialog).toHaveTextContent("C:\\Tools\\goodbyedpi");

    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("discards unsaved toggles on AppPickerDrawer Cancel and persists them on Save", () => {
    const onCancel = vi.fn();
    const onSave = vi.fn();

    function DrawerHarness() {
      const [open, setOpen] = useState(true);
      const [selected, setSelected] = useState<string[]>(["Git.Git", "Valve.Steam"]);
      const [runtimes, setRuntimes] = useState(true);

      return (
        <div>
          <button type="button" onClick={() => setOpen(true)}>
            Reopen
          </button>
          <div data-testid="committed-selected">{selected.join(",")}</div>
          <div data-testid="committed-runtimes">{runtimes ? "on" : "off"}</div>
          <AppPickerDrawer
            open={open}
            packages={MOCK_PACKAGES}
            selectedPackageIds={selected}
            includeEssentialRuntimes={runtimes}
            onCancel={() => {
              onCancel();
              setOpen(false);
            }}
            onSave={(ids, nextRuntimes) => {
              onSave(ids, nextRuntimes);
              setSelected(ids);
              setRuntimes(nextRuntimes);
              setOpen(false);
            }}
          />
        </div>
      );
    }

    render(<DrawerHarness />);

    const vlcCheckbox = screen.getByLabelText(/VLC media player/i);
    expect(vlcCheckbox).not.toBeChecked();
    fireEvent.click(vlcCheckbox);
    expect(vlcCheckbox).toBeChecked();

    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(onCancel).toHaveBeenCalledTimes(1);
    expect(onSave).not.toHaveBeenCalled();
    expect(screen.getByTestId("committed-selected")).toHaveTextContent("Git.Git,Valve.Steam");

    fireEvent.click(screen.getByRole("button", { name: "Reopen" }));
    const vlcAgain = screen.getByLabelText(/VLC media player/i);
    expect(vlcAgain).not.toBeChecked();

    fireEvent.click(vlcAgain);
    const runtimesCheckbox = screen.getByLabelText(/Include Essential Windows Runtimes pack/i);
    fireEvent.click(runtimesCheckbox);

    fireEvent.click(screen.getByRole("button", { name: "Save Selection" }));
    expect(onSave).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId("committed-selected")).toHaveTextContent(
      "winget:Git.Git,winget:Valve.Steam,winget:VideoLAN.VLC",
    );
    expect(screen.getByTestId("committed-runtimes")).toHaveTextContent("off");
  });
});
