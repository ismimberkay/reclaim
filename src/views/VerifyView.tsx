import { useEffect, useId, useMemo, useRef, useState, type ChangeEvent } from "react";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronRight,
  Download,
  FileText,
  FolderOpen,
  Loader2,
  Lock,
  RefreshCw,
  ShieldCheck,
  Unlock,
} from "lucide-react";
import type { DetectedBackupSummary, VerifyReport } from "../types/reclaim";
import {
  MAX_RECOVERY_KEY_FILE_BYTES,
  normalizePathForMatch,
  parseIpcError,
} from "../lib/format";
import { pickFolderDialog, verifyBackup } from "../lib/tauri";
import { MiddleEllipsisPath } from "../components/MiddleEllipsisPath";
import { extractRecoveryKeyFromText } from "../components/RecoveryKeyCeremony";

export interface VerifyViewProps {
  initialBackupDir?: string;
  detectedBackups?: DetectedBackupSummary[];
  onRefreshDrives?: () => void;
  refreshingDrives?: boolean;
  onRestoreBackup?: (backupDir: string) => void;
  onBusyChange?: (busy: boolean) => void;
}

type VerifyState = "idle" | "running" | "ok" | "failed";

export function VerifyView({
  initialBackupDir = "",
  detectedBackups = [],
  onRefreshDrives,
  refreshingDrives = false,
  onRestoreBackup,
  onBusyChange,
}: VerifyViewProps) {
  const { t } = useTranslation();
  const folderId = useId();
  const keyId = useId();
  const keyFileInputRef = useRef<HTMLInputElement>(null);
  const verifyReqIdRef = useRef(0);
  const mountedRef = useRef(true);

  const [backupDir, setBackupDir] = useState(initialBackupDir);
  const [verifiedDir, setVerifiedDir] = useState("");
  const [recoveryKey, setRecoveryKey] = useState("");
  const [forceShowKeyInput, setForceShowKeyInput] = useState(false);
  const [keyFileError, setKeyFileError] = useState<string | null>(null);
  const [state, setState] = useState<VerifyState>("idle");
  const [report, setReport] = useState<VerifyReport | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [showTechnicalDetails, setShowTechnicalDetails] = useState(false);

  const stateRef = useRef<VerifyState>(state);
  stateRef.current = state;
  const onBusyChangeRef = useRef(onBusyChange);
  onBusyChangeRef.current = onBusyChange;

  useEffect(() => {
    onBusyChangeRef.current?.(state === "running");
  }, [state]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      onBusyChangeRef.current?.(false);
    };
  }, []);

  const matchedBackup = useMemo(() => {
    const target = normalizePathForMatch(backupDir);
    if (!target) {
      return null;
    }
    return detectedBackups.find((bkp) => normalizePathForMatch(bkp.path) === target) ?? null;
  }, [backupDir, detectedBackups]);

  const isKnownUnencrypted = matchedBackup !== null && !matchedBackup.encrypted;
  const showKeyInput = !isKnownUnencrypted || forceShowKeyInput;

  const resetVerification = () => {
    verifyReqIdRef.current += 1;
    setState("idle");
    setReport(null);
    setVerifiedDir("");
    setErrorMsg(null);
    setShowTechnicalDetails(false);
  };

  const handleKeyFileChange = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file || stateRef.current === "running") {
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
      if (!mountedRef.current || stateRef.current === "running") {
        return;
      }
      const text = typeof reader.result === "string" ? reader.result : "";
      const extracted = extractRecoveryKeyFromText(text);
      if (extracted) {
        setRecoveryKey(extracted);
        setKeyFileError(null);
        resetVerification();
      } else {
        setKeyFileError(t("recoveryKey.loadFileInvalid"));
      }
    };
    reader.onerror = () => {
      if (mountedRef.current && stateRef.current !== "running") {
        setKeyFileError(t("recoveryKey.loadFileInvalid"));
      }
    };
    reader.readAsText(file);
  };

  const handlePickFolder = async () => {
    if (state === "running") {
      return;
    }
    const picked = await pickFolderDialog(t("verify.folderLabel"));
    if (picked && mountedRef.current) {
      setBackupDir(picked);
      setRecoveryKey("");
      setForceShowKeyInput(false);
      setKeyFileError(null);
      resetVerification();
    }
  };

  const handleVerify = async () => {
    const targetDir = backupDir.trim();
    if (!targetDir || state === "running") {
      return;
    }
    const reqId = ++verifyReqIdRef.current;
    setState("running");
    setReport(null);
    setVerifiedDir("");
    setErrorMsg(null);
    setShowTechnicalDetails(false);
    try {
      const effectiveKey = showKeyInput ? recoveryKey.trim() || null : null;
      const result = await verifyBackup(targetDir, effectiveKey);
      if (!mountedRef.current || reqId !== verifyReqIdRef.current) {
        return;
      }
      setReport(result);
      setVerifiedDir(targetDir);
      if (result.ok) {
        setRecoveryKey("");
      } else if (result.failures.some((failure) => failure.kind === "decrypt_error")) {
        setForceShowKeyInput(true);
      }
      setState(result.ok ? "ok" : "failed");
    } catch (err) {
      if (!mountedRef.current || reqId !== verifyReqIdRef.current) {
        return;
      }
      const parsed = parseIpcError(err);
      if (
        parsed.code.toLowerCase().includes("key") ||
        /recovery key|decrypt|encrypt/i.test(parsed.message)
      ) {
        setForceShowKeyInput(true);
      }
      setErrorMsg(parsed.message);
      setState("failed");
    }
  };

  return (
    <main id="main-content" className="rc-scroll flex-1 p-4">
      <div className="mx-auto flex max-w-[920px] flex-col gap-3.5">
        <div>
          <h1
            tabIndex={-1}
            className="text-[17px] font-semibold outline-none"
            style={{ color: "var(--ink-1)" }}
          >
            {t("verify.title")}
          </h1>
          <p className="mt-0.5 text-[12.5px]" style={{ color: "var(--ink-2)" }}>
            {t("verify.subtitle")}
          </p>
        </div>

        <form
          className="rc-panel space-y-3 p-4"
          onSubmit={(event) => {
            event.preventDefault();
            if (backupDir.trim() && state !== "running") {
              void handleVerify();
            }
          }}
        >
          <div className="space-y-1">
            <label htmlFor={folderId} className="block text-[12px] font-medium" style={{ color: "var(--ink-2)" }}>
              {t("verify.folderLabel")}
            </label>
            <div className="flex items-center gap-2">
              <input
                id={folderId}
                type="text"
                value={backupDir}
                disabled={state === "running"}
                onChange={(event) => {
                  setBackupDir(event.target.value);
                  setRecoveryKey("");
                  setForceShowKeyInput(false);
                  setKeyFileError(null);
                  resetVerification();
                }}
                placeholder={t("verify.folderPlaceholder")}
                className="rc-input font-mono-code"
              />
              <button
                type="button"
                className="rc-btn shrink-0"
                disabled={state === "running"}
                onClick={() => void handlePickFolder()}
              >
                <FolderOpen size={14} aria-hidden="true" />
                {t("app.browse")}
              </button>
            </div>
            {(detectedBackups.length > 0 || onRefreshDrives) && (
              <div className="flex flex-wrap items-center gap-1.5 pt-1">
                <span className="text-[11.5px] font-medium" style={{ color: "var(--ink-3)" }}>
                  {t("restore.detectedQuickPick")}:
                </span>
                {detectedBackups.map((bkp) => {
                  const selected =
                    normalizePathForMatch(backupDir) === normalizePathForMatch(bkp.path);
                  return (
                    <button
                      key={bkp.path}
                      type="button"
                      disabled={state === "running"}
                      aria-pressed={selected}
                      className={selected ? "rc-btn rc-btn-soft-acc rc-btn-xs" : "rc-btn rc-btn-xs"}
                      title={bkp.path}
                      onClick={() => {
                        setBackupDir(bkp.path);
                        setRecoveryKey("");
                        setForceShowKeyInput(false);
                        setKeyFileError(null);
                        resetVerification();
                      }}
                    >
                      {bkp.encrypted ? (
                        <Lock size={11} aria-hidden="true" />
                      ) : (
                        <Unlock size={11} aria-hidden="true" />
                      )}
                      <span>{bkp.folder_name}</span>
                    </button>
                  );
                })}
                {onRefreshDrives && (
                  <button
                    type="button"
                    className="rc-btn rc-btn-ghost rc-btn-xs"
                    disabled={refreshingDrives || state === "running"}
                    onClick={onRefreshDrives}
                  >
                    <RefreshCw
                      size={11}
                      aria-hidden="true"
                      className={refreshingDrives ? "animate-spin" : undefined}
                    />
                    {t("home.refreshDrives")}
                  </button>
                )}
              </div>
            )}
          </div>

          {showKeyInput ? (
            <div className="space-y-1">
              <label htmlFor={keyId} className="block text-[12px] font-medium" style={{ color: "var(--ink-2)" }}>
                {t("verify.keyLabel")}
              </label>
              <div className="flex items-center gap-2">
                <input
                  id={keyId}
                  type="text"
                  value={recoveryKey}
                  disabled={state === "running"}
                  onChange={(event) => {
                    setRecoveryKey(event.target.value);
                    setKeyFileError(null);
                    resetVerification();
                  }}
                  placeholder={t("verify.keyPlaceholder")}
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
                  disabled={state === "running"}
                  onClick={() => keyFileInputRef.current?.click()}
                >
                  <FileText size={14} aria-hidden="true" />
                  {t("recoveryKey.loadFileBtn")}
                </button>
              </div>
              {keyFileError && (
                <div role="alert" className="text-[12px] font-medium" style={{ color: "var(--err-fg)" }}>
                  {keyFileError}
                </div>
              )}
            </div>
          ) : (
            <div
              className="flex flex-wrap items-center justify-between gap-2 rounded-[7px] border px-3 py-2 text-[12px]"
              style={{ backgroundColor: "var(--bg-raised)", borderColor: "var(--line-1)", color: "var(--ink-2)" }}
            >
              <span className="inline-flex items-center gap-1.5">
                <Unlock size={13} aria-hidden="true" style={{ color: "var(--ok-fg)" }} />
                <span>{t("verify.unencryptedNoKey")}</span>
              </span>
              <button
                type="button"
                className="rc-btn rc-btn-ghost rc-btn-xs"
                onClick={() => setForceShowKeyInput(true)}
              >
                {t("verify.enterKeyAnyway")}
              </button>
            </div>
          )}

          <div className="flex justify-end">
            <button
              type="submit"
              className="rc-btn rc-btn-primary min-h-[34px]"
              disabled={!backupDir.trim() || state === "running"}
            >
              {state === "running" ? (
                <Loader2 size={14} aria-hidden="true" className="animate-spin" />
              ) : (
                <ShieldCheck size={14} aria-hidden="true" />
              )}
              {t("verify.runVerify")}
            </button>
          </div>
        </form>

        {state === "idle" && (
          <section className="rc-panel flex items-center gap-3 p-5">
            <ShieldCheck size={20} aria-hidden="true" style={{ color: "var(--ink-3)" }} />
            <div>
              <h2 className="text-[13.5px] font-semibold" style={{ color: "var(--ink-1)" }}>
                {t("verify.idleTitle")}
              </h2>
              <p className="text-[12.5px]" style={{ color: "var(--ink-2)" }}>
                {t("verify.idleBody")}
              </p>
            </div>
          </section>
        )}

        {state === "running" && (
          <section aria-live="polite" className="rc-panel flex items-center gap-3 p-5">
            <Loader2 size={20} aria-hidden="true" className="animate-spin" style={{ color: "var(--acc-fg)" }} />
            <div>
              <h2 className="text-[13.5px] font-semibold" style={{ color: "var(--ink-1)" }}>
                {t("verify.runningTitle")}
              </h2>
              <p className="text-[12.5px]" style={{ color: "var(--ink-2)" }}>
                {t("verify.runningBody")}
              </p>
            </div>
          </section>
        )}

        {state === "ok" && report && (
          <section
            aria-live="polite"
            className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border p-4"
            style={{ backgroundColor: "var(--ok-soft)", borderColor: "var(--ok-border)" }}
          >
            <div className="flex items-start gap-2.5">
              <CheckCircle2 size={18} aria-hidden="true" className="mt-0.5 shrink-0" style={{ color: "var(--ok-fg)" }} />
              <div>
                <h2 className="text-[14px] font-semibold" style={{ color: "var(--ok-fg)" }}>
                  {t("verify.okTitle")}
                </h2>
                <p className="mt-0.5 tabular text-[12.5px]" style={{ color: "var(--ink-1)" }}>
                  {t("verify.okBody", {
                    verified: report.verified_files,
                    total: report.total_files,
                  })}
                </p>
              </div>
            </div>
            {onRestoreBackup && (
              <button
                type="button"
                className="rc-btn rc-btn-primary min-h-[34px] shrink-0"
                onClick={() => onRestoreBackup(verifiedDir || backupDir.trim())}
              >
                <Download size={14} aria-hidden="true" />
                {t("verify.restoreThisBackup")}
              </button>
            )}
          </section>
        )}

        {state === "failed" && (
          <section
            role="alert"
            className="space-y-3 rounded-[10px] border p-4"
            style={{ backgroundColor: "var(--err-soft)", borderColor: "var(--err-border)" }}
          >
            <div className="flex items-start gap-2.5">
              <AlertTriangle size={18} aria-hidden="true" className="mt-0.5 shrink-0" style={{ color: "var(--err-fg)" }} />
              <div>
                <h2 className="text-[14px] font-semibold" style={{ color: "var(--err-fg)" }}>
                  {t("verify.failedTitle")}
                </h2>
                <p className="mt-0.5 text-[12.5px]" style={{ color: "var(--ink-1)" }}>
                  {errorMsg
                    ? errorMsg
                    : report
                      ? t("verify.failedBody", {
                          failed: report.failures.length,
                          total: report.total_files,
                        })
                      : ""}
                </p>
              </div>
            </div>

            {report && report.failures.length > 0 && (
              <div className="space-y-2">
                {report.failures.some((failure) => failure.expected_hash || failure.actual_hash) && (
                  <button
                    type="button"
                    aria-expanded={showTechnicalDetails}
                    className="rc-btn rc-btn-ghost rc-btn-xs -ms-1.5"
                    onClick={() => setShowTechnicalDetails((prev) => !prev)}
                  >
                    <ChevronRight
                      size={13}
                      aria-hidden="true"
                      className={`transition-transform duration-150 ${showTechnicalDetails ? "rotate-90" : ""}`}
                    />
                    {showTechnicalDetails
                      ? t("rollback.hideTechnicalDetails")
                      : t("rollback.showTechnicalDetails")}
                  </button>
                )}
                <div
                  className="overflow-x-auto rounded-[8px] border"
                  style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--line-1)" }}
                >
                  <table className="w-full border-collapse text-left text-[12px]">
                    <thead>
                      <tr
                        className="border-b"
                        style={{ backgroundColor: "var(--bg-raised)", borderColor: "var(--line-1)", color: "var(--ink-2)" }}
                      >
                        <th className="px-3 py-2 font-semibold">{t("verify.colFile")}</th>
                        <th className="px-3 py-2 font-semibold">{t("verify.colKind")}</th>
                        <th className="px-3 py-2 font-semibold">{t("verify.colDetail")}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y" style={{ borderColor: "var(--line-1)" }}>
                      {report.failures.map((failure, idx) => (
                        <tr key={`${failure.path}-${idx}`} style={{ borderColor: "var(--line-1)" }}>
                          <td className="px-3 py-2">
                            <MiddleEllipsisPath path={failure.path} maxChars={48} />
                          </td>
                          <td className="px-3 py-2">
                            <span className="rc-badge rc-badge-err">
                              {t(`verify.failureKinds.${failure.kind}`)}
                            </span>
                          </td>
                          <td className="px-3 py-2" style={{ color: "var(--ink-2)" }}>
                            <div>{failure.message}</div>
                            {showTechnicalDetails && (failure.expected_hash || failure.actual_hash) && (
                              <div className="font-mono-code mt-1 space-y-0.5 text-[12px]" style={{ color: "var(--ink-3)" }}>
                                {failure.expected_hash && (
                                  <div className="break-all">
                                    {t("verify.expectedHash")}: {failure.expected_hash}
                                  </div>
                                )}
                                {failure.actual_hash && (
                                  <div className="break-all">
                                    {t("verify.actualHash")}: {failure.actual_hash}
                                  </div>
                                )}
                              </div>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </section>
        )}
      </div>
    </main>
  );
}
