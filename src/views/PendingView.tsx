import { useEffect, useId, useMemo, useRef, useState, type ChangeEvent } from "react";
import { useTranslation } from "react-i18next";
import {
  CheckCircle2,
  Clock,
  FileText,
  FolderEdit,
  FolderOpen,
  Loader2,
  Play,
  RefreshCw,
  Unlock,
} from "lucide-react";
import type { DetectedBackupSummary, PendingApplySummary, PendingEntry } from "../types/reclaim";
import {
  formatSoftPathToken,
  MAX_RECOVERY_KEY_FILE_BYTES,
  normalizePathForMatch,
  parseIpcError,
} from "../lib/format";
import {
  applyPending,
  listPending,
  pickFolderDialog,
  remapPending,
  rescanPending,
} from "../lib/tauri";
import { MiddleEllipsisPath } from "../components/MiddleEllipsisPath";
import { extractRecoveryKeyFromText } from "../components/RecoveryKeyCeremony";

export interface PendingViewProps {
  detectedBackups?: DetectedBackupSummary[];
  onCountsChanged: () => void;
  onBusyChange?: (busy: boolean) => void;
}

export function PendingView({
  detectedBackups = [],
  onCountsChanged,
  onBusyChange,
}: PendingViewProps) {
  const { t } = useTranslation();
  const keyId = useId();
  const allowOsMismatchId = useId();
  const skipAdminId = useId();
  const keyFileInputRef = useRef<HTMLInputElement>(null);
  const remapInputRef = useRef<HTMLInputElement>(null);
  const mountedRef = useRef(true);
  const listReqIdRef = useRef(0);
  const busyRef = useRef(false);
  const onBusyChangeRef = useRef(onBusyChange);
  onBusyChangeRef.current = onBusyChange;

  const [entries, setEntries] = useState<PendingEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [recoveryKey, setRecoveryKey] = useState("");
  const [forceShowKeyInput, setForceShowKeyInput] = useState(false);
  const [allowOsMismatch, setAllowOsMismatch] = useState(false);
  const [skipAdmin, setSkipAdmin] = useState(false);
  const [keyFileError, setKeyFileError] = useState<string | null>(null);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [remapDraft, setRemapDraft] = useState("");
  const [applySummary, setApplySummary] = useState<PendingApplySummary | null>(null);
  const [failedItemNames, setFailedItemNames] = useState<Record<string, string>>({});
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const busy = busyAction !== null;

  useEffect(() => {
    onBusyChangeRef.current?.(busy);
  }, [busy]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      onBusyChangeRef.current?.(false);
    };
  }, []);

  useEffect(() => {
    if (editingId) {
      remapInputRef.current?.focus();
    }
  }, [editingId]);

  const load = async () => {
    const reqId = ++listReqIdRef.current;
    setLoading(true);
    setErrorMessage(null);
    try {
      const items = await listPending();
      if (!mountedRef.current || reqId !== listReqIdRef.current) {
        return;
      }
      setEntries(items);
    } catch (err) {
      if (mountedRef.current && reqId === listReqIdRef.current) {
        setErrorMessage(parseIpcError(err).message);
      }
    } finally {
      if (mountedRef.current && reqId === listReqIdRef.current) {
        setLoading(false);
      }
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const readyEntries = entries.filter((entry) => entry.ready);

  const backupByPath = useMemo(() => {
    const map = new Map<string, DetectedBackupSummary>();
    for (const bkp of detectedBackups) {
      map.set(normalizePathForMatch(bkp.path), bkp);
    }
    return map;
  }, [detectedBackups]);

  const { hasKnownEncryptedEntry, allKnownUnencrypted, hasUndetectedBackup } = useMemo(() => {
    if (entries.length === 0) {
      return {
        hasKnownEncryptedEntry: false,
        allKnownUnencrypted: false,
        hasUndetectedBackup: false,
      };
    }
    let encrypted = false;
    let allPlain = true;
    let undetected = false;
    for (const entry of entries) {
      if (entry.encrypted === true) {
        encrypted = true;
        allPlain = false;
      } else if (entry.encrypted === false) {
        continue;
      } else {
        const matched = backupByPath.get(normalizePathForMatch(entry.backup_dir));
        if (!matched) {
          allPlain = false;
          undetected = true;
        } else if (matched.encrypted) {
          encrypted = true;
          allPlain = false;
        }
      }
    }
    return {
      hasKnownEncryptedEntry: encrypted,
      allKnownUnencrypted: allPlain,
      hasUndetectedBackup: undetected,
    };
  }, [entries, backupByPath]);

  const needsKeyInput = hasKnownEncryptedEntry || hasUndetectedBackup;
  const showKeyInput = needsKeyInput || forceShowKeyInput;

  const handleRescan = async () => {
    if (loading || busy || busyRef.current) {
      return;
    }
    busyRef.current = true;
    const reqId = ++listReqIdRef.current;
    setBusyAction("rescan");
    setErrorMessage(null);
    setApplySummary(null);
    try {
      const updated = await rescanPending();
      if (!mountedRef.current || reqId !== listReqIdRef.current) {
        return;
      }
      setEntries(updated);
      onCountsChanged();
    } catch (err) {
      if (mountedRef.current && reqId === listReqIdRef.current) {
        setErrorMessage(parseIpcError(err).message);
      }
    } finally {
      busyRef.current = false;
      if (mountedRef.current) {
        setBusyAction(null);
      }
    }
  };

  const handleApply = async (ids: string[], actionKey: string) => {
    if (ids.length === 0 || busy || busyRef.current) {
      return;
    }
    busyRef.current = true;
    const reqId = ++listReqIdRef.current;
    setBusyAction(actionKey);
    setErrorMessage(null);
    const nameMap: Record<string, string> = {};
    for (const entry of entries) {
      nameMap[entry.id] = entry.item_name;
    }
    const trimmedKey = recoveryKey.trim();
    const effectiveRecoveryKey =
      (needsKeyInput || forceShowKeyInput) && trimmedKey.length > 0 ? trimmedKey : null;
    try {
      const summary = await applyPending({
        ids,
        recoveryKey: effectiveRecoveryKey,
        allowOsMismatch,
        skipAdmin,
      });
      if (!mountedRef.current) {
        return;
      }
      setFailedItemNames(nameMap);
      setApplySummary(summary);
      if (summary.failed.some((item) => /recovery key|decrypt|encrypt/i.test(item.message))) {
        setForceShowKeyInput(true);
      } else if (summary.remaining_count === 0 && summary.failed.length === 0) {
        setRecoveryKey("");
      }
      const refreshed = await listPending();
      if (!mountedRef.current || reqId !== listReqIdRef.current) {
        return;
      }
      setEntries(refreshed);
      onCountsChanged();
    } catch (err) {
      if (!mountedRef.current) {
        return;
      }
      const parsed = parseIpcError(err);
      if (
        parsed.code.toLowerCase().includes("key") ||
        /recovery key|decrypt|encrypt/i.test(parsed.message)
      ) {
        setForceShowKeyInput(true);
      }
      setErrorMessage(parsed.message);
    } finally {
      busyRef.current = false;
      if (mountedRef.current) {
        setBusyAction(null);
      }
    }
  };

  const handleSaveRemap = async (id: string) => {
    if (!remapDraft.trim() || busy || busyRef.current) {
      return;
    }
    busyRef.current = true;
    setBusyAction(`remap:${id}`);
    setErrorMessage(null);
    try {
      const updated = await remapPending(id, remapDraft.trim());
      if (!mountedRef.current) {
        return;
      }
      setEntries((prev) => prev.map((entry) => (entry.id === id ? updated : entry)));
      setEditingId(null);
      setRemapDraft("");
    } catch (err) {
      if (mountedRef.current) {
        setErrorMessage(parseIpcError(err).message);
      }
    } finally {
      busyRef.current = false;
      if (mountedRef.current) {
        setBusyAction(null);
      }
    }
  };

  const handleBrowseRemap = async () => {
    if (busy || busyRef.current) {
      return;
    }
    const picked = await pickFolderDialog(t("pending.remapBtn"));
    if (picked && mountedRef.current) {
      setRemapDraft(picked);
    }
  };

  const handleKeyFileChange = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file || busyRef.current) {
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
      if (!mountedRef.current || busyRef.current) {
        return;
      }
      const text = typeof reader.result === "string" ? reader.result : "";
      const extracted = extractRecoveryKeyFromText(text);
      if (extracted) {
        setRecoveryKey(extracted);
        setKeyFileError(null);
      } else {
        setKeyFileError(t("recoveryKey.loadFileInvalid"));
      }
    };
    reader.onerror = () => {
      if (mountedRef.current && !busyRef.current) {
        setKeyFileError(t("recoveryKey.loadFileInvalid"));
      }
    };
    reader.readAsText(file);
  };

  return (
    <main id="main-content" className="rc-scroll flex-1 p-4">
      <div className="mx-auto flex max-w-[980px] flex-col gap-3.5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h1
              tabIndex={-1}
              className="text-[17px] font-semibold outline-none"
              style={{ color: "var(--ink-1)" }}
            >
              {t("pending.title")}
            </h1>
            <p className="mt-0.5 text-[12.5px]" style={{ color: "var(--ink-2)" }}>
              {t("pending.subtitle")}
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              className="rc-btn min-h-[34px]"
              disabled={loading || busy}
              onClick={() => void handleRescan()}
            >
              {busyAction === "rescan" ? (
                <Loader2 size={14} aria-hidden="true" className="animate-spin" />
              ) : (
                <RefreshCw size={14} aria-hidden="true" />
              )}
              {t("pending.rescanBtn")}
            </button>
            {entries.length > 0 && (
              <button
                type="button"
                className="rc-btn rc-btn-primary min-h-[34px]"
                disabled={busy || readyEntries.length === 0}
                onClick={() => void handleApply(readyEntries.map((item) => item.id), "applyAll")}
              >
                {busyAction === "applyAll" ? (
                  <Loader2 size={14} aria-hidden="true" className="animate-spin" />
                ) : (
                  <Play size={14} aria-hidden="true" />
                )}
                {t("pending.applyAllReadyBtn", { count: readyEntries.length })}
              </button>
            )}
          </div>
        </div>

        {entries.length > 0 && (
          showKeyInput ? (
            <section className="rc-panel space-y-1.5 p-3.5">
              {hasUndetectedBackup && !hasKnownEncryptedEntry && (
                <p className="text-[12px]" style={{ color: "var(--ink-2)" }}>
                  {t("pending.undetectedBackupNotice", {
                    defaultValue:
                      "Connect your backup USB drive to apply pending items. If the backup is encrypted, enter your Recovery Key below.",
                  })}
                </p>
              )}
              <label htmlFor={keyId} className="block text-[12px] font-medium" style={{ color: "var(--ink-2)" }}>
                {t("pending.recoveryKeyLabel")}
              </label>
              <div className="flex items-center gap-2">
                <input
                  id={keyId}
                  type="text"
                  value={recoveryKey}
                  disabled={busy}
                  onChange={(event) => {
                    setRecoveryKey(event.target.value);
                    setKeyFileError(null);
                  }}
                  placeholder={t("pending.recoveryKeyPlaceholder")}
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
                  disabled={busy}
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
            </section>
          ) : allKnownUnencrypted ? (
            <div
              className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border px-3.5 py-2 text-[12px]"
              style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--line-1)", color: "var(--ink-2)" }}
            >
              <span className="inline-flex items-center gap-1.5">
                <Unlock size={13} aria-hidden="true" style={{ color: "var(--ok-fg)" }} />
                <span>{t("verify.unencryptedNoKey")}</span>
              </span>
              <button
                type="button"
                className="rc-btn rc-btn-ghost rc-btn-xs"
                disabled={busy}
                onClick={() => setForceShowKeyInput(true)}
              >
                {t("verify.enterKeyAnyway")}
              </button>
            </div>
          ) : null
        )}

        {entries.length > 0 && (
          <section className="rc-panel flex flex-wrap items-center gap-x-5 gap-y-2 px-3.5 py-2.5 text-[12px]">
            <label
              htmlFor={skipAdminId}
              className={`flex items-center gap-2 ${busy ? "cursor-not-allowed opacity-60" : "cursor-pointer"}`}
              style={{ color: "var(--ink-2)" }}
            >
              <input
                id={skipAdminId}
                type="checkbox"
                checked={skipAdmin}
                disabled={busy}
                onChange={(event) => setSkipAdmin(event.target.checked)}
                className="h-4 w-4 accent-[var(--acc-bg)]"
              />
              <span>{t("pending.skipAdminLabel")}</span>
            </label>
            <label
              htmlFor={allowOsMismatchId}
              className={`flex items-center gap-2 ${busy ? "cursor-not-allowed opacity-60" : "cursor-pointer"}`}
              style={{ color: "var(--ink-2)" }}
            >
              <input
                id={allowOsMismatchId}
                type="checkbox"
                checked={allowOsMismatch}
                disabled={busy}
                onChange={(event) => setAllowOsMismatch(event.target.checked)}
                className="h-4 w-4 accent-[var(--acc-bg)]"
              />
              <span>{t("pending.allowOsMismatchLabel")}</span>
            </label>
          </section>
        )}

        {applySummary && (
          <div
            role={applySummary.failed.length > 0 ? "alert" : "status"}
            aria-live="polite"
            className="space-y-2 rounded-[8px] border px-3 py-2.5 text-[12.5px]"
            style={
              applySummary.failed.length > 0
                ? { backgroundColor: "var(--err-soft)", borderColor: "var(--err-border)", color: "var(--ink-1)" }
                : applySummary.skipped_not_ready > 0
                  ? { backgroundColor: "var(--warn-soft)", borderColor: "var(--warn-border)", color: "var(--ink-1)" }
                  : { backgroundColor: "var(--ok-soft)", borderColor: "var(--ok-border)", color: "var(--ok-fg)" }
            }
          >
            <div className="font-medium">
              {t("pending.applyResult", {
                applied: applySummary.applied_ids.length,
                remaining: applySummary.remaining_count,
              })}
            </div>
            {applySummary.skipped_not_ready > 0 && (
              <div className="text-[12px]" style={{ color: "var(--warn-fg)" }}>
                {t("pending.applySkippedNotReady", { count: applySummary.skipped_not_ready })}
              </div>
            )}
            {applySummary.failed.length > 0 && (
              <div className="space-y-1">
                <div className="text-[12px] font-semibold" style={{ color: "var(--err-fg)" }}>
                  {t("pending.applyFailedHeading", { count: applySummary.failed.length })}
                </div>
                <ul className="space-y-1 text-[12px]">
                  {applySummary.failed.map((item) => (
                    <li key={item.pending_id}>
                      <span className="font-medium" style={{ color: "var(--ink-1)" }}>
                        {failedItemNames[item.pending_id] ?? item.item_id}
                      </span>
                      : {parseIpcError(item.message).message}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}

        {errorMessage && (
          <div
            role="alert"
            className="rounded-[8px] border px-3 py-2 text-[12.5px] font-medium"
            style={{ backgroundColor: "var(--err-soft)", borderColor: "var(--err-border)", color: "var(--err-fg)" }}
          >
            {errorMessage}
          </div>
        )}

        {loading ? (
          <div role="status" aria-label={t("app.loading")} className="space-y-2.5">
            <div className="rc-panel space-y-2.5 p-3.5">
              <div className="rc-skeleton h-5 w-48" />
              <div className="rc-skeleton h-4 w-3/4" />
              <div className="rc-skeleton h-4 w-1/2" />
            </div>
            <div className="rc-panel space-y-2.5 p-3.5">
              <div className="rc-skeleton h-5 w-56" />
              <div className="rc-skeleton h-4 w-2/3" />
              <div className="rc-skeleton h-4 w-2/5" />
            </div>
          </div>
        ) : entries.length === 0 ? (
          <section className="rc-panel flex items-center gap-3 p-6">
            <CheckCircle2 size={20} aria-hidden="true" style={{ color: "var(--ok-fg)" }} />
            <div>
              <h2 className="text-[14px] font-semibold" style={{ color: "var(--ink-1)" }}>
                {t("pending.emptyTitle")}
              </h2>
              <p className="text-[12.5px]" style={{ color: "var(--ink-2)" }}>
                {t("pending.emptyBody")}
              </p>
            </div>
          </section>
        ) : (
          <div className="space-y-2.5">
            {entries.map((entry) => {
              const isEditing = editingId === entry.id;
              return (
                <article key={entry.id} className="rc-panel space-y-2.5 p-3.5">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <h2 className="text-[13.5px] font-semibold" style={{ color: "var(--ink-1)" }}>
                          {entry.item_name}
                        </h2>
                        <span className={entry.ready ? "rc-badge rc-badge-ok" : "rc-badge rc-badge-warn"}>
                          {entry.ready ? (
                            <CheckCircle2 size={11} aria-hidden="true" />
                          ) : (
                            <Clock size={11} aria-hidden="true" />
                          )}
                          {entry.ready ? t("pending.statusReady") : t("pending.statusWaiting")}
                        </span>
                      </div>
                      <p className="text-[12px]" style={{ color: "var(--ink-2)" }}>
                        {entry.reason}
                      </p>
                      <div className="space-y-0.5 text-[12px]">
                        {(entry.remapped_target || entry.resolved_target) ? (
                          <>
                            <div className="flex flex-wrap items-center gap-x-1.5">
                              <span style={{ color: "var(--ink-3)" }}>{t("pending.resolvedTarget")}:</span>
                              <MiddleEllipsisPath
                                path={entry.remapped_target ?? entry.resolved_target ?? ""}
                                maxChars={52}
                              />
                            </div>
                            <div className="flex flex-wrap items-center gap-x-1.5 text-[11.5px]" style={{ color: "var(--ink-3)" }}>
                              <span>{t("pending.originalToken")}:</span>
                              <span className="truncate" title={entry.original_target_token}>
                                {formatSoftPathToken(
                                  entry.original_target_token,
                                  t("pending.userFolderToken"),
                                  t("pending.steamLibraryToken"),
                                )}
                              </span>
                            </div>
                          </>
                        ) : (
                          <div className="flex flex-wrap items-center gap-x-1.5">
                            <span style={{ color: "var(--ink-3)" }}>{t("pending.originalToken")}:</span>
                            <span
                              className="truncate"
                              style={{ color: "var(--ink-2)" }}
                              title={entry.original_target_token}
                            >
                              {formatSoftPathToken(
                                entry.original_target_token,
                                t("pending.userFolderToken"),
                                t("pending.steamLibraryToken"),
                              )}
                            </span>
                          </div>
                        )}
                      </div>
                    </div>

                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        className="rc-btn rc-btn-sm"
                        disabled={busy}
                        onClick={() => {
                          if (isEditing) {
                            setEditingId(null);
                            setRemapDraft("");
                          } else {
                            setEditingId(entry.id);
                            setRemapDraft(entry.remapped_target ?? entry.resolved_target ?? "");
                          }
                        }}
                      >
                        <FolderEdit size={13} aria-hidden="true" />
                        {t("pending.remapBtn")}
                      </button>
                      <button
                        type="button"
                        className="rc-btn rc-btn-primary rc-btn-sm"
                        disabled={!entry.ready || busy}
                        title={
                          !entry.ready
                            ? t("pending.waitingApplyHint", {
                                defaultValue:
                                  "Install the app and click Check Again, or choose a folder first.",
                              })
                            : undefined
                        }
                        onClick={() => void handleApply([entry.id], `apply:${entry.id}`)}
                      >
                        {busyAction === `apply:${entry.id}` && (
                          <Loader2 size={13} aria-hidden="true" className="animate-spin" />
                        )}
                        {t("pending.applySingle")}
                      </button>
                    </div>
                  </div>

                  {isEditing && (
                    <div
                      className="flex flex-wrap items-center gap-2 rounded-[7px] border p-2.5"
                      style={{ backgroundColor: "var(--bg-raised)", borderColor: "var(--line-1)" }}
                    >
                      <input
                        ref={remapInputRef}
                        type="text"
                        value={remapDraft}
                        disabled={busy}
                        onChange={(event) => setRemapDraft(event.target.value)}
                        onKeyDown={(event) => {
                          if (event.key === "Enter") {
                            event.preventDefault();
                            if (remapDraft.trim() && !busy) {
                              void handleSaveRemap(entry.id);
                            }
                          } else if (event.key === "Escape") {
                            event.preventDefault();
                            setEditingId(null);
                            setRemapDraft("");
                          }
                        }}
                        placeholder={t("pending.remapPlaceholder")}
                        aria-label={t("pending.remapPlaceholder")}
                        className="rc-input font-mono-code flex-1"
                      />
                      <button
                        type="button"
                        className="rc-btn h-8 px-2.5"
                        disabled={busy}
                        onClick={() => void handleBrowseRemap()}
                      >
                        <FolderOpen size={13} aria-hidden="true" />
                        {t("app.browse")}
                      </button>
                      <button
                        type="button"
                        className="rc-btn rc-btn-primary h-8 px-3"
                        disabled={!remapDraft.trim() || busy}
                        onClick={() => void handleSaveRemap(entry.id)}
                      >
                        {t("pending.remapSave")}
                      </button>
                    </div>
                  )}
                </article>
              );
            })}
          </div>
        )}
      </div>
    </main>
  );
}
