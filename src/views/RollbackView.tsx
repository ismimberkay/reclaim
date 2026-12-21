import { useEffect, useId, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  ChevronRight,
  Info,
  Loader2,
  RotateCcw,
  Shield,
  ShieldAlert,
} from "lucide-react";
import type {
  IpcError,
  RollbackModuleRecord,
  RollbackOperation,
  RollbackSession,
  UndoReport,
} from "../types/reclaim";
import {
  describeRollbackOperation,
  doesRollbackModuleRequireAdmin,
  formatDateTime,
  isAdminRollbackOp,
  parseIpcError,
} from "../lib/format";
import { listRollbacks, undoRollback } from "../lib/tauri";
import { MiddleEllipsisPath } from "../components/MiddleEllipsisPath";
import { Modal } from "../components/Modal";

export { isAdminRollbackOp };

export interface RollbackViewProps {
  onCountsChanged: () => void;
  onBusyChange?: (busy: boolean) => void;
}

interface PendingConfirmState {
  sessionId: string;
  mode: "module" | "phase";
  module?: RollbackModuleRecord;
  phase?: number;
  modules: RollbackModuleRecord[];
}

interface OperationSummaryCounts {
  restored: number;
  removed: number;
  settings: number;
  services: number;
}

function countRollbackOperations(ops: readonly RollbackOperation[]): OperationSummaryCounts {
  let restored = 0;
  let removed = 0;
  let settings = 0;
  let services = 0;
  for (const op of ops) {
    switch (op.kind) {
      case "restore_overwritten_file":
        restored += 1;
        break;
      case "delete_created_file":
      case "delete_created_dir":
        removed += 1;
        break;
      case "restore_registry_value":
      case "delete_created_registry_key":
      case "revert_dns_config":
      case "revert_wifi_profile":
        settings += 1;
        break;
      case "delete_created_service":
      case "delete_created_scheduled_task":
        services += 1;
        break;
    }
  }
  return { restored, removed, settings, services };
}

export function RollbackView({ onCountsChanged, onBusyChange }: RollbackViewProps) {
  const { t, i18n } = useTranslation();
  const skipAdminId = useId();
  const mountedRef = useRef(true);
  const loadReqIdRef = useRef(0);
  const undoingRef = useRef(false);
  const onBusyChangeRef = useRef(onBusyChange);
  onBusyChangeRef.current = onBusyChange;

  const [sessions, setSessions] = useState<RollbackSession[]>([]);
  const [selectedSessionId, setSelectedSessionId] = useState<string | null>(null);
  const [expandedModules, setExpandedModules] = useState<Set<string>>(() => new Set());
  const [sessionDetailsOpen, setSessionDetailsOpen] = useState(false);
  const [confirmDetailsOpen, setConfirmDetailsOpen] = useState(false);
  const [undoDetailsOpen, setUndoDetailsOpen] = useState(false);
  const [skipAdmin, setSkipAdmin] = useState(false);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [confirmState, setConfirmState] = useState<PendingConfirmState | null>(null);
  const [modalError, setModalError] = useState<IpcError | null>(null);
  const [undoReport, setUndoReport] = useState<UndoReport | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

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

  const summarizeOperations = (ops: readonly RollbackOperation[]): string => {
    const counts = countRollbackOperations(ops);
    const parts: string[] = [];
    if (counts.restored > 0 && counts.removed > 0) {
      parts.push(
        t("rollback.summaryFilesBoth", {
          restored: counts.restored,
          removed: counts.removed,
        }),
      );
    } else if (counts.restored > 0) {
      parts.push(t("rollback.summaryRestoredFiles", { count: counts.restored }));
    } else if (counts.removed > 0) {
      parts.push(t("rollback.summaryRemovedFiles", { count: counts.removed }));
    }
    if (counts.settings > 0) {
      parts.push(t("rollback.summarySettings", { count: counts.settings }));
    }
    if (counts.services > 0) {
      parts.push(t("rollback.summaryServices", { count: counts.services }));
    }
    if (parts.length === 0) {
      return t("rollback.summaryNone");
    }
    return parts.join(" · ");
  };

  const load = async () => {
    const reqId = ++loadReqIdRef.current;
    setLoading(true);
    setErrorMessage(null);
    try {
      const list = await listRollbacks();
      if (!mountedRef.current || reqId !== loadReqIdRef.current) {
        return;
      }
      setSessions(list);
      setSelectedSessionId((prev) =>
        prev && list.some((s) => s.session_id === prev) ? prev : (list[0]?.session_id ?? null),
      );
    } catch (err) {
      if (mountedRef.current && reqId === loadReqIdRef.current) {
        setErrorMessage(parseIpcError(err).message);
      }
    } finally {
      if (mountedRef.current && reqId === loadReqIdRef.current) {
        setLoading(false);
      }
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const activeSession = useMemo(
    () => sessions.find((s) => s.session_id === selectedSessionId) ?? null,
    [sessions, selectedSessionId],
  );

  const modulesByPhase = useMemo(() => {
    if (!activeSession) {
      return [];
    }
    const grouped = new Map<number, RollbackModuleRecord[]>();
    for (const mod of activeSession.modules) {
      const list = grouped.get(mod.phase) ?? [];
      list.push(mod);
      grouped.set(mod.phase, list);
    }
    return Array.from(grouped.entries()).sort((a, b) => a[0] - b[0]);
  }, [activeSession]);

  const toggleExpand = (moduleId: string) => {
    setExpandedModules((prev) => {
      const next = new Set(prev);
      if (next.has(moduleId)) {
        next.delete(moduleId);
      } else {
        next.add(moduleId);
      }
      return next;
    });
  };

  const openConfirmModal = (next: PendingConfirmState) => {
    setModalError(null);
    setConfirmDetailsOpen(false);
    setConfirmState(next);
  };

  const closeConfirmModal = () => {
    if (!busy) {
      setModalError(null);
      setConfirmDetailsOpen(false);
      setConfirmState(null);
    }
  };

  const handleConfirmUndo = async () => {
    if (busy || undoingRef.current || !confirmState || executableOperations.length === 0) {
      return;
    }
    undoingRef.current = true;
    setBusy(true);
    setModalError(null);
    setErrorMessage(null);
    setUndoReport(null);
    try {
      const report = await undoRollback({
        sessionId: confirmState.sessionId,
        moduleId: confirmState.mode === "module" ? confirmState.module?.module_id ?? null : null,
        phase: confirmState.mode === "phase" ? confirmState.phase ?? null : null,
        skipAdmin,
      });
      if (!mountedRef.current) {
        return;
      }
      setConfirmState(null);
      setConfirmDetailsOpen(false);
      setModalError(null);
      setUndoDetailsOpen(false);
      setUndoReport(report);
      await load();
      if (mountedRef.current) {
        onCountsChanged();
      }
    } catch (err) {
      if (mountedRef.current) {
        setModalError(parseIpcError(err));
      }
    } finally {
      undoingRef.current = false;
      if (mountedRef.current) {
        setBusy(false);
      }
    }
  };

  const { executableOperations, executableRawOps, skippedAdminOperations } = useMemo(() => {
    if (!confirmState) {
      return {
        executableOperations: [],
        executableRawOps: [] as RollbackOperation[],
        skippedAdminOperations: [],
      };
    }
    const executable: Array<{
      moduleName: string;
      requiresAdmin: boolean;
      kind: ReturnType<typeof describeRollbackOperation>["kind"];
      target: string;
    }> = [];
    const executableRaw: RollbackOperation[] = [];
    const skipped: Array<{
      moduleName: string;
      requiresAdmin: boolean;
      kind: ReturnType<typeof describeRollbackOperation>["kind"];
      target: string;
    }> = [];
    for (const mod of confirmState.modules) {
      const modNeedsAdmin = doesRollbackModuleRequireAdmin(mod);
      const isSkipped = skipAdmin && modNeedsAdmin;
      const targetList = isSkipped ? skipped : executable;
      for (const op of mod.operations) {
        const opNeedsAdmin = isAdminRollbackOp(op);
        if (!isSkipped) {
          executableRaw.push(op);
        }
        targetList.push({
          moduleName: mod.module_name,
          requiresAdmin: opNeedsAdmin,
          ...describeRollbackOperation(op),
        });
      }
    }
    return {
      executableOperations: executable,
      executableRawOps: executableRaw,
      skippedAdminOperations: skipped,
    };
  }, [confirmState, skipAdmin]);

  const confirmNeedsUac = Boolean(
    !skipAdmin && confirmState?.modules.some((mod) => doesRollbackModuleRequireAdmin(mod)),
  );

  return (
    <main id="main-content" className="flex flex-1 flex-col overflow-hidden p-4">
      <div className="mx-auto flex h-full w-full max-w-[1120px] flex-col gap-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h1
              tabIndex={-1}
              className="text-[17px] font-semibold outline-none"
              style={{ color: "var(--ink-1)" }}
            >
              {t("rollback.title")}
            </h1>
            <p className="mt-0.5 text-[12.5px]" style={{ color: "var(--ink-2)" }}>
              {t("rollback.subtitle")}
            </p>
          </div>
          <label
            htmlFor={skipAdminId}
            className="flex cursor-pointer items-center gap-2 text-[12.5px]"
            style={{ color: "var(--ink-2)" }}
          >
            <input
              id={skipAdminId}
              type="checkbox"
              checked={skipAdmin}
              onChange={(event) => setSkipAdmin(event.target.checked)}
              className="h-4 w-4 accent-[var(--acc-bg)]"
            />
            <span>{t("rollback.skipAdminLabel")}</span>
          </label>
        </div>

        <div
          className="flex items-center gap-2 rounded-[8px] border px-3 py-2 text-[12px]"
          style={{ backgroundColor: "var(--bg-raised)", borderColor: "var(--line-1)", color: "var(--ink-2)" }}
        >
          <Info size={14} aria-hidden="true" className="shrink-0" style={{ color: "var(--acc-fg)" }} />
          <span>{t("rollback.phase2Note")}</span>
        </div>

        {undoReport && (
          <div
            role={undoReport.errors.length > 0 ? "alert" : "status"}
            aria-live="polite"
            className="max-h-[220px] shrink-0 space-y-2 overflow-y-auto rounded-[8px] border px-3 py-2.5 text-[12.5px]"
            style={
              undoReport.errors.length > 0
                ? { backgroundColor: "var(--err-soft)", borderColor: "var(--err-border)", color: "var(--ink-1)" }
                : undoReport.pending_system_ops.length > 0
                  ? { backgroundColor: "var(--warn-soft)", borderColor: "var(--warn-border)", color: "var(--ink-1)" }
                  : { backgroundColor: "var(--ok-soft)", borderColor: "var(--ok-border)", color: "var(--ok-fg)" }
            }
          >
            <div className="font-medium">
              {undoReport.errors.length > 0 || undoReport.pending_system_ops.length > 0
                ? t("rollback.undoPartial", { count: undoReport.undone_modules.length })
                : t("rollback.undoSuccess", { count: undoReport.undone_modules.length })}
            </div>
            {undoReport.errors.length > 0 && (
              <div className="space-y-1">
                <div className="text-[12px] font-semibold" style={{ color: "var(--err-fg)" }}>
                  {t("rollback.undoErrorsHeading", { count: undoReport.errors.length })}
                </div>
                <ul className="space-y-1 text-[12px]">
                  {undoReport.errors.map((err, idx) => (
                    <li key={idx} className="font-mono-code">
                      {err}
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {undoReport.pending_system_ops.length > 0 && (
              <div className="space-y-1.5">
                <div className="text-[12px] font-semibold" style={{ color: "var(--warn-fg)" }}>
                  {t("rollback.undoPendingOpsHeading", { count: undoReport.pending_system_ops.length })}
                </div>
                <div className="text-[12px]" style={{ color: "var(--ink-2)" }}>
                  {summarizeOperations(undoReport.pending_system_ops)}
                </div>
                <button
                  type="button"
                  aria-expanded={undoDetailsOpen}
                  className="rc-btn rc-btn-ghost rc-btn-xs"
                  onClick={() => setUndoDetailsOpen((prev) => !prev)}
                >
                  <ChevronRight
                    size={13}
                    aria-hidden="true"
                    className={`transition-transform duration-150 ${undoDetailsOpen ? "rotate-90" : ""}`}
                  />
                  {undoDetailsOpen
                    ? t("rollback.hideTechnicalDetails")
                    : t("rollback.showTechnicalDetails")}
                </button>
                {undoDetailsOpen && (
                  <ul className="space-y-1 text-[12px]">
                    {undoReport.pending_system_ops.map((op, idx) => {
                      const desc = describeRollbackOperation(op);
                      return (
                        <li key={idx} className="flex items-center gap-2">
                          <span className="rc-badge rc-badge-neutral font-mono-code text-[12px]">
                            {t(`rollbackOps.${desc.kind}`)}
                          </span>
                          <span className="font-mono-code break-all">{desc.target}</span>
                        </li>
                      );
                    })}
                  </ul>
                )}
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
          <div
            role="status"
            aria-label={t("app.loading")}
            className="grid min-h-0 flex-1 grid-cols-1 gap-3 md:grid-cols-[260px_1fr]"
          >
            <div className="rc-panel space-y-2 p-3">
              <div className="rc-skeleton h-5 w-32" />
              <div className="rc-skeleton h-16 w-full" />
              <div className="rc-skeleton h-16 w-full" />
            </div>
            <div className="space-y-3">
              <div className="rc-panel space-y-2 p-3.5">
                <div className="rc-skeleton h-5 w-48" />
                <div className="rc-skeleton h-4 w-72" />
              </div>
              <div className="rc-panel space-y-2.5 p-3.5">
                <div className="rc-skeleton h-5 w-56" />
                <div className="rc-skeleton h-12 w-full" />
                <div className="rc-skeleton h-12 w-full" />
              </div>
            </div>
          </div>
        ) : sessions.length === 0 ? (
          <section className="rc-panel flex items-center gap-3 p-6">
            <RotateCcw size={20} aria-hidden="true" style={{ color: "var(--ink-3)" }} />
            <div>
              <h2 className="text-[14px] font-semibold" style={{ color: "var(--ink-1)" }}>
                {t("rollback.emptyTitle")}
              </h2>
              <p className="text-[12.5px]" style={{ color: "var(--ink-2)" }}>
                {t("rollback.emptyBody")}
              </p>
            </div>
          </section>
        ) : (
          <div className="grid min-h-0 flex-1 grid-cols-1 gap-3 md:grid-cols-[260px_1fr]">
            <aside className="rc-panel flex min-h-0 flex-col overflow-hidden" aria-label={t("rollback.sessionsLabel")}>
              <div
                className="border-b px-3 py-2 text-[12px] font-semibold"
                style={{ borderColor: "var(--line-1)", color: "var(--ink-2)" }}
              >
                {t("rollback.sessionsLabel")} ({sessions.length})
              </div>
              <div className="rc-scroll flex-1 space-y-1 p-2">
                {sessions.map((session) => {
                  const selected = session.session_id === selectedSessionId;
                  const activeCount = session.modules.filter((m) => !m.undone).length;
                  const sessionOps = session.modules.flatMap((m) => m.operations);
                  return (
                    <button
                      key={session.session_id}
                      type="button"
                      aria-current={selected ? "true" : undefined}
                      onClick={() => {
                        setSelectedSessionId(session.session_id);
                        setSessionDetailsOpen(false);
                        setExpandedModules(new Set());
                      }}
                      className={
                        selected
                          ? "flex w-full cursor-pointer flex-col items-start gap-1 rounded-[7px] border border-[var(--acc-border)] bg-[var(--acc-soft)] px-2.5 py-2 text-left transition-colors"
                          : "flex w-full cursor-pointer flex-col items-start gap-1 rounded-[7px] border border-transparent bg-transparent px-2.5 py-2 text-left transition-colors hover:bg-[var(--bg-hover)]"
                      }
                    >
                      <span
                        className="text-[12.5px] font-semibold"
                        style={{ color: selected ? "var(--acc-fg)" : "var(--ink-1)" }}
                      >
                        {formatDateTime(session.created_at, i18n.language)}
                      </span>
                      <span className="tabular text-[12px]" style={{ color: "var(--ink-2)" }}>
                        {t("rollback.sessionAppliedCount", {
                          active: activeCount,
                          total: session.modules.length,
                        })}
                      </span>
                      <span className="line-clamp-2 text-[11.5px]" style={{ color: "var(--ink-3)" }}>
                        {summarizeOperations(sessionOps)}
                      </span>
                    </button>
                  );
                })}
              </div>
            </aside>

            <section className="rc-scroll space-y-3 pe-1">
              {activeSession && (() => {
                const activeSessionOps = activeSession.modules.flatMap((m) => m.operations);
                return (
                  <div className="rc-panel space-y-2 px-3.5 py-3">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0 space-y-0.5">
                        <div className="text-[13px] font-semibold" style={{ color: "var(--ink-1)" }}>
                          {t("rollback.sessionHeading", {
                            date: formatDateTime(activeSession.created_at, i18n.language),
                          })}
                        </div>
                        <p className="text-[12px]" style={{ color: "var(--ink-2)" }}>
                          {summarizeOperations(activeSessionOps)}
                        </p>
                      </div>
                      <button
                        type="button"
                        aria-expanded={sessionDetailsOpen}
                        className="rc-btn rc-btn-ghost rc-btn-xs shrink-0"
                        onClick={() => setSessionDetailsOpen((prev) => !prev)}
                      >
                        <ChevronRight
                          size={13}
                          aria-hidden="true"
                          className={`transition-transform duration-150 ${sessionDetailsOpen ? "rotate-90" : ""}`}
                        />
                        {sessionDetailsOpen
                          ? t("rollback.hideTechnicalDetails")
                          : t("rollback.showTechnicalDetails")}
                      </button>
                    </div>
                    {sessionDetailsOpen && (
                      <dl
                        className="space-y-1.5 rounded-[7px] border p-2.5 text-[12px]"
                        style={{ backgroundColor: "var(--bg-input)", borderColor: "var(--line-1)" }}
                      >
                        <div className="flex flex-wrap items-center gap-2">
                          <dt style={{ color: "var(--ink-3)" }}>{t("rollback.sessionIdLabel")}:</dt>
                          <dd className="font-mono-code font-medium" style={{ color: "var(--ink-1)" }}>
                            {activeSession.session_id}
                          </dd>
                        </div>
                        <div className="flex flex-wrap items-center gap-2">
                          <dt style={{ color: "var(--ink-3)" }}>{t("rollback.backupFolderLabel")}:</dt>
                          <dd className="min-w-0">
                            <MiddleEllipsisPath path={activeSession.backup_dir} maxChars={62} />
                          </dd>
                        </div>
                      </dl>
                    )}
                  </div>
                );
              })()}

              {modulesByPhase.map(([phase, mods]) => {
                const activeInPhase = mods.filter((m) => !m.undone && m.phase !== 2);
                const executableInPhase = activeInPhase.filter(
                  (m) => m.operations.length > 0 && !(skipAdmin && doesRollbackModuleRequireAdmin(m)),
                );
                const phaseBlockedBySkipAdmin =
                  skipAdmin &&
                  executableInPhase.length === 0 &&
                  activeInPhase.some(
                    (m) => doesRollbackModuleRequireAdmin(m) && m.operations.length > 0,
                  );
                const phaseName = t(`phases.${phase}`);
                return (
                  <div key={phase} className="rc-panel overflow-hidden">
                    <div
                      className="flex flex-wrap items-center justify-between gap-2 border-b px-3.5 py-2.5"
                      style={{ backgroundColor: "var(--bg-raised)", borderColor: "var(--line-1)" }}
                    >
                      <h2 className="text-[13px] font-semibold" style={{ color: "var(--ink-1)" }}>
                        {phaseName}
                      </h2>
                      {phase !== 2 && activeSession && (
                        <button
                          type="button"
                          className="rc-btn rc-btn-sm"
                          disabled={executableInPhase.length === 0 || busy}
                          title={
                            phaseBlockedBySkipAdmin
                              ? t("rollback.disabledSkipAdminHint", {
                                  defaultValue:
                                    "Uncheck \"Skip items that require Admin permission\" above to undo Admin items.",
                                })
                              : undefined
                          }
                          onClick={() =>
                            openConfirmModal({
                              sessionId: activeSession.session_id,
                              mode: "phase",
                              phase,
                              modules: activeInPhase,
                            })
                          }
                        >
                          <RotateCcw size={12} aria-hidden="true" />
                          {t("rollback.undoPhaseBtn", { phaseName })}
                        </button>
                      )}
                    </div>

                    <div className="divide-y" style={{ borderColor: "var(--line-1)" }}>
                      {mods.map((mod) => {
                        const isExpanded = expandedModules.has(mod.module_id);
                        const modNeedsAdmin = doesRollbackModuleRequireAdmin(mod);
                        const moduleHasExecutableOps =
                          mod.operations.length > 0 && !(skipAdmin && modNeedsAdmin);
                        const moduleBlockedBySkipAdmin =
                          !mod.undone && skipAdmin && modNeedsAdmin && mod.operations.length > 0;
                        return (
                          <div key={mod.module_id} className="space-y-2 p-3" style={{ borderColor: "var(--line-1)" }}>
                            <div className="flex flex-wrap items-start justify-between gap-2">
                              <div className="min-w-0 flex-1 space-y-1">
                                <div className="flex flex-wrap items-center gap-2">
                                  <span className="font-semibold" style={{ color: "var(--ink-1)" }}>
                                    {mod.module_name}
                                  </span>
                                  <span className={mod.undone ? "rc-badge rc-badge-neutral" : "rc-badge rc-badge-ok"}>
                                    {mod.undone ? t("rollback.undoneBadge") : t("rollback.activeBadge")}
                                  </span>
                                  {modNeedsAdmin && (
                                    <span
                                      className="rc-badge rc-badge-warn"
                                      title={t("common.adminBadgeTooltip")}
                                    >
                                      <Shield size={11} aria-hidden="true" />
                                      {t("common.adminBadge")}
                                    </span>
                                  )}
                                </div>
                                <p className="text-[12px]" style={{ color: "var(--ink-2)" }}>
                                  {summarizeOperations(mod.operations)}
                                </p>
                                {mod.operations.length > 0 && (
                                  <button
                                    type="button"
                                    aria-expanded={isExpanded}
                                    onClick={() => toggleExpand(mod.module_id)}
                                    className="rc-btn rc-btn-ghost rc-btn-xs -ms-1.5"
                                  >
                                    <ChevronRight
                                      size={13}
                                      aria-hidden="true"
                                      className={`transition-transform duration-150 ${isExpanded ? "rotate-90" : ""}`}
                                    />
                                    {isExpanded
                                      ? t("rollback.hideTechnicalDetails")
                                      : t("rollback.showTechnicalDetails")}
                                  </button>
                                )}
                              </div>

                              {activeSession && mod.phase !== 2 && (
                                <button
                                  type="button"
                                  className="rc-btn rc-btn-sm shrink-0"
                                  disabled={mod.undone || !moduleHasExecutableOps || busy}
                                  title={
                                    moduleBlockedBySkipAdmin
                                      ? t("rollback.disabledSkipAdminHint", {
                                          defaultValue:
                                            "Uncheck \"Skip items that require Admin permission\" above to undo Admin items.",
                                        })
                                      : undefined
                                  }
                                  onClick={() =>
                                    openConfirmModal({
                                      sessionId: activeSession.session_id,
                                      mode: "module",
                                      module: mod,
                                      modules: [mod],
                                    })
                                  }
                                >
                                  <RotateCcw size={12} aria-hidden="true" />
                                  {t("rollback.undoModuleBtn")}
                                </button>
                              )}
                            </div>

                            {isExpanded && (
                              <div
                                className="space-y-1.5 rounded-[7px] border p-2.5 text-[12px]"
                                style={{ backgroundColor: "var(--bg-input)", borderColor: "var(--line-1)" }}
                              >
                                <div className="tabular text-[11.5px] font-medium" style={{ color: "var(--ink-3)" }}>
                                  {t("rollback.operationsCount", { count: mod.operations.length })}
                                </div>
                                <ul className="space-y-1">
                                  {mod.operations.map((op, idx) => {
                                    const desc = describeRollbackOperation(op);
                                    return (
                                      <li key={idx} className="flex min-w-0 items-center gap-2">
                                        <span className="rc-badge rc-badge-neutral font-mono-code shrink-0 text-[12px]">
                                          {t(`rollbackOps.${desc.kind}`)}
                                        </span>
                                        <div className="min-w-0 flex-1">
                                          <MiddleEllipsisPath path={desc.target} maxChars={68} />
                                        </div>
                                      </li>
                                    );
                                  })}
                                </ul>
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </div>
                );
              })}
            </section>
          </div>
        )}
      </div>

      <Modal
        open={Boolean(confirmState)}
        title={t("rollback.confirmTitle")}
        preventEscape={busy}
        subtitle={
          confirmState?.mode === "module" && confirmState.module
            ? t("rollback.confirmModuleScope", { name: confirmState.module.module_name })
            : confirmState?.mode === "phase" && confirmState.phase !== undefined
              ? t("rollback.confirmPhaseScope", {
                  phaseName: t(`phases.${confirmState.phase}`),
                })
              : undefined
        }
        onClose={closeConfirmModal}
        widthClass="max-w-[600px]"
        footer={
          <>
            <button
              type="button"
              className="rc-btn"
              disabled={busy}
              onClick={closeConfirmModal}
            >
              {t("app.cancel")}
            </button>
            <button
              type="button"
              className="rc-btn rc-btn-primary"
              disabled={busy || executableOperations.length === 0}
              onClick={() => void handleConfirmUndo()}
            >
              {busy ? (
                <Loader2 size={14} aria-hidden="true" className="animate-spin" />
              ) : (
                <RotateCcw size={14} aria-hidden="true" />
              )}
              {t("rollback.confirmExecute")}
            </button>
          </>
        }
      >
        <div className="space-y-3">
          {modalError && (
            <div
              role="alert"
              className="space-y-2 rounded-[8px] border p-3 text-[12px]"
              style={{ backgroundColor: "var(--err-soft)", borderColor: "var(--err-border)", color: "var(--err-fg)" }}
            >
              <div className="font-medium">{modalError.message}</div>
              {modalError.admin_items && modalError.admin_items.length > 0 && (
                <div className="space-y-1">
                  <div className="font-semibold">{t("rollback.adminItemsRequired")}</div>
                  <div className="flex flex-wrap gap-1.5">
                    {modalError.admin_items.map((item, idx) => (
                      <span key={`${item}-${idx}`} className="rc-badge rc-badge-err">
                        {item}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {confirmNeedsUac && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-[8px] border p-3 text-[12px]"
              style={{ backgroundColor: "var(--warn-soft)", borderColor: "var(--warn-border)" }}
            >
              <ShieldAlert
                size={16}
                aria-hidden="true"
                className="mt-0.5 shrink-0"
                style={{ color: "var(--warn-fg)" }}
              />
              <span style={{ color: "var(--ink-1)" }}>
                {t("rollback.confirmUacWarning")}
              </span>
            </div>
          )}

          {skippedAdminOperations.length > 0 && (
            <div
              className="flex items-start gap-2 rounded-[8px] border p-3 text-[12px]"
              style={{ backgroundColor: "var(--bg-raised)", borderColor: "var(--line-1)" }}
            >
              <Info
                size={15}
                aria-hidden="true"
                className="mt-0.5 shrink-0"
                style={{ color: "var(--acc-fg)" }}
              />
              <span style={{ color: "var(--ink-2)" }}>
                {t("rollback.confirmSkipAdminNotice", { count: skippedAdminOperations.length })}
              </span>
            </div>
          )}

          {executableOperations.length === 0 ? (
            <div
              className="rounded-[8px] border p-3 text-[12px]"
              style={{ backgroundColor: "var(--bg-input)", borderColor: "var(--line-1)", color: "var(--ink-3)" }}
            >
              {t("rollback.confirmNoExecutableOps")}
            </div>
          ) : (
            <div className="rc-raised space-y-1 p-3">
              <div className="text-[12px] font-semibold" style={{ color: "var(--ink-2)" }}>
                {t("rollback.confirmSummaryHeading")}
              </div>
              <p className="text-[12.5px]" style={{ color: "var(--ink-1)" }}>
                {summarizeOperations(executableRawOps)}
              </p>
            </div>
          )}

          {(executableOperations.length > 0 || skippedAdminOperations.length > 0) && (
            <div className="space-y-2.5">
              <button
                type="button"
                aria-expanded={confirmDetailsOpen}
                className="rc-btn rc-btn-ghost rc-btn-xs -ms-1.5"
                onClick={() => setConfirmDetailsOpen((prev) => !prev)}
              >
                <ChevronRight
                  size={13}
                  aria-hidden="true"
                  className={`transition-transform duration-150 ${confirmDetailsOpen ? "rotate-90" : ""}`}
                />
                {confirmDetailsOpen
                  ? t("rollback.hideTechnicalDetails")
                  : t("rollback.showTechnicalDetails")}
              </button>

              {confirmDetailsOpen && (
                <div className="space-y-3">
                  {executableOperations.length > 0 && (
                    <div>
                      <div className="mb-1.5 text-[12px] font-semibold" style={{ color: "var(--ink-2)" }}>
                        {t("rollback.confirmOpsHeading", { count: executableOperations.length })}
                      </div>
                      <ul
                        className="max-h-[220px] space-y-1.5 overflow-y-auto rounded-[8px] border p-2.5"
                        style={{ backgroundColor: "var(--bg-input)", borderColor: "var(--line-1)" }}
                      >
                        {executableOperations.map((item, idx) => (
                          <li key={idx} className="flex items-center gap-2 text-[12px]">
                            <span className="rc-badge rc-badge-neutral font-mono-code text-[12px]">
                              {t(`rollbackOps.${item.kind}`)}
                            </span>
                            <span className="font-mono-code break-all" style={{ color: "var(--ink-1)" }}>
                              {item.target}
                            </span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {skippedAdminOperations.length > 0 && (
                    <div>
                      <div className="mb-1.5 text-[12px] font-semibold" style={{ color: "var(--ink-3)" }}>
                        {t("rollback.confirmSkippedOpsHeading", { count: skippedAdminOperations.length })}
                      </div>
                      <ul
                        className="max-h-[140px] space-y-1.5 overflow-y-auto rounded-[8px] border p-2.5"
                        style={{ backgroundColor: "var(--bg-input)", borderColor: "var(--line-1)" }}
                      >
                        {skippedAdminOperations.map((item, idx) => (
                          <li key={idx} className="flex items-center gap-2 text-[12px]">
                            <span className="rc-badge rc-badge-warn font-mono-code text-[12px]">
                              {t("rollback.skippedOpBadge")}
                            </span>
                            <span className="rc-badge rc-badge-neutral font-mono-code text-[12px]">
                              {t(`rollbackOps.${item.kind}`)}
                            </span>
                            <span className="font-mono-code break-all" style={{ color: "var(--ink-2)" }}>
                              {item.target}
                            </span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      </Modal>
    </main>
  );
}
