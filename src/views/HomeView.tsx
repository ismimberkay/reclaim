import { useState } from "react";
import { useTranslation } from "react-i18next";
import {
  Archive,
  BookOpen,
  Clock,
  Cpu,
  Download,
  HardDrive,
  Lock,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Unlock,
  X,
} from "lucide-react";
import type { AppRoute, HardwareDriverEntry, SystemSummary } from "../types/reclaim";
import { formatBytes, formatDateTime, parseIpcError } from "../lib/format";
import { scanEnvironment } from "../lib/tauri";
import { MiddleEllipsisPath } from "../components/MiddleEllipsisPath";
import { HardwareReportDrawer } from "../components/HardwareReportDrawer";

function mapLicenseStatusKey(status: string): "licensed" | "unlicensed" | "grace" | "unknown" {
  const normalized = status.trim().toLowerCase();
  if (
    /\bunlicensed\b|\binactive\b|\bdeactivated\b|\bunactivated\b|\bnot\s+activated\b|\bnot\s+licensed\b|invalid|error/.test(
      normalized,
    )
  ) {
    return "unlicensed";
  }
  if (/grace|notification|expir|oob/.test(normalized)) {
    return "grace";
  }
  if (/\blicensed\b|\bactivated\b|\bactive\b/.test(normalized)) {
    return "licensed";
  }
  return "unknown";
}

function licenseStatusColor(statusKey: "licensed" | "unlicensed" | "grace" | "unknown"): string {
  if (statusKey === "unlicensed") {
    return "var(--err-fg)";
  }
  if (statusKey === "licensed") {
    return "var(--ok-fg)";
  }
  if (statusKey === "grace") {
    return "var(--warn-fg)";
  }
  return "var(--ink-1)";
}

const GUIDE_BANNER_STORAGE_KEY = "reclaim.guideBannerDismissed";

function readGuideBannerDismissed(): boolean {
  try {
    return window.localStorage.getItem(GUIDE_BANNER_STORAGE_KEY) === "1";
  } catch {
    return false;
  }
}

export interface HomeViewProps {
  summary: SystemSummary | null;
  loading: boolean;
  error: string | null;
  onRetry: () => void;
  onRefresh?: () => void;
  onOpenTutorial?: () => void;
  onNavigate: (route: AppRoute, backupDir?: string) => void;
}

export function HomeView({
  summary,
  loading,
  error,
  onRetry,
  onRefresh,
  onOpenTutorial,
  onNavigate,
}: HomeViewProps) {
  const { t, i18n } = useTranslation();
  const [guideBannerDismissed, setGuideBannerDismissed] = useState<boolean>(() =>
    readGuideBannerDismissed(),
  );
  const [hwDrawerOpen, setHwDrawerOpen] = useState(false);
  const [scannedDrivers, setScannedDrivers] = useState<HardwareDriverEntry[] | null>(null);
  const [scanningDrivers, setScanningDrivers] = useState(false);
  const [driverScanError, setDriverScanError] = useState<string | null>(null);

  const safeDrives =
    summary?.drives.filter(
      (drive) =>
        !drive.is_system_drive &&
        !drive.same_physical_disk_as_system &&
        drive.physical_disk_number != null,
    ) ?? [];

  const handleScanDrivers = async () => {
    setScanningDrivers(true);
    setDriverScanError(null);
    try {
      const result = await scanEnvironment({
        extraEnvRoots: [],
        customFolders: [],
        steamScreenshotCapMb: 50,
      });
      setScannedDrivers(result.hardware.drivers);
    } catch (err) {
      setDriverScanError(parseIpcError(err).message);
    } finally {
      setScanningDrivers(false);
    }
  };

  const handleDismissGuideBanner = () => {
    setGuideBannerDismissed(true);
    try {
      window.localStorage.setItem(GUIDE_BANNER_STORAGE_KEY, "1");
    } catch {
      return;
    }
  };

  const licenseKey = summary ? mapLicenseStatusKey(summary.license.status) : "unknown";

  return (
    <main id="main-content" className="rc-scroll flex-1 p-4">
      <div className="mx-auto flex max-w-[1120px] flex-col gap-3.5">
        <header className="space-y-0.5">
          <h1
            tabIndex={-1}
            className="text-[20px] font-semibold tracking-tight outline-none"
            style={{ color: "var(--ink-1)" }}
          >
            {t("home.title")}
          </h1>
          <p className="text-[13px]" style={{ color: "var(--ink-2)" }}>
            {t("home.subtitle")}
          </p>
        </header>

        {!guideBannerDismissed && (
          <section
            aria-label={t("home.guideBannerRegion")}
            className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border px-3.5 py-2.5"
            style={{
              backgroundColor: "var(--acc-soft)",
              borderColor: "var(--acc-border)",
            }}
          >
            <div className="flex min-w-0 flex-1 items-center gap-3">
              <span
                className="flex h-8 w-8 shrink-0 items-center justify-center rounded-[7px] border"
                style={{
                  backgroundColor: "var(--bg-panel)",
                  borderColor: "var(--acc-border)",
                  color: "var(--acc-fg)",
                }}
              >
                <BookOpen size={16} aria-hidden="true" />
              </span>
              <div className="min-w-0 space-y-0.5">
                <p className="text-[13px] font-semibold" style={{ color: "var(--ink-1)" }}>
                  {t("home.guideBannerTitle")}
                </p>
                <p className="text-[12px] leading-snug" style={{ color: "var(--ink-2)" }}>
                  {t("home.guideBannerDesc")}
                </p>
              </div>
            </div>
            <div className="flex shrink-0 items-center gap-1.5">
              <button
                type="button"
                className="rc-btn rc-btn-sm"
                onClick={() => onOpenTutorial?.()}
              >
                {t("home.guideBannerCta")}
              </button>
              <button
                type="button"
                className="rc-btn rc-btn-ghost h-8 w-8 min-h-8 shrink-0 p-0"
                aria-label={t("home.guideBannerDismiss")}
                title={t("home.guideBannerDismiss")}
                onClick={handleDismissGuideBanner}
              >
                <X size={15} aria-hidden="true" />
              </button>
            </div>
          </section>
        )}

        <section
          aria-label={t("home.telemetryRegion")}
          className="rc-panel flex flex-wrap items-center justify-between gap-3 px-3.5 py-2.5"
        >
          {loading && !summary ? (
            <div
              role="status"
              aria-label={t("app.loading")}
              className="flex w-full flex-wrap items-center justify-between gap-3"
            >
              <div className="flex flex-wrap items-center gap-4">
                <div className="rc-skeleton h-4 w-48" />
                <div className="rc-skeleton h-4 w-28" />
                <div className="rc-skeleton h-4 w-40" />
              </div>
              <div className="rc-skeleton h-8 w-36" />
            </div>
          ) : error && !summary ? (
            <div role="alert" className="flex w-full items-center justify-between gap-3">
              <span className="text-[12.5px]" style={{ color: "var(--err-fg)" }}>
                {error}
              </span>
              <button type="button" className="rc-btn h-8 px-3 text-[12px]" onClick={onRetry}>
                {t("common.retry")}
              </button>
            </div>
          ) : summary ? (
            <>
              <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5 text-[12px]">
                <div>
                  <span style={{ color: "var(--ink-3)" }}>{t("home.telemetryHardware")}: </span>
                  <span className="font-medium" style={{ color: "var(--ink-1)" }}>
                    {summary.hardware_summary.cpu[0] ?? "—"} · {summary.hardware_summary.ram_total_gb}
                    {"\u00A0"}GB
                    {summary.hardware_summary.gpus[0] ? ` · ${summary.hardware_summary.gpus[0]}` : ""}
                  </span>
                </div>
                <div>
                  <span style={{ color: "var(--ink-3)" }}>{t("home.telemetryLicense")}: </span>
                  <span
                    className="font-semibold"
                    style={{ color: licenseStatusColor(licenseKey) }}
                  >
                    {t(`home.licenseStatus.${licenseKey}`)}
                  </span>
                </div>
                <div>
                  <span style={{ color: "var(--ink-3)" }}>{t("home.telemetryDrives")}: </span>
                  {safeDrives.length > 0 ? (
                    <span className="tabular font-semibold" style={{ color: "var(--ok-fg)" }}>
                      {safeDrives
                        .map((drive) => `${drive.drive_letter} (${formatBytes(drive.free_bytes, i18n.language)})`)
                        .join(", ")}
                    </span>
                  ) : (
                    <span className="font-medium" style={{ color: "var(--warn-fg)" }}>
                      {t("home.noSafeDrives")}
                    </span>
                  )}
                </div>
              </div>
              <div className="flex shrink-0 items-center gap-1.5">
                <button
                  type="button"
                  className="rc-btn rc-btn-sm"
                  disabled={loading}
                  onClick={onRefresh ?? onRetry}
                >
                  <RefreshCw size={13} aria-hidden="true" className={loading ? "animate-spin" : undefined} />
                  {t("home.refreshDrives")}
                </button>
                <button
                  type="button"
                  className="rc-btn rc-btn-sm"
                  onClick={() => setHwDrawerOpen(true)}
                >
                  <Cpu size={13} aria-hidden="true" />
                  {t("home.hardwareReportBtn")}
                </button>
              </div>
            </>
          ) : null}
        </section>

        <section className="grid grid-cols-1 gap-3.5 md:grid-cols-2" aria-label={t("home.primaryActionsRegion")}>
          <div className="rc-panel flex flex-col justify-between gap-4 p-4">
            <div className="space-y-1.5">
              <div className="flex items-center gap-2.5">
                <span
                  className="flex h-8 w-8 items-center justify-center rounded-[7px]"
                  style={{ backgroundColor: "var(--acc-soft)", color: "var(--acc-fg)" }}
                >
                  <Archive size={17} aria-hidden="true" />
                </span>
                <h2 className="text-[16px] font-semibold" style={{ color: "var(--ink-1)" }}>
                  {t("home.createBackupTitle")}
                </h2>
              </div>
              <p className="text-[12.5px] leading-relaxed" style={{ color: "var(--ink-2)" }}>
                {t("home.createBackupDesc")}
              </p>
            </div>
            <div>
              <button
                type="button"
                className="rc-btn rc-btn-primary h-9 px-4"
                onClick={() => onNavigate("backup")}
              >
                {t("home.createBackupCta")}
              </button>
            </div>
          </div>

          <div className="rc-panel flex flex-col justify-between gap-4 p-4">
            <div className="space-y-1.5">
              <div className="flex items-center gap-2.5">
                <span
                  className="flex h-8 w-8 items-center justify-center rounded-[7px]"
                  style={{ backgroundColor: "var(--ok-soft)", color: "var(--ok-fg)" }}
                >
                  <Download size={17} aria-hidden="true" />
                </span>
                <h2 className="text-[16px] font-semibold" style={{ color: "var(--ink-1)" }}>
                  {t("home.restoreBackupTitle")}
                </h2>
              </div>
              <p className="text-[12.5px] leading-relaxed" style={{ color: "var(--ink-2)" }}>
                {t("home.restoreBackupDesc")}
              </p>
            </div>
            <div>
              <button
                type="button"
                className="rc-btn h-9 px-4 font-semibold"
                onClick={() => onNavigate("restore")}
              >
                {t("home.restoreBackupCta")}
              </button>
            </div>
          </div>
        </section>

        <section className="grid grid-cols-1 gap-3.5 md:grid-cols-3" aria-label={t("home.utilitiesRegion")}>
          <button
            type="button"
            onClick={() => onNavigate("verify")}
            className="rc-panel rc-row flex flex-col items-start gap-2 p-3.5 text-left"
            style={{ cursor: "pointer" }}
          >
            <div className="flex w-full items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldCheck size={16} aria-hidden="true" style={{ color: "var(--ok-fg)" }} />
                <span className="text-[13.5px] font-semibold" style={{ color: "var(--ink-1)" }}>
                  {t("home.verifyTitle")}
                </span>
              </div>
            </div>
            <p className="text-[12px] leading-relaxed" style={{ color: "var(--ink-2)" }}>
              {t("home.verifyDesc")}
            </p>
          </button>

          <button
            type="button"
            onClick={() => onNavigate("pending")}
            className="rc-panel rc-row flex flex-col items-start gap-2 p-3.5 text-left"
            style={{ cursor: "pointer" }}
          >
            <div className="flex w-full items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Clock size={16} aria-hidden="true" style={{ color: "var(--warn-fg)" }} />
                <span className="text-[13.5px] font-semibold" style={{ color: "var(--ink-1)" }}>
                  {t("home.pendingTitle")}
                </span>
              </div>
              {summary && summary.pending_count > 0 && (
                <span className="rc-badge rc-badge-warn tabular">
                  {t("home.countPending", { count: summary.pending_count })}
                </span>
              )}
            </div>
            <p className="text-[12px] leading-relaxed" style={{ color: "var(--ink-2)" }}>
              {t("home.pendingDesc")}
            </p>
          </button>

          <button
            type="button"
            onClick={() => onNavigate("rollback")}
            className="rc-panel rc-row flex flex-col items-start gap-2 p-3.5 text-left"
            style={{ cursor: "pointer" }}
          >
            <div className="flex w-full items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <RotateCcw size={16} aria-hidden="true" style={{ color: "var(--acc-fg)" }} />
                <span className="text-[13.5px] font-semibold" style={{ color: "var(--ink-1)" }}>
                  {t("home.rollbackTitle")}
                </span>
              </div>
              {summary && summary.rollback_count > 0 && (
                <span className="rc-badge rc-badge-neutral tabular">
                  {t("home.countSessions", { count: summary.rollback_count })}
                </span>
              )}
            </div>
            <p className="text-[12px] leading-relaxed" style={{ color: "var(--ink-2)" }}>
              {t("home.rollbackDesc")}
            </p>
          </button>
        </section>

        <section className="rc-panel p-3.5" aria-label={t("home.detectedBackupsTitle")}>
          <div className="mb-2 flex items-center gap-2">
            <HardDrive size={15} aria-hidden="true" style={{ color: "var(--ink-2)" }} />
            <h2 className="text-[13px] font-semibold" style={{ color: "var(--ink-1)" }}>
              {t("home.detectedBackupsTitle")}
            </h2>
          </div>

          {loading && !summary ? (
            <div role="status" aria-label={t("app.loading")} className="space-y-2 py-1">
              <div className="rc-skeleton h-10 w-full" />
              <div className="rc-skeleton h-10 w-full" />
            </div>
          ) : !summary || summary.detected_backups.length === 0 ? (
            <p className="text-[12px]" style={{ color: "var(--ink-3)" }}>
              {t("home.detectedBackupsEmpty")}
            </p>
          ) : (
            <div className="divide-y" style={{ borderColor: "var(--line-1)" }}>
              {summary.detected_backups.map((bkp) => (
                <div
                  key={bkp.path}
                  className="flex flex-wrap items-center justify-between gap-2 py-2"
                  style={{ borderColor: "var(--line-1)" }}
                >
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold" style={{ color: "var(--ink-1)" }}>
                        {bkp.folder_name}
                      </span>
                      <span
                        className={bkp.encrypted ? "rc-badge rc-badge-acc" : "rc-badge rc-badge-neutral"}
                        title={bkp.encrypted ? "AES-256-GCM" : undefined}
                      >
                        {bkp.encrypted ? (
                          <Lock size={11} aria-hidden="true" />
                        ) : (
                          <Unlock size={11} aria-hidden="true" />
                        )}
                        {bkp.encrypted ? t("common.encryptedBadge") : t("backup.summaryPlain")}
                      </span>
                      <span className="text-[12px]" style={{ color: "var(--ink-3)" }}>
                        {bkp.source_os_summary} · {formatDateTime(bkp.created_at, i18n.language)}
                      </span>
                    </div>
                    <MiddleEllipsisPath path={bkp.path} maxChars={70} />
                  </div>
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      className="rc-btn rc-btn-sm"
                      onClick={() => onNavigate("verify", bkp.path)}
                    >
                      {t("home.openVerify")}
                    </button>
                    <button
                      type="button"
                      className="rc-btn rc-btn-soft-acc rc-btn-sm"
                      onClick={() => onNavigate("restore", bkp.path)}
                    >
                      {t("home.openRestore")}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      <HardwareReportDrawer
        open={hwDrawerOpen}
        summary={summary?.hardware_summary ?? null}
        drivers={scannedDrivers}
        scanningDrivers={scanningDrivers}
        scanError={driverScanError}
        license={summary?.license ?? null}
        onScanDrivers={() => void handleScanDrivers()}
        onRetryScan={() => void handleScanDrivers()}
        onClose={() => setHwDrawerOpen(false)}
      />
    </main>
  );
}
