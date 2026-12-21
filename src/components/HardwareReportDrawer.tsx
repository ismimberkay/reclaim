import { useTranslation } from "react-i18next";
import { AlertTriangle, Info, KeyRound, Loader2, RefreshCw } from "lucide-react";
import type { HardwareDriverEntry, HardwareSummary, LicenseInfo } from "../types/reclaim";
import { Modal } from "./Modal";

function licenseStatusKey(status: string): "licensed" | "unlicensed" | "grace" | "unknown" {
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

function licenseBadgeClass(statusKey: "licensed" | "unlicensed" | "grace" | "unknown"): string {
  switch (statusKey) {
    case "licensed":
      return "rc-badge rc-badge-ok";
    case "unlicensed":
      return "rc-badge rc-badge-err";
    case "grace":
      return "rc-badge rc-badge-warn";
    default:
      return "rc-badge rc-badge-neutral";
  }
}

export interface HardwareReportDrawerProps {
  open: boolean;
  summary: HardwareSummary | null;
  drivers: HardwareDriverEntry[] | null;
  scanningDrivers?: boolean;
  onScanDrivers?: () => void;
  onClose: () => void;
  isSourceBackup?: boolean;
  license?: LicenseInfo | null;
  scanError?: string | null;
  onRetryScan?: () => void;
}

export function HardwareReportDrawer({
  open,
  summary,
  drivers,
  scanningDrivers = false,
  onScanDrivers,
  onClose,
  isSourceBackup = false,
  license = null,
  scanError = null,
  onRetryScan,
}: HardwareReportDrawerProps) {
  const { t } = useTranslation();

  const retryHandler = onRetryScan ?? onScanDrivers;

  const driversHeading = isSourceBackup
    ? drivers === null
      ? t("hardware.sourceDriversSection")
      : `${t("hardware.sourceDriversSection")} (${drivers.length})`
    : drivers === null
      ? t("hardwareDrawer.driversHeadingUnscanned")
      : t("hardwareDrawer.driversTitle", { count: drivers.length });

  return (
    <Modal
      open={open}
      variant="drawer"
      widthClass="max-w-[700px]"
      title={t("hardwareDrawer.title")}
      subtitle={t("hardwareDrawer.subtitle")}
      onClose={onClose}
      footer={
        <button type="button" className="rc-btn" onClick={onClose}>
          {t("app.close")}
        </button>
      }
    >
      <div className="space-y-4">
        {summary && (
          <section className="space-y-2">
            {isSourceBackup && (
              <div className="space-y-2">
                <h3 className="text-[13px] font-semibold" style={{ color: "var(--ink-1)" }}>
                  {t("hardware.currentPcSection")}
                </h3>
                <div
                  className="flex items-start gap-2 rounded-[8px] border px-3 py-2 text-[12px]"
                  style={{
                    backgroundColor: "var(--bg-raised)",
                    borderColor: "var(--line-1)",
                    color: "var(--ink-2)",
                  }}
                >
                  <Info
                    size={14}
                    aria-hidden="true"
                    className="mt-0.5 shrink-0"
                    style={{ color: "var(--acc-fg)" }}
                  />
                  <span>{t("hardware.sourceMismatchNote")}</span>
                </div>
              </div>
            )}
            <dl className="grid grid-cols-2 gap-2.5">
              <div className="rc-raised p-2.5">
                <dt className="text-[12px] font-medium" style={{ color: "var(--ink-3)" }}>
                  {t("hardwareDrawer.cpu")}
                </dt>
                <dd className="mt-0.5 text-[12.5px] font-medium" style={{ color: "var(--ink-1)" }}>
                  {summary.cpu.join(", ") || "—"}
                </dd>
              </div>
              <div className="rc-raised p-2.5">
                <dt className="text-[12px] font-medium" style={{ color: "var(--ink-3)" }}>
                  {t("hardwareDrawer.gpu")}
                </dt>
                <dd className="mt-0.5 text-[12.5px] font-medium" style={{ color: "var(--ink-1)" }}>
                  {summary.gpus.join(", ") || "—"}
                </dd>
              </div>
              <div className="rc-raised p-2.5">
                <dt className="text-[12px] font-medium" style={{ color: "var(--ink-3)" }}>
                  {t("hardwareDrawer.motherboard")}
                </dt>
                <dd className="mt-0.5 text-[12.5px] font-medium" style={{ color: "var(--ink-1)" }}>
                  {summary.motherboard || "—"}
                </dd>
              </div>
              <div className="rc-raised p-2.5">
                <dt className="text-[12px] font-medium" style={{ color: "var(--ink-3)" }}>
                  {t("hardwareDrawer.ram")}
                </dt>
                <dd className="mt-0.5 tabular text-[12.5px] font-medium" style={{ color: "var(--ink-1)" }}>
                  {summary.ram_total_gb}
                  {"\u00A0"}GB
                  {summary.ram_modules.length > 0
                    ? ` (${t("hardwareDrawer.ramDimms", { count: summary.ram_modules.length })})`
                    : ""}
                </dd>
              </div>
              <div className="rc-raised col-span-2 p-2.5">
                <dt className="text-[12px] font-medium" style={{ color: "var(--ink-3)" }}>
                  {t("hardwareDrawer.disks")}
                </dt>
                <dd className="mt-0.5 text-[12.5px]" style={{ color: "var(--ink-1)" }}>
                  {summary.physical_disks.join(" · ") || "—"}
                </dd>
              </div>
              <div className="rc-raised p-2.5">
                <dt className="text-[12px] font-medium" style={{ color: "var(--ink-3)" }}>
                  {t("hardwareDrawer.network")}
                </dt>
                <dd className="mt-0.5 text-[12px]" style={{ color: "var(--ink-2)" }}>
                  {summary.network_adapters.join(", ") || "—"}
                </dd>
              </div>
              <div className="rc-raised p-2.5">
                <dt className="text-[12px] font-medium" style={{ color: "var(--ink-3)" }}>
                  {t("hardwareDrawer.audio")}
                </dt>
                <dd className="mt-0.5 text-[12px]" style={{ color: "var(--ink-2)" }}>
                  {summary.audio_devices.join(", ") || "—"}
                </dd>
              </div>
            </dl>
          </section>
        )}

        {license && (
          <section className="rc-raised p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <KeyRound size={14} aria-hidden="true" style={{ color: "var(--acc-fg)" }} />
                <span className="text-[12.5px] font-semibold" style={{ color: "var(--ink-1)" }}>
                  {t("hardware.licenseSection")}
                </span>
                {license.product_name && (
                  <span className="text-[12px]" style={{ color: "var(--ink-2)" }}>
                    · {license.product_name}
                  </span>
                )}
              </div>
              <span className={licenseBadgeClass(licenseStatusKey(license.status))}>
                {t(`home.licenseStatus.${licenseStatusKey(license.status)}`)}
              </span>
            </div>
            {(license.channel || license.partial_product_key) && (
              <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[12px]" style={{ color: "var(--ink-2)" }}>
                {license.channel && (
                  <span>
                    <span style={{ color: "var(--ink-3)" }}>
                      {t("hardware.licenseChannel")}:{" "}
                    </span>
                    <span className="font-medium" style={{ color: "var(--ink-1)" }}>
                      {license.channel}
                    </span>
                  </span>
                )}
                {license.partial_product_key && (
                  <span>
                    <span style={{ color: "var(--ink-3)" }}>
                      {t("hardware.licensePartialKey")}:{" "}
                    </span>
                    <span className="font-mono-code font-medium" style={{ color: "var(--ink-1)" }}>
                      •••••-{license.partial_product_key}
                    </span>
                  </span>
                )}
              </div>
            )}
          </section>
        )}

        <section aria-busy={scanningDrivers}>
          <div className="mb-2 flex items-center justify-between gap-2">
            <h3 className="text-[13px] font-semibold" style={{ color: "var(--ink-1)" }}>
              {driversHeading}
            </h3>
            {onScanDrivers && (
              <button
                type="button"
                className="rc-btn rc-btn-sm"
                disabled={scanningDrivers}
                onClick={onScanDrivers}
              >
                {scanningDrivers ? (
                  <Loader2 size={13} aria-hidden="true" className="animate-spin" />
                ) : (
                  <RefreshCw size={13} aria-hidden="true" />
                )}
                {t("hardwareDrawer.scanDriversBtn")}
              </button>
            )}
          </div>
          <div aria-live="polite">
            {scanError ? (
              <div
                role="alert"
                className="flex flex-wrap items-center justify-between gap-3 rounded-[8px] border p-3.5"
                style={{
                  backgroundColor: "var(--err-soft)",
                  borderColor: "var(--err-border)",
                  color: "var(--err-fg)",
                }}
              >
                <div className="flex min-w-0 items-start gap-2 text-[12.5px]">
                  <AlertTriangle size={16} aria-hidden="true" className="mt-0.5 shrink-0" />
                  <div className="min-w-0 space-y-0.5">
                    <div className="font-medium">{t("hardware.scanError")}</div>
                    <div className="break-words text-[12px]" style={{ color: "var(--ink-1)" }}>
                      {scanError}
                    </div>
                  </div>
                </div>
                {retryHandler && (
                  <button
                    type="button"
                    className="rc-btn rc-btn-sm shrink-0"
                    disabled={scanningDrivers}
                    onClick={retryHandler}
                  >
                    {scanningDrivers ? (
                      <Loader2 size={13} aria-hidden="true" className="animate-spin" />
                    ) : (
                      <RefreshCw size={13} aria-hidden="true" />
                    )}
                    {t("common.retry")}
                  </button>
                )}
              </div>
            ) : scanningDrivers && drivers === null ? (
              <div
                role="status"
                aria-live="polite"
                className="flex items-center justify-center gap-2 rounded-[8px] border p-4 text-[12.5px]"
                style={{ borderColor: "var(--line-1)", color: "var(--ink-2)" }}
              >
                <Loader2
                  size={15}
                  aria-hidden="true"
                  className="shrink-0 animate-spin"
                  style={{ color: "var(--acc-fg)" }}
                />
                <span>{t("app.loading")}</span>
              </div>
            ) : drivers === null ? (
              <div
                className="rounded-[8px] border p-4 text-center text-[12.5px]"
                style={{ borderColor: "var(--line-1)", color: "var(--ink-2)" }}
              >
                {t("hardwareDrawer.driversNotScanned")}
              </div>
            ) : drivers.length === 0 ? (
              <div
                role="status"
                className="rounded-[8px] border p-4 text-center text-[12.5px]"
                style={{ borderColor: "var(--line-1)", color: "var(--ink-2)" }}
              >
                {t("hardwareDrawer.emptyDrivers")}
              </div>
            ) : (
              <div className="overflow-x-auto rounded-[8px] border" style={{ borderColor: "var(--line-1)" }}>
                <table className="w-full border-collapse text-left text-[12px]" aria-label={driversHeading}>
                  <thead>
                    <tr
                      className="border-b"
                      style={{ backgroundColor: "var(--bg-raised)", borderColor: "var(--line-1)", color: "var(--ink-2)" }}
                    >
                      <th className="px-2.5 py-2 font-semibold">{t("hardwareDrawer.colDevice")}</th>
                      <th className="px-2.5 py-2 font-semibold">{t("hardwareDrawer.colClass")}</th>
                      <th className="px-2.5 py-2 font-semibold">{t("hardwareDrawer.colManufacturer")}</th>
                      <th className="px-2.5 py-2 font-semibold">{t("hardwareDrawer.colVersion")}</th>
                      <th className="px-2.5 py-2 font-semibold">{t("hardwareDrawer.colDate")}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y" style={{ borderColor: "var(--line-1)" }}>
                    {drivers.map((drv, idx) => (
                      <tr key={`${drv.device_name}-${idx}`} style={{ borderColor: "var(--line-1)" }}>
                        <td className="px-2.5 py-1.5 font-medium" style={{ color: "var(--ink-1)" }}>
                          {drv.device_name}
                        </td>
                        <td className="px-2.5 py-1.5" style={{ color: "var(--ink-2)" }}>
                          {drv.device_class}
                        </td>
                        <td className="px-2.5 py-1.5" style={{ color: "var(--ink-2)" }}>
                          {drv.manufacturer || "—"}
                        </td>
                        <td className="tabular font-mono-code whitespace-nowrap px-2.5 py-1.5" style={{ color: "var(--ink-1)" }}>
                          {drv.driver_version || "—"}
                        </td>
                        <td className="tabular font-mono-code whitespace-nowrap px-2.5 py-1.5" style={{ color: "var(--ink-2)" }}>
                          {drv.driver_date || "—"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </section>
      </div>
    </Modal>
  );
}
