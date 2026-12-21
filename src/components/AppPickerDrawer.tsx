import { useDeferredValue, useEffect, useId, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Search, Shield } from "lucide-react";
import type { PackageEntry, PackageSource } from "../types/reclaim";
import { Modal } from "./Modal";

const SOURCE_FILTERS: readonly ("all" | PackageSource)[] = [
  "all",
  "winget",
  "scoop",
  "chocolatey",
  "store_appx",
  "uninstall_registry",
  "npm_global",
  "pip",
  "cargo",
  "gh_extension",
  "vscode_extension",
  "cursor_extension",
  "essential_runtime",
] as const;

function packageKey(pkg: PackageEntry): string {
  return `${pkg.source}:${pkg.id}`;
}

function buildSelectedKeys(packages: PackageEntry[], selectedIds: string[]): Set<string> {
  const lowerIdSet = new Set(selectedIds.map((id) => id.toLowerCase()));
  const keys = new Set<string>();
  for (const pkg of packages) {
    const composite = packageKey(pkg);
    if (lowerIdSet.has(composite.toLowerCase()) || lowerIdSet.has(pkg.id.toLowerCase())) {
      keys.add(composite);
    }
  }
  return keys;
}

export interface AppPickerDrawerProps {
  open: boolean;
  packages: PackageEntry[];
  selectedPackageIds: string[];
  includeEssentialRuntimes: boolean;
  onCancel: () => void;
  onSave: (selectedIds: string[], includeRuntimes: boolean) => void;
}

export function AppPickerDrawer({
  open,
  packages,
  selectedPackageIds,
  includeEssentialRuntimes,
  onCancel,
  onSave,
}: AppPickerDrawerProps) {
  const { t } = useTranslation();
  const searchId = useId();
  const runtimesId = useId();
  const wasOpenRef = useRef(false);

  const uniquePackages = useMemo(() => {
    const seen = new Set<string>();
    const deduped: PackageEntry[] = [];
    for (const pkg of packages) {
      const dedupeKey = `${pkg.source}:${pkg.id.toLowerCase()}`;
      if (!seen.has(dedupeKey)) {
        seen.add(dedupeKey);
        deduped.push(pkg);
      }
    }
    return deduped;
  }, [packages]);

  const [draftSelected, setDraftSelected] = useState<Set<string>>(() =>
    buildSelectedKeys(uniquePackages, selectedPackageIds),
  );
  const [draftRuntimes, setDraftRuntimes] = useState<boolean>(includeEssentialRuntimes);
  const [query, setQuery] = useState("");
  const deferredQuery = useDeferredValue(query);
  const [sourceFilter, setSourceFilter] = useState<"all" | PackageSource>("all");

  useEffect(() => {
    if (!wasOpenRef.current && open) {
      setDraftSelected(buildSelectedKeys(uniquePackages, selectedPackageIds));
      setDraftRuntimes(includeEssentialRuntimes);
      setQuery("");
      setSourceFilter("all");
    }
    wasOpenRef.current = open;
  }, [open, uniquePackages, selectedPackageIds, includeEssentialRuntimes]);

  const sourceCounts = useMemo(() => {
    const counts = new Map<PackageSource, number>();
    for (const pkg of uniquePackages) {
      counts.set(pkg.source, (counts.get(pkg.source) ?? 0) + 1);
    }
    return counts;
  }, [uniquePackages]);

  const availableSources = useMemo(
    () => SOURCE_FILTERS.filter((source) => source === "all" || (sourceCounts.get(source) ?? 0) > 0),
    [sourceCounts],
  );

  useEffect(() => {
    if (sourceFilter !== "all" && (sourceCounts.get(sourceFilter) ?? 0) === 0) {
      setSourceFilter("all");
    }
  }, [sourceFilter, sourceCounts]);

  const visiblePackages = useMemo(() => {
    const q = deferredQuery.trim().toLowerCase();
    return uniquePackages.filter((pkg) => {
      if (sourceFilter !== "all" && pkg.source !== sourceFilter) {
        return false;
      }
      if (!q) {
        return true;
      }
      return (
        pkg.name.toLowerCase().includes(q) ||
        pkg.id.toLowerCase().includes(q) ||
        pkg.source.toLowerCase().includes(q)
      );
    });
  }, [uniquePackages, deferredQuery, sourceFilter]);

  const selectedCount = useMemo(() => {
    let count = 0;
    for (const pkg of uniquePackages) {
      if (draftSelected.has(packageKey(pkg))) {
        count += 1;
      }
    }
    return count;
  }, [uniquePackages, draftSelected]);

  const togglePackage = (key: string) => {
    setDraftSelected((prev) => {
      const next = new Set(prev);
      if (next.has(key)) {
        next.delete(key);
      } else {
        next.add(key);
      }
      return next;
    });
  };

  const selectVisible = () => {
    setDraftSelected((prev) => {
      const next = new Set(prev);
      for (const pkg of visiblePackages) {
        next.add(packageKey(pkg));
      }
      return next;
    });
  };

  const clearVisible = () => {
    setDraftSelected((prev) => {
      const next = new Set(prev);
      for (const pkg of visiblePackages) {
        next.delete(packageKey(pkg));
      }
      return next;
    });
  };

  const handleSave = () => {
    const selectedKeys: string[] = [];
    const seen = new Set<string>();
    for (const pkg of uniquePackages) {
      const key = packageKey(pkg);
      if (draftSelected.has(key) && !seen.has(key)) {
        seen.add(key);
        selectedKeys.push(key);
      }
    }
    onSave(selectedKeys, draftRuntimes);
  };

  return (
    <Modal
      open={open}
      variant="drawer"
      widthClass="max-w-[660px]"
      title={t("appPicker.title")}
      subtitle={t("appPicker.subtitle")}
      onClose={onCancel}
      footer={
        <div className="flex w-full items-center justify-between gap-2">
          <span className="tabular text-[12px]" style={{ color: "var(--ink-2)" }}>
            {t("appPicker.selectedCount", {
              selected: selectedCount,
              total: uniquePackages.length,
            })}
          </span>
          <div className="flex items-center gap-2">
            <button type="button" className="rc-btn" onClick={onCancel}>
              {t("appPicker.cancelSelection")}
            </button>
            <button
              type="button"
              className="rc-btn rc-btn-primary"
              onClick={handleSave}
            >
              {t("appPicker.saveSelection")}
            </button>
          </div>
        </div>
      }
    >
      <div className="space-y-3">
        <label
          htmlFor={runtimesId}
          className="flex cursor-pointer items-start gap-2.5 rounded-[7px] border px-3 py-2 text-[12.5px]"
          style={{
            backgroundColor: "var(--bg-raised)",
            borderColor: "var(--line-1)",
            color: "var(--ink-1)",
          }}
        >
          <input
            id={runtimesId}
            type="checkbox"
            checked={draftRuntimes}
            onChange={(event) => setDraftRuntimes(event.target.checked)}
            className="mt-0.5 h-4 w-4 shrink-0 accent-[var(--acc-bg)]"
          />
          <div className="space-y-0.5">
            <div className="font-medium">{t("appPicker.runtimesLabel")}</div>
            <div className="text-[11.5px]" style={{ color: "var(--ink-3)" }}>
              {t("appPicker.runtimesHint")}
            </div>
          </div>
        </label>

        <div className="relative">
          <Search
            size={14}
            aria-hidden="true"
            className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2"
            style={{ color: "var(--ink-3)" }}
          />
          <input
            id={searchId}
            type="search"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder={t("appPicker.searchPlaceholder")}
            aria-label={t("appPicker.searchPlaceholder")}
            className="rc-input pl-8"
          />
        </div>

        <div
          className="flex flex-wrap items-center gap-1.5"
          role="group"
          aria-label={t("appPicker.sourcesGroupLabel")}
        >
          {availableSources.map((source) => {
            const active = sourceFilter === source;
            const count = source === "all" ? uniquePackages.length : (sourceCounts.get(source) ?? 0);
            return (
              <button
                key={source}
                type="button"
                aria-pressed={active}
                onClick={() => setSourceFilter(source)}
                className="inline-flex min-h-[32px] items-center gap-1.5 rounded-[6px] border px-2.5 py-1 text-[12px] font-medium transition-colors"
                style={{
                  backgroundColor: active ? "var(--acc-soft)" : "var(--bg-raised)",
                  borderColor: active ? "var(--acc-border)" : "var(--line-1)",
                  color: active ? "var(--acc-fg)" : "var(--ink-2)",
                  cursor: "pointer",
                }}
              >
                <span>{t(`sources.${source}`)}</span>
                <span className="tabular text-[11px] opacity-80">{count}</span>
              </button>
            );
          })}
        </div>

        <div className="flex items-center justify-between gap-2">
          <span className="tabular text-[12px]" style={{ color: "var(--ink-3)" }}>
            {visiblePackages.length} / {uniquePackages.length}
          </span>
          <div className="flex items-center gap-1.5">
            <button type="button" className="rc-btn rc-btn-sm" onClick={selectVisible}>
              {t("appPicker.selectAllVisible")}
            </button>
            <button type="button" className="rc-btn rc-btn-sm" onClick={clearVisible}>
              {t("appPicker.clearVisible")}
            </button>
          </div>
        </div>

        {visiblePackages.length === 0 ? (
          <div
            className="rounded-[8px] border p-6 text-center text-[12.5px]"
            style={{ borderColor: "var(--line-1)", color: "var(--ink-2)" }}
          >
            {t("appPicker.empty")}
          </div>
        ) : (
          <div className="divide-y rounded-[8px] border" style={{ borderColor: "var(--line-1)" }}>
            {visiblePackages.map((pkg) => {
              const key = packageKey(pkg);
              const checked = draftSelected.has(key);
              return (
                <label
                  key={key}
                  className="rc-row rc-virtual-row flex cursor-pointer items-center gap-2.5 px-3 py-2"
                  style={{ borderColor: "var(--line-1)" }}
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() => togglePackage(key)}
                    className="h-4 w-4 shrink-0 accent-[var(--acc-bg)]"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="truncate font-medium" style={{ color: "var(--ink-1)" }}>
                        {pkg.name}
                      </span>
                      {pkg.version && (
                        <span className="tabular font-mono-code text-[11.5px]" style={{ color: "var(--ink-3)" }}>
                          {pkg.version}
                        </span>
                      )}
                    </div>
                    {pkg.id.toLowerCase() !== pkg.name.toLowerCase() && (
                      <div className="font-mono-code truncate text-[11.5px]" style={{ color: "var(--ink-3)" }}>
                        {pkg.id}
                      </div>
                    )}
                  </div>
                  <div className="flex shrink-0 items-center gap-1.5">
                    {pkg.requires_admin && (
                      <span
                        className="rc-badge rc-badge-warn"
                        title={t("common.adminBadgeTooltip")}
                      >
                        <Shield size={11} aria-hidden="true" />
                        {t("common.adminBadge")}
                      </span>
                    )}
                    <span className="rc-badge rc-badge-neutral">{t(`sources.${pkg.source}`)}</span>
                  </div>
                </label>
              );
            })}
          </div>
        )}
      </div>
    </Modal>
  );
}
