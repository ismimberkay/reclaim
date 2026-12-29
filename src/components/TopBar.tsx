import { useEffect, useId, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  AlertCircle,
  ArrowLeft,
  ArrowUpCircle,
  BookOpen,
  CheckCircle2,
  ExternalLink,
  FlaskConical,
  Globe,
  Info,
  Palette,
  RefreshCw,
  Shield,
} from "lucide-react";
import { version as pkgVersion } from "../../package.json";
import type {
  AccentTone,
  AppLocale,
  AppRoute,
  OsInfo,
  SurfaceTone,
  ThemeMode,
  UpdateCheckResult,
} from "../types/reclaim";
import {
  checkForUpdates,
  DEV_SIMULATION_FEATURE_ENABLED,
  openReleaseUrl,
} from "../lib/tauri";

export interface CompactTopControlsProps {
  language: AppLocale;
  onLanguageChange: (locale: AppLocale) => void;
  theme: ThemeMode;
  onThemeChange: (mode: ThemeMode) => void;
  surface: SurfaceTone;
  onSurfaceChange: (surface: SurfaceTone) => void;
  accent: AccentTone;
  onAccentChange: (accent: AccentTone) => void;
  onOpenTutorial: () => void;
  devSimulation?: boolean;
  onToggleDevSimulation?: () => void;
  navigationDisabled?: boolean;
  compact?: boolean;
}

export interface TopBarProps {
  route: AppRoute;
  osInfo: OsInfo | null;
  isElevated: boolean;
  theme: ThemeMode;
  surface: SurfaceTone;
  accent: AccentTone;
  locale: AppLocale;
  onThemeChange: (mode: ThemeMode) => void;
  onSurfaceChange: (surface: SurfaceTone) => void;
  onAccentChange: (accent: AccentTone) => void;
  onLocaleChange: (locale: AppLocale) => void;
  onNavigateHome: () => void;
  onOpenTutorial: () => void;
  devSimulation?: boolean;
  onToggleDevSimulation?: () => void;
  navigationDisabled?: boolean;
}

const ACCENTS: readonly AccentTone[] = ["steel", "teal", "indigo", "terracotta"] as const;

const ACCENT_SWATCHES: Record<AccentTone, string> = {
  steel: "oklch(58% 0.125 236)",
  teal: "oklch(57% 0.115 194)",
  indigo: "oklch(58% 0.160 270)",
  terracotta: "oklch(59% 0.145 36)",
};

const SURFACE_SWATCHES: Record<ThemeMode, Record<SurfaceTone, string>> = {
  dark: {
    warm: "oklch(44% 0.045 62)",
    neutral: "oklch(34% 0.016 255)",
  },
  light: {
    warm: "oklch(86% 0.038 75)",
    neutral: "oklch(86% 0.012 252)",
  },
};

function ReclaimLogoMark() {
  return (
    <svg
      width="18"
      height="18"
      viewBox="0 0 18 18"
      fill="none"
      aria-hidden="true"
      className="block"
    >
      <path
        d="M9 2.25L15 5.4V10.05C15 13.05 12.45 15.15 9 16.05C5.55 15.15 3 13.05 3 10.05V5.4L9 2.25Z"
        stroke="currentColor"
        strokeWidth="1.65"
        strokeLinejoin="round"
      />
      <path
        d="M6.4 9.1L8.35 11.05L12.1 7.2"
        stroke="currentColor"
        strokeWidth="1.75"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function formatPublishedDate(raw: string | null, locale: AppLocale): string | null {
  if (!raw) {
    return null;
  }
  const date = new Date(raw);
  if (Number.isNaN(date.getTime())) {
    return null;
  }
  try {
    return new Intl.DateTimeFormat(locale === "tr" ? "tr-TR" : "en-US", {
      year: "numeric",
      month: "short",
      day: "numeric",
    }).format(date);
  } catch {
    return null;
  }
}

function UpdateCheckControl({ language }: { language: AppLocale }) {
  const { t } = useTranslation();
  const popoverId = useId();
  const [open, setOpen] = useState(false);
  const [checking, setChecking] = useState(false);
  const [result, setResult] = useState<UpdateCheckResult | null>(null);
  const [openError, setOpenError] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const dialogRef = useRef<HTMLDivElement>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (!open) {
      return;
    }
    const timer = window.requestAnimationFrame(() => {
      const container = dialogRef.current;
      if (!container) {
        return;
      }
      const firstFocusable = container.querySelector<HTMLElement>(
        'button:not([disabled]), [tabindex]:not([tabindex="-1"])',
      );
      if (firstFocusable) {
        firstFocusable.focus();
      } else {
        container.focus();
      }
    });
    const onPointerDown = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        event.stopImmediatePropagation();
        setOpen(false);
        triggerRef.current?.focus();
        return;
      }
      if (event.key === "Tab" && dialogRef.current) {
        const focusables = Array.from(
          dialogRef.current.querySelectorAll<HTMLElement>(
            'button:not([disabled]), [tabindex]:not([tabindex="-1"])',
          ),
        );
        if (focusables.length === 0) {
          return;
        }
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        const active = document.activeElement instanceof HTMLElement ? document.activeElement : null;
        if (event.shiftKey) {
          if (!active || active === dialogRef.current || active === first || !dialogRef.current.contains(active)) {
            event.preventDefault();
            last.focus();
          }
        } else if (!active || active === last || !dialogRef.current.contains(active)) {
          event.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener("mousedown", onPointerDown);
    window.addEventListener("keydown", onKeyDown, true);
    return () => {
      window.cancelAnimationFrame(timer);
      window.removeEventListener("mousedown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown, true);
    };
  }, [open]);

  const handleCheck = async () => {
    if (checking) {
      return;
    }
    setChecking(true);
    setOpenError(false);
    try {
      const next = await checkForUpdates();
      if (mountedRef.current) {
        setResult(next);
      }
    } catch {
      if (mountedRef.current) {
        setResult({
          status: "error",
          currentVersion: pkgVersion,
          latestVersion: null,
          releaseUrl: null,
          publishedAt: null,
          message: "",
        });
      }
    } finally {
      if (mountedRef.current) {
        setChecking(false);
      }
    }
  };

  const handleOpenRelease = async (url: string) => {
    setOpenError(false);
    try {
      await openReleaseUrl(url);
    } catch {
      if (mountedRef.current) {
        setOpenError(true);
      }
    }
  };

  const displayVersion = result?.currentVersion ?? pkgVersion;
  const hasUpdate = result?.status === "update_available";
  const publishedDate = formatPublishedDate(result?.publishedAt ?? null, language);
  const isRateLimited =
    result?.status === "error" && result.message.toLowerCase().includes("rate limit");

  return (
    <div ref={containerRef} className="relative">
      <button
        ref={triggerRef}
        type="button"
        className="rc-btn rc-btn-sm relative"
        aria-expanded={open}
        aria-controls={open ? popoverId : undefined}
        aria-haspopup="dialog"
        aria-label={t("updates.trigger")}
        title={t("updates.trigger")}
        onClick={() => setOpen((prev) => !prev)}
      >
        <ArrowUpCircle
          size={13}
          aria-hidden="true"
          style={hasUpdate ? { color: "var(--acc-fg)" } : undefined}
        />
        <span className="hidden xl:inline">{t("updates.trigger")}</span>
        {hasUpdate && (
          <span
            aria-hidden="true"
            className="h-1.5 w-1.5 rounded-full"
            style={{ backgroundColor: "var(--acc-fg)" }}
          />
        )}
      </button>

      {open && (
        <div
          ref={dialogRef}
          id={popoverId}
          role="dialog"
          aria-modal="true"
          aria-label={t("updates.title")}
          tabIndex={-1}
          className="rc-panel rc-animate-popover absolute right-0 top-9 z-[40] w-[280px] space-y-3 p-3"
          style={{ boxShadow: "var(--shadow-modal)" }}
        >
          <div className="flex items-center justify-between gap-2">
            <span className="text-[12.5px] font-semibold" style={{ color: "var(--ink-1)" }}>
              {t("updates.title")}
            </span>
            <span className="rc-badge rc-badge-neutral">
              {t("updates.currentVersion", { version: displayVersion })}
            </span>
          </div>

          {!result ? (
            <p className="text-[12px] leading-snug" style={{ color: "var(--ink-2)" }}>
              {t("updates.notChecked")}
            </p>
          ) : result.status === "update_available" ? (
            <div
              role="status"
              className="space-y-1.5 rounded-[7px] border p-2.5 text-[12px]"
              style={{
                backgroundColor: "var(--acc-soft)",
                borderColor: "var(--acc-border)",
                color: "var(--acc-fg)",
              }}
            >
              <div className="flex items-center gap-1.5 font-semibold">
                <ArrowUpCircle size={13} aria-hidden="true" />
                <span>
                  {t("updates.updateAvailable", {
                    version: result.latestVersion ?? "",
                  })}
                </span>
              </div>
              {publishedDate && (
                <div className="text-[11px] opacity-90">
                  {t("updates.publishedOn", { date: publishedDate })}
                </div>
              )}
              {result.releaseUrl && (
                <button
                  type="button"
                  className="rc-btn rc-btn-soft-acc rc-btn-sm mt-1 w-full"
                  onClick={() => void handleOpenRelease(result.releaseUrl!)}
                >
                  <ExternalLink size={12} aria-hidden="true" />
                  <span>{t("updates.openRelease")}</span>
                </button>
              )}
            </div>
          ) : result.status === "up_to_date" ? (
            <div
              role="status"
              className="flex items-start gap-2 rounded-[7px] border p-2.5 text-[12px]"
              style={{
                backgroundColor: "var(--ok-soft)",
                borderColor: "var(--ok-border)",
                color: "var(--ok-fg)",
              }}
            >
              <CheckCircle2 size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
              <span>{t("updates.upToDate")}</span>
            </div>
          ) : result.status === "no_release" ? (
            <div
              role="status"
              className="flex items-start gap-2 rounded-[7px] border p-2.5 text-[12px]"
              style={{
                backgroundColor: "var(--bg-app)",
                borderColor: "var(--line-1)",
                color: "var(--ink-2)",
              }}
            >
              <Info size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
              <span>{t("updates.noRelease")}</span>
            </div>
          ) : (
            <div
              role="status"
              className="flex items-start gap-2 rounded-[7px] border p-2.5 text-[12px]"
              style={{
                backgroundColor: "var(--err-soft)",
                borderColor: "var(--err-border)",
                color: "var(--err-fg)",
              }}
            >
              <AlertCircle size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
              <span>{isRateLimited ? t("updates.rateLimited") : t("updates.error")}</span>
            </div>
          )}

          {openError && (
            <p className="text-[11.5px]" style={{ color: "var(--err-fg)" }}>
              {t("updates.openFailed")}
            </p>
          )}

          <button
            type="button"
            className="rc-btn rc-btn-sm w-full"
            disabled={checking}
            onClick={() => void handleCheck()}
          >
            <RefreshCw
              size={13}
              aria-hidden="true"
              className={checking ? "animate-spin" : undefined}
            />
            <span>{checking ? t("updates.checking") : t("updates.check")}</span>
          </button>
        </div>
      )}
    </div>
  );
}

export function CompactTopControls({
  language,
  onLanguageChange,
  theme,
  onThemeChange,
  surface,
  onSurfaceChange,
  accent,
  onAccentChange,
  onOpenTutorial,
  devSimulation,
  onToggleDevSimulation,
  navigationDisabled = false,
  compact = false,
}: CompactTopControlsProps) {
  const { t } = useTranslation();
  const appearancePopoverId = useId();
  const modeLabelId = useId();
  const surfaceLabelId = useId();
  const accentLabelId = useId();
  const [popoverOpen, setPopoverOpen] = useState(false);
  const popoverRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const dialogRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!popoverOpen) {
      return;
    }
    const timer = window.requestAnimationFrame(() => {
      const container = dialogRef.current;
      if (!container) {
        return;
      }
      const firstFocusable = container.querySelector<HTMLElement>(
        'button:not([disabled]), [tabindex]:not([tabindex="-1"])',
      );
      if (firstFocusable) {
        firstFocusable.focus();
      } else {
        container.focus();
      }
    });
    const onPointerDown = (event: MouseEvent) => {
      if (popoverRef.current && !popoverRef.current.contains(event.target as Node)) {
        setPopoverOpen(false);
      }
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        event.stopImmediatePropagation();
        setPopoverOpen(false);
        triggerRef.current?.focus();
        return;
      }
      if (event.key === "Tab" && dialogRef.current) {
        const focusables = Array.from(
          dialogRef.current.querySelectorAll<HTMLElement>(
            'button:not([disabled]), [tabindex]:not([tabindex="-1"])',
          ),
        );
        if (focusables.length === 0) {
          return;
        }
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        const active = document.activeElement instanceof HTMLElement ? document.activeElement : null;
        if (event.shiftKey) {
          if (!active || active === dialogRef.current || active === first || !dialogRef.current.contains(active)) {
            event.preventDefault();
            last.focus();
          }
        } else if (!active || active === last || !dialogRef.current.contains(active)) {
          event.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener("mousedown", onPointerDown);
    window.addEventListener("keydown", onKeyDown, true);
    return () => {
      window.cancelAnimationFrame(timer);
      window.removeEventListener("mousedown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown, true);
    };
  }, [popoverOpen]);

  const nextLanguage: AppLocale = language === "en" ? "tr" : "en";

  const langSwitchLabel = `${t("app.language")}: ${language.toUpperCase()} → ${nextLanguage.toUpperCase()}`;

  return (
    <div className="flex shrink-0 select-none items-center gap-1">
      {DEV_SIMULATION_FEATURE_ENABLED && onToggleDevSimulation && (
        <button
          type="button"
          className="rc-btn rc-btn-sm"
          disabled={navigationDisabled}
          aria-pressed={Boolean(devSimulation)}
          aria-label={t("devMode.toggle")}
          title={t("devMode.toggle")}
          onClick={() => {
            if (!navigationDisabled) {
              onToggleDevSimulation();
            }
          }}
          style={
            devSimulation
              ? {
                  backgroundColor: "var(--warn-soft)",
                  borderColor: "var(--warn-border)",
                  color: "var(--warn-fg)",
                }
              : undefined
          }
        >
          <FlaskConical size={13} aria-hidden="true" />
          {compact ? (
            <>
              <span className="xl:hidden">Dev</span>
              <span className="hidden xl:inline">{t("devMode.toggle")}</span>
            </>
          ) : (
            <span className="hidden lg:inline">{t("devMode.toggle")}</span>
          )}
        </button>
      )}

      <button
        type="button"
        className="rc-btn rc-btn-sm"
        onClick={() => onLanguageChange(nextLanguage)}
        aria-label={langSwitchLabel}
        title={langSwitchLabel}
      >
        <Globe size={13} aria-hidden="true" />
        <span className="font-semibold uppercase">{language}</span>
      </button>

      <div ref={popoverRef} className="relative">
        <button
          ref={triggerRef}
          type="button"
          className="rc-btn rc-btn-sm"
          aria-expanded={popoverOpen}
          aria-controls={popoverOpen ? appearancePopoverId : undefined}
          aria-haspopup="dialog"
          aria-label={t("app.appearance")}
          title={t("app.appearance")}
          onClick={() => setPopoverOpen((prev) => !prev)}
        >
          <Palette size={13} aria-hidden="true" />
          <span className={compact ? "hidden xl:inline" : "hidden lg:inline"}>
            {t("app.appearance")}
          </span>
        </button>

        {popoverOpen && (
          <div
            ref={dialogRef}
            id={appearancePopoverId}
            role="dialog"
            aria-modal="true"
            aria-label={t("app.appearance")}
            tabIndex={-1}
            className="rc-panel rc-animate-popover absolute right-0 top-9 z-[40] w-[264px] space-y-3 p-3"
            style={{ boxShadow: "var(--shadow-modal)" }}
          >
            <div role="group" aria-labelledby={modeLabelId} className="space-y-1.5">
              <div id={modeLabelId} className="text-[11.5px] font-semibold" style={{ color: "var(--ink-2)" }}>
                {t("theme.mode")}
              </div>
              <div className="grid grid-cols-2 gap-1.5">
                {(["dark", "light"] as const).map((mode) => (
                  <button
                    key={mode}
                    type="button"
                    aria-pressed={theme === mode}
                    onClick={() => onThemeChange(mode)}
                    className={
                      theme === mode
                        ? "rc-btn rc-btn-soft-acc rc-btn-sm"
                        : "rc-btn rc-btn-sm"
                    }
                  >
                    {t(`theme.${mode}`)}
                  </button>
                ))}
              </div>
            </div>

            <div role="group" aria-labelledby={surfaceLabelId} className="space-y-1.5">
              <div id={surfaceLabelId} className="text-[11.5px] font-semibold" style={{ color: "var(--ink-2)" }}>
                {t("theme.surface")}
              </div>
              <div className="grid grid-cols-2 gap-1.5">
                {(["warm", "neutral"] as const).map((tone) => (
                  <button
                    key={tone}
                    type="button"
                    aria-pressed={surface === tone}
                    onClick={() => onSurfaceChange(tone)}
                    className={
                      surface === tone
                        ? "rc-btn rc-btn-soft-acc rc-btn-sm justify-start"
                        : "rc-btn rc-btn-sm justify-start"
                    }
                  >
                    <span
                      aria-hidden="true"
                      className="h-3 w-3 shrink-0 rounded-full border"
                      style={{
                        backgroundColor: SURFACE_SWATCHES[theme][tone],
                        borderColor: "var(--line-control)",
                      }}
                    />
                    <span className="truncate">{t(`theme.${tone}`)}</span>
                  </button>
                ))}
              </div>
            </div>

            <div role="group" aria-labelledby={accentLabelId} className="space-y-1.5">
              <div id={accentLabelId} className="text-[11.5px] font-semibold" style={{ color: "var(--ink-2)" }}>
                {t("theme.accent")}
              </div>
              <div className="grid grid-cols-2 gap-1.5">
                {ACCENTS.map((item) => (
                  <button
                    key={item}
                    type="button"
                    aria-pressed={accent === item}
                    onClick={() => onAccentChange(item)}
                    className={
                      accent === item
                        ? "rc-btn rc-btn-soft-acc rc-btn-sm justify-start"
                        : "rc-btn rc-btn-sm justify-start"
                    }
                  >
                    <span
                      aria-hidden="true"
                      className="h-2.5 w-2.5 shrink-0 rounded-full"
                      style={{ backgroundColor: ACCENT_SWATCHES[item] }}
                    />
                    <span className="truncate">{t(`theme.${item}`)}</span>
                  </button>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>

      <UpdateCheckControl language={language} />

      <button
        type="button"
        className="rc-btn rc-btn-sm"
        aria-label={t("app.guide")}
        title={t("app.guide")}
        onClick={onOpenTutorial}
      >
        <BookOpen size={13} aria-hidden="true" />
        <span className={compact ? "hidden lg:inline" : "hidden md:inline"}>{t("app.guide")}</span>
      </button>
    </div>
  );
}

export function TopBar({
  route,
  osInfo,
  isElevated,
  theme,
  surface,
  accent,
  locale,
  onThemeChange,
  onSurfaceChange,
  onAccentChange,
  onLocaleChange,
  onNavigateHome,
  onOpenTutorial,
  devSimulation,
  onToggleDevSimulation,
  navigationDisabled = false,
}: TopBarProps) {
  const { t } = useTranslation();
  const showBack = route === "verify" || route === "pending" || route === "rollback";

  return (
    <header
      className="flex h-12 shrink-0 select-none items-center justify-between gap-3 border-b px-4"
      style={{
        backgroundColor: "var(--bg-panel)",
        borderColor: "var(--line-1)",
      }}
    >
      <div className="flex min-w-0 items-center gap-2.5">
        {showBack ? (
          <button
            type="button"
            className="rc-btn rc-btn-sm"
            disabled={navigationDisabled}
            onClick={() => {
              if (!navigationDisabled) {
                onNavigateHome();
              }
            }}
          >
            <ArrowLeft size={14} aria-hidden="true" />
            {t("app.backHome")}
          </button>
        ) : (
          <div className="flex items-center gap-2">
            <span
              className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[7px]"
              style={{ backgroundColor: "var(--acc-bg)", color: "var(--acc-on-bg)" }}
            >
              <ReclaimLogoMark />
            </span>
            <span translate="no" className="text-[14px] font-semibold tracking-[-0.01em]" style={{ color: "var(--ink-1)" }}>
              {t("app.name")}
            </span>
          </div>
        )}

        {osInfo && (
          <span
            className="rc-badge rc-badge-neutral hidden max-w-[240px] sm:inline-flex"
            title={t("app.osBuildTitle", {
              product: osInfo.product_name,
              version: osInfo.display_version,
              build: osInfo.build_number,
            })}
          >
            <span className="truncate">
              {osInfo.product_name} {osInfo.display_version} · {osInfo.build_number}
            </span>
          </span>
        )}

        {isElevated && (
          <span className="rc-badge rc-badge-warn">
            <Shield size={11} aria-hidden="true" />
            {t("app.elevated")}
          </span>
        )}
      </div>

      <CompactTopControls
        language={locale}
        onLanguageChange={onLocaleChange}
        theme={theme}
        onThemeChange={onThemeChange}
        surface={surface}
        onSurfaceChange={onSurfaceChange}
        accent={accent}
        onAccentChange={onAccentChange}
        onOpenTutorial={onOpenTutorial}
        devSimulation={devSimulation}
        onToggleDevSimulation={onToggleDevSimulation}
        navigationDisabled={navigationDisabled}
      />
    </header>
  );
}
