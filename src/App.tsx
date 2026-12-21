import {
  lazy,
  Suspense,
  useCallback,
  useEffect,
  useRef,
  useState,
  type RefObject,
} from "react";
import { useTranslation } from "react-i18next";
import { Check, Copy, FlaskConical, RotateCcw, X } from "lucide-react";
import type {
  AccentTone,
  AppLocale,
  AppRoute,
  SurfaceTone,
  SystemSummary,
  ThemeMode,
} from "./types/reclaim";
import { parseIpcError } from "./lib/format";
import {
  DEV_SIMULATION_FEATURE_ENABLED,
  getSystemSummary,
  isDevSimulation,
  resetMockState,
  setDevSimulation,
} from "./lib/tauri";
import { CompactTopControls, TopBar } from "./components/TopBar";
import { TutorialModal } from "./components/TutorialModal";
import { detectSystemLocale } from "./i18n";

const HomeView = lazy(() => import("./views/HomeView").then((m) => ({ default: m.HomeView })));
const BackupWizard = lazy(() =>
  import("./views/BackupWizard").then((m) => ({ default: m.BackupWizard })),
);
const RestoreWizard = lazy(() =>
  import("./views/RestoreWizard").then((m) => ({ default: m.RestoreWizard })),
);
const VerifyView = lazy(() => import("./views/VerifyView").then((m) => ({ default: m.VerifyView })));
const PendingView = lazy(() =>
  import("./views/PendingView").then((m) => ({ default: m.PendingView })),
);
const RollbackView = lazy(() =>
  import("./views/RollbackView").then((m) => ({ default: m.RollbackView })),
);

function readStorage<T extends string>(key: string, fallback: T, allowed: readonly T[]): T {
  try {
    const val = window.localStorage.getItem(key) as T | null;
    if (val && allowed.includes(val)) {
      return val;
    }
  } catch {
    return fallback;
  }
  return fallback;
}

function RouteFocusSentinel({
  route,
  containerRef,
  prevRouteRef,
}: {
  route: AppRoute;
  containerRef: RefObject<HTMLDivElement | null>;
  prevRouteRef: RefObject<AppRoute>;
}) {
  useEffect(() => {
    if (prevRouteRef.current === route) {
      return;
    }
    prevRouteRef.current = route;

    if (document.querySelector('[data-reclaim-modal-portal="true"]')) {
      return;
    }
    const container = containerRef.current;
    if (!container) {
      return;
    }
    const active = document.activeElement;
    if (active && active !== document.body && container.contains(active)) {
      return;
    }
    const target =
      container.querySelector<HTMLElement>("h1") ??
      container.querySelector<HTMLElement>("#main-content, main");
    if (!target) {
      return;
    }
    if (!target.hasAttribute("tabindex")) {
      target.setAttribute("tabindex", "-1");
    }
    target.focus({ preventScroll: true });
  }, [route, containerRef, prevRouteRef]);

  return null;
}

export function App() {
  const { t, i18n } = useTranslation();

  const [route, setRoute] = useState<AppRoute>("home");
  const [routeBackupDir, setRouteBackupDir] = useState("");
  const [tutorialOpen, setTutorialOpen] = useState(false);
  const [operationBusy, setOperationBusy] = useState(false);

  const [theme, setTheme] = useState<ThemeMode>(() =>
    readStorage("reclaim.theme", "dark", ["dark", "light"]),
  );
  const [surface, setSurface] = useState<SurfaceTone>(() =>
    readStorage("reclaim.surface", "neutral", ["warm", "neutral"]),
  );
  const [accent, setAccent] = useState<AccentTone>(() =>
    readStorage("reclaim.accent", "terracotta", ["terracotta", "indigo", "steel", "teal"]),
  );
  const [locale, setLocale] = useState<AppLocale>(() =>
    readStorage("reclaim.locale", detectSystemLocale(), ["en", "tr"]),
  );
  const [devSimulation, setDevSimulationState] = useState<boolean>(() => isDevSimulation());
  const [simEpoch, setSimEpoch] = useState(0);
  const [demoKeyCopied, setDemoKeyCopied] = useState(false);
  const demoKeyTimerRef = useRef<number | null>(null);
  const summaryReqIdRef = useRef(0);
  const mountedRef = useRef(true);
  const viewContainerRef = useRef<HTMLDivElement>(null);
  const prevRouteRef = useRef<AppRoute>(route);

  const [summary, setSummary] = useState<SystemSummary | null>(null);
  const [summaryLoading, setSummaryLoading] = useState(true);
  const [summaryError, setSummaryError] = useState<string | null>(null);

  useEffect(() => {
    const root = document.documentElement;
    root.dataset.theme = theme;
    root.dataset.surface = surface;
    root.dataset.accent = accent;
    try {
      window.localStorage.setItem("reclaim.theme", theme);
      window.localStorage.setItem("reclaim.surface", surface);
      window.localStorage.setItem("reclaim.accent", accent);
    } catch {
      return;
    }
  }, [theme, surface, accent]);

  useEffect(() => {
    document.documentElement.lang = locale;
    void i18n.changeLanguage(locale);
  }, [locale, i18n]);

  const handleLocaleChange = useCallback((nextLocale: AppLocale) => {
    setLocale(nextLocale);
    try {
      window.localStorage.setItem("reclaim.locale", nextLocale);
    } catch {
      return;
    }
  }, []);

  const loadSummary = useCallback(async () => {
    const reqId = ++summaryReqIdRef.current;
    setSummaryLoading(true);
    setSummaryError(null);
    try {
      const data = await getSystemSummary();
      if (!mountedRef.current || reqId !== summaryReqIdRef.current) {
        return;
      }
      setSummary(data);
    } catch (err) {
      if (!mountedRef.current || reqId !== summaryReqIdRef.current) {
        return;
      }
      setSummaryError(parseIpcError(err).message);
    } finally {
      if (mountedRef.current && reqId === summaryReqIdRef.current) {
        setSummaryLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void loadSummary();
  }, [loadSummary, simEpoch]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (demoKeyTimerRef.current !== null) {
        window.clearTimeout(demoKeyTimerRef.current);
      }
    };
  }, []);

  const handleToggleDevSimulation = (next?: boolean) => {
    if (!DEV_SIMULATION_FEATURE_ENABLED || operationBusy) {
      return;
    }
    const resolved = typeof next === "boolean" ? next : !devSimulation;
    if (resolved === devSimulation) {
      return;
    }
    summaryReqIdRef.current += 1;
    setSummary(null);
    setSummaryError(null);
    setSummaryLoading(true);
    setDevSimulation(resolved);
    setDevSimulationState(resolved);
    setDemoKeyCopied(false);
    setRouteBackupDir("");
    setRoute("home");
    setSimEpoch((prev) => prev + 1);
  };

  const handleCopyDemoKey = async () => {
    if (!DEV_SIMULATION_FEATURE_ENABLED) {
      return;
    }
    try {
      const { MOCK_DEMO_RECOVERY_KEY } = await import("./lib/mockBackend");
      await navigator.clipboard.writeText(MOCK_DEMO_RECOVERY_KEY);
      setDemoKeyCopied(true);
      if (demoKeyTimerRef.current !== null) {
        window.clearTimeout(demoKeyTimerRef.current);
      }
      demoKeyTimerRef.current = window.setTimeout(() => {
        setDemoKeyCopied(false);
        demoKeyTimerRef.current = null;
      }, 1800);
    } catch {
      return;
    }
  };

  const handleResetDemo = () => {
    if (!DEV_SIMULATION_FEATURE_ENABLED || operationBusy) {
      return;
    }
    summaryReqIdRef.current += 1;
    setSummary(null);
    setSummaryError(null);
    setSummaryLoading(true);
    resetMockState();
    setSimEpoch((prev) => prev + 1);
  };

  const navigate = (nextRoute: AppRoute, backupDir?: string) => {
    if (operationBusy) {
      return;
    }
    setRouteBackupDir(backupDir ?? "");
    setRoute(nextRoute);
  };

  const handleWizardExit = () => {
    setOperationBusy(false);
    setRouteBackupDir("");
    setRoute("home");
  };

  const isWizard = route === "backup" || route === "restore";

  const wizardTopControls = (
    <CompactTopControls
      compact
      language={locale}
      onLanguageChange={handleLocaleChange}
      theme={theme}
      onThemeChange={setTheme}
      surface={surface}
      onSurfaceChange={setSurface}
      accent={accent}
      onAccentChange={setAccent}
      onOpenTutorial={() => setTutorialOpen(true)}
      devSimulation={devSimulation}
      onToggleDevSimulation={() => handleToggleDevSimulation()}
      navigationDisabled={operationBusy}
    />
  );

  return (
    <div
      className="flex h-[100dvh] flex-col overflow-hidden"
      style={{ backgroundColor: "var(--bg-app)", color: "var(--ink-1)" }}
    >
      {!isWizard && (
        <TopBar
          route={route}
          osInfo={summary?.os ?? null}
          isElevated={Boolean(summary?.is_elevated)}
          theme={theme}
          surface={surface}
          accent={accent}
          locale={locale}
          onThemeChange={setTheme}
          onSurfaceChange={setSurface}
          onAccentChange={setAccent}
          onLocaleChange={handleLocaleChange}
          onNavigateHome={() => navigate("home")}
          onOpenTutorial={() => setTutorialOpen(true)}
          devSimulation={devSimulation}
          onToggleDevSimulation={() => handleToggleDevSimulation()}
          navigationDisabled={operationBusy}
        />
      )}

      {DEV_SIMULATION_FEATURE_ENABLED && devSimulation && (
        <div
          role="status"
          className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b px-4 py-1.5 text-[12px]"
          style={{
            backgroundColor: "var(--warn-soft)",
            borderColor: "var(--warn-border)",
            color: "var(--warn-fg)",
          }}
        >
          <div className="flex min-w-0 items-center gap-2">
            <span
              className="inline-flex shrink-0 items-center gap-1 rounded-[4px] border px-1.5 py-0.5 text-[11px] font-semibold"
              style={{
                borderColor: "var(--warn-border)",
                color: "var(--warn-fg)",
              }}
            >
              <FlaskConical size={12} aria-hidden="true" />
              {t("devMode.toggle")}
            </span>
            <span className="truncate font-medium">{t("devMode.activeBanner")}</span>
          </div>

          <div className="flex shrink-0 items-center gap-1.5">
            <button
              type="button"
              className="rc-btn rc-btn-xs"
              onClick={() => void handleCopyDemoKey()}
            >
              {demoKeyCopied ? (
                <Check size={12} aria-hidden="true" />
              ) : (
                <Copy size={12} aria-hidden="true" />
              )}
              <span>{demoKeyCopied ? t("devMode.copiedDemoKey") : t("devMode.copyDemoKey")}</span>
            </button>
            <button
              type="button"
              className="rc-btn rc-btn-xs"
              disabled={operationBusy}
              title={operationBusy ? t("app.navigationBusyHint") : undefined}
              onClick={handleResetDemo}
            >
              <RotateCcw size={12} aria-hidden="true" />
              <span>{t("devMode.resetDemo")}</span>
            </button>
            <button
              type="button"
              className="rc-btn rc-btn-xs"
              disabled={operationBusy}
              title={operationBusy ? t("app.navigationBusyHint") : undefined}
              onClick={() => handleToggleDevSimulation(false)}
            >
              <X size={12} aria-hidden="true" />
              <span>{t("devMode.exit")}</span>
            </button>
          </div>
        </div>
      )}

      <div ref={viewContainerRef} className="flex min-h-0 flex-1 flex-col overflow-hidden">
        <Suspense
          fallback={
            <div
              role="status"
              aria-label={t("app.loading")}
              className="flex flex-1 items-center justify-center p-6"
            >
              <div className="w-full max-w-[760px] space-y-3">
                <div className="rc-skeleton h-7 w-52" />
                <div className="rc-skeleton h-20 w-full" />
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  <div className="rc-skeleton h-32 w-full" />
                  <div className="rc-skeleton h-32 w-full" />
                </div>
              </div>
            </div>
          }
        >
          {route === "home" && (
            <HomeView
              key={simEpoch}
              summary={summary}
              loading={summaryLoading}
              error={summaryError}
              onRetry={() => void loadSummary()}
              onRefresh={() => void loadSummary()}
              onOpenTutorial={() => setTutorialOpen(true)}
              onNavigate={navigate}
            />
          )}

          {route === "backup" && (
            <BackupWizard
              key={simEpoch}
              topControls={wizardTopControls}
              onExit={handleWizardExit}
              onBackupFinished={() => void loadSummary()}
              onBusyChange={setOperationBusy}
            />
          )}

          {route === "restore" && (
            <RestoreWizard
              key={simEpoch}
              topControls={wizardTopControls}
              initialBackupDir={routeBackupDir}
              detectedBackups={summary?.detected_backups ?? []}
              currentHardwareSummary={summary?.hardware_summary ?? null}
              drives={summary?.drives}
              onRefreshDrives={() => void loadSummary()}
              refreshingDrives={summaryLoading}
              onExit={handleWizardExit}
              onOpenVerify={(dir) => navigate("verify", dir)}
              onOpenPending={() => navigate("pending")}
              onOpenRollback={() => navigate("rollback")}
              onRestoreFinished={() => void loadSummary()}
              onBusyChange={setOperationBusy}
            />
          )}

          {route === "verify" && (
            <VerifyView
              key={simEpoch}
              initialBackupDir={routeBackupDir}
              detectedBackups={summary?.detected_backups ?? []}
              onRefreshDrives={() => void loadSummary()}
              refreshingDrives={summaryLoading}
              onRestoreBackup={(dir) => navigate("restore", dir)}
              onBusyChange={setOperationBusy}
            />
          )}

          {route === "pending" && (
            <PendingView
              key={simEpoch}
              detectedBackups={summary?.detected_backups ?? []}
              onCountsChanged={() => void loadSummary()}
              onBusyChange={setOperationBusy}
            />
          )}

          {route === "rollback" && (
            <RollbackView
              key={simEpoch}
              onCountsChanged={() => void loadSummary()}
              onBusyChange={setOperationBusy}
            />
          )}
          <RouteFocusSentinel
            route={route}
            containerRef={viewContainerRef}
            prevRouteRef={prevRouteRef}
          />
        </Suspense>
      </div>

      <TutorialModal open={tutorialOpen} onClose={() => setTutorialOpen(false)} />
    </div>
  );
}

export default App;
