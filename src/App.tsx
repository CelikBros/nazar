import { useEffect, useRef, useState, type ReactNode } from "react";
import { invoke } from "@tauri-apps/api/core";
import { detectLanguage, translate, type Language, type TranslationKey } from "./i18n";
import "./App.css";

type ModuleId = "scanner" | "realtime" | "firewall" | "vpn";
type ModuleState = "in_development" | "planned";
type PageId = "home" | "scan";
type HomeStatus = "checking" | "database_required" | "ready" | "offline" | "degraded";
type ScanUiState = "idle" | "selecting" | "running" | "cancellation_requested";
type DatabaseUiState = "idle" | "running";
const RESULT_PREVIEW_LIMIT = 8;

type DashboardSnapshot = {
  productName: string;
  appVersion: string;
  platform: string;
  protectionState: "setup_required";
  threatDatabase: {
    state: "not_installed";
    version: string | null;
    signatureCount: number;
  };
  modules: Array<{ id: ModuleId; state: ModuleState }>;
  activities: Array<{ id: "foundation_ready"; level: "info" }>;
};

type AgentStatus = {
  state: "running" | "unavailable";
  agentVersion: string | null;
  protocolVersion: number | null;
  platform: string | null;
  databaseVersion: string | null;
  signatureCount: number;
  processId: number | null;
  lastError: string | null;
};

type ScanReport = {
  target: string;
  filesSeen: number;
  filesScanned: number;
  bytesScanned: number;
  detections: Array<{
    path: string;
    sha256: string;
    signatureId: string;
    threatName: string;
  }>;
  issues: Array<{
    path: string;
    code: string;
  }>;
  reportTruncated: boolean;
};

type ScanCommandResult = {
  state: "completed" | "agent_rejected" | "cancelled_by_user";
  selectedPath: string | null;
  report: ScanReport | null;
  errorCode: string | null;
};

type ScanStartResult = {
  state: "started" | "cancelled_by_user";
  scanId: string | null;
  selectedPath: string | null;
};

type ScanStatus = {
  scanId: string;
  selectedPath: string;
  state: "running" | "cancellation_requested" | "completed" | "agent_rejected" | "cancelled_by_user" | "failed";
  progress: ScanProgress | null;
  result: ScanCommandResult | null;
  error: string | null;
};

type ScanProgress = {
  scanId: string;
  target: string;
  currentPath: string | null;
  filesSeen: number;
  filesScanned: number;
  bytesScanned: number;
};

type DatabaseStatus = {
  state: "active" | "not_installed" | "error";
  version: string | null;
  releaseSequence: number | null;
  signatureCount: number;
  trustMode: "development";
  publicKeyFingerprint: string;
  lastError: string | null;
};

type DatabaseActivationResult = {
  state: "activated" | "cancelled_by_user" | "rejected";
  selectedPath: string | null;
  summary: {
    version: string;
    releaseSequence: number;
    signatureCount: number;
  } | null;
  error: string | null;
  agentRestartError: string | null;
};

type IconName =
  | "activity"
  | "chevron"
  | "database"
  | "firewall"
  | "home"
  | "lock"
  | "menu"
  | "quarantine"
  | "scan"
  | "settings"
  | "shield"
  | "vpn";

const navigation: Array<{
  id: PageId | "planned";
  labelKey: TranslationKey;
  icon: IconName;
  available: boolean;
}> = [
  { id: "home", labelKey: "navHome", icon: "home", available: true },
  { id: "scan", labelKey: "navScan", icon: "scan", available: true },
  { id: "planned", labelKey: "navProtection", icon: "shield", available: false },
  { id: "planned", labelKey: "navFirewall", icon: "firewall", available: false },
  { id: "planned", labelKey: "navVpn", icon: "vpn", available: false },
  { id: "planned", labelKey: "navQuarantine", icon: "quarantine", available: false },
  { id: "planned", labelKey: "navActivity", icon: "activity", available: false },
];

const moduleContent: Record<
  ModuleId,
  { icon: IconName; nameKey: TranslationKey; descriptionKey: TranslationKey }
> = {
  scanner: {
    icon: "scan",
    nameKey: "moduleScannerName",
    descriptionKey: "moduleScannerDescription",
  },
  realtime: {
    icon: "shield",
    nameKey: "moduleRealtimeName",
    descriptionKey: "moduleRealtimeDescription",
  },
  firewall: {
    icon: "firewall",
    nameKey: "moduleFirewallName",
    descriptionKey: "moduleFirewallDescription",
  },
  vpn: {
    icon: "vpn",
    nameKey: "moduleVpnName",
    descriptionKey: "moduleVpnDescription",
  },
};

const homeStatusContent: Record<
  HomeStatus,
  {
    eyebrowKey: TranslationKey;
    titleKey: TranslationKey;
    descriptionKey: TranslationKey;
    actionHintKey: TranslationKey;
    actionLabelKey: TranslationKey;
    icon: IconName;
  }
> = {
  checking: {
    eyebrowKey: "statusChecking",
    titleKey: "statusCheckingTitle",
    descriptionKey: "statusCheckingDescription",
    actionHintKey: "statusCheckingHint",
    actionLabelKey: "refreshStatus",
    icon: "shield",
  },
  database_required: {
    eyebrowKey: "statusSetupRequired",
    titleKey: "statusDatabaseRequiredTitle",
    descriptionKey: "statusDatabaseRequiredDescription",
    actionHintKey: "statusDatabaseRequiredHint",
    actionLabelKey: "activateDatabase",
    icon: "database",
  },
  ready: {
    eyebrowKey: "statusScanReady",
    titleKey: "statusScanReadyTitle",
    descriptionKey: "statusScanReadyDescription",
    actionHintKey: "statusScanReadyHint",
    actionLabelKey: "selectFileAndScan",
    icon: "scan",
  },
  offline: {
    eyebrowKey: "statusAttention",
    titleKey: "statusOfflineTitle",
    descriptionKey: "statusOfflineDescription",
    actionHintKey: "statusOfflineHint",
    actionLabelKey: "refreshStatus",
    icon: "shield",
  },
  degraded: {
    eyebrowKey: "statusAttention",
    titleKey: "statusDatabaseErrorTitle",
    descriptionKey: "statusDatabaseErrorDescription",
    actionHintKey: "statusDatabaseErrorHint",
    actionLabelKey: "refreshStatus",
    icon: "database",
  },
};

function Icon({ name, size = 20 }: { name: IconName; size?: number }) {
  const paths: Record<IconName, ReactNode> = {
    activity: <path d="M4 18V9m6 9V5m6 13v-6m6 6V3" />,
    chevron: <path d="m9 18 6-6-6-6" />,
    database: (
      <>
        <ellipse cx="12" cy="5" rx="8" ry="3" />
        <path d="M4 5v6c0 1.66 3.58 3 8 3s8-1.34 8-3V5M4 11v6c0 1.66 3.58 3 8 3s8-1.34 8-3v-6" />
      </>
    ),
    firewall: (
      <>
        <path d="M4 4h16v16H4zM4 9h16M4 15h16M9 4v5m6 0v6m-6 0v5m11-8h-5M9 12H4" />
      </>
    ),
    home: <path d="m3 11 9-8 9 8M5 10v10h14V10M9 20v-6h6v6" />,
    lock: (
      <>
        <rect x="5" y="10" width="14" height="11" rx="2" />
        <path d="M8 10V7a4 4 0 0 1 8 0v3" />
      </>
    ),
    menu: <path d="M4 7h16M4 12h16M4 17h16" />,
    quarantine: <path d="M4 7h16M6 7V4h12v3M7 7l1 14h8l1-14M10 11v6m4-6v6" />,
    scan: (
      <>
        <path d="M4 8V4h4m8 0h4v4M4 16v4h4m8 0h4v-4" />
        <circle cx="11" cy="11" r="4" />
        <path d="m14 14 4 4" />
      </>
    ),
    settings: (
      <>
        <circle cx="12" cy="12" r="3" />
        <path d="M19 12a7 7 0 0 0-.1-1l2-1.5-2-3.4-2.4 1A7 7 0 0 0 15 6l-.3-2.6h-4L10.4 6A7 7 0 0 0 9 7.1l-2.4-1-2 3.4 2 1.5a7 7 0 0 0 0 2l-2 1.5 2 3.4 2.4-1a7 7 0 0 0 1.4 1.1l.3 2.6h4L15 18a7 7 0 0 0 1.5-1.1l2.4 1 2-3.4-2-1.5c.1-.3.1-.7.1-1Z" />
      </>
    ),
    shield: <path d="M12 3 4.5 6v5.5c0 4.6 3.2 8 7.5 9.5 4.3-1.5 7.5-4.9 7.5-9.5V6L12 3Zm-3 9h6" />,
    vpn: (
      <>
        <circle cx="12" cy="12" r="9" />
        <path d="M3 12h18M12 3c2.3 2.5 3.5 5.5 3.5 9s-1.2 6.5-3.5 9c-2.3-2.5-3.5-5.5-3.5-9S9.7 5.5 12 3Z" />
      </>
    ),
  };

  return (
    <svg aria-hidden="true" className="icon" fill="none" height={size} viewBox="0 0 24 24" width={size}>
      <g stroke="currentColor" strokeLinecap="round" strokeLinejoin="round" strokeWidth="1.7">
        {paths[name]}
      </g>
    </svg>
  );
}

function BrandMark({ large = false }: { large?: boolean }) {
  return (
    <div className={`brand-mark ${large ? "brand-mark--large" : ""}`}>
      <Icon name="shield" size={large ? 30 : 22} />
    </div>
  );
}

function App() {
  const [language, setLanguage] = useState<Language>(detectLanguage);
  const [snapshot, setSnapshot] = useState<DashboardSnapshot | null>(null);
  const [agentStatus, setAgentStatus] = useState<AgentStatus | null>(null);
  const [databaseStatus, setDatabaseStatus] = useState<DatabaseStatus | null>(null);
  const [activePage, setActivePage] = useState<PageId>("home");
  const [scanState, setScanState] = useState<ScanUiState>("idle");
  const [activeScanId, setActiveScanId] = useState<string | null>(null);
  const [activeScanPath, setActiveScanPath] = useState<string | null>(null);
  const [activeScanProgress, setActiveScanProgress] = useState<ScanProgress | null>(null);
  const [scanResult, setScanResult] = useState<ScanCommandResult | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [databaseState, setDatabaseState] = useState<DatabaseUiState>("idle");
  const [databaseActivation, setDatabaseActivation] = useState<DatabaseActivationResult | null>(null);
  const [databaseError, setDatabaseError] = useState<string | null>(null);
  const [loadError, setLoadError] = useState(false);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const dashboardRef = useRef<HTMLDivElement>(null);
  const homeTitleRef = useRef<HTMLHeadingElement>(null);
  const scanTitleRef = useRef<HTMLHeadingElement>(null);
  const previousPageRef = useRef<PageId>(activePage);
  const t = (key: TranslationKey, variables?: Record<string, string | number>) =>
    translate(language, key, variables);

  const refreshAgentStatus = () =>
    invoke<AgentStatus>("get_agent_status")
      .then(setAgentStatus)
      .catch((error) =>
        setAgentStatus({
          state: "unavailable",
          agentVersion: null,
          protocolVersion: null,
          platform: null,
          databaseVersion: null,
          signatureCount: 0,
          processId: null,
          lastError: formatInvokeError(error, t("unknownApplicationError")),
        }),
      );

  const refreshDatabaseStatus = () =>
    invoke<DatabaseStatus>("get_database_status")
      .then(setDatabaseStatus)
      .catch((error) =>
        setDatabaseStatus({
          state: "error",
          version: null,
          releaseSequence: null,
          signatureCount: 0,
          trustMode: "development",
          publicKeyFingerprint: t("unknownValue"),
          lastError: formatInvokeError(error, t("unknownApplicationError")),
        }),
      );

  const startScan = async (target: "file" | "folder") => {
    setScanState("selecting");
    setScanError(null);

    try {
      const command = target === "file" ? "pick_file_and_start_scan" : "pick_folder_and_start_scan";
      const result = await invoke<ScanStartResult>(command);
      if (result.state === "cancelled_by_user" || !result.scanId || !result.selectedPath) {
        setScanResult({
          state: "cancelled_by_user",
          selectedPath: null,
          report: null,
          errorCode: null,
        });
        setScanState("idle");
        return;
      }

      setScanResult(null);
      setActiveScanId(result.scanId);
      setActiveScanPath(result.selectedPath);
      setActiveScanProgress(null);
      setScanState("running");
      setActivePage("scan");
    } catch (error) {
      setScanError(formatInvokeError(error, t("unknownApplicationError")));
      setActivePage("scan");
      setScanState("idle");
    }
  };

  const cancelScan = async () => {
    if (!activeScanId) return;

    try {
      const requested = await invoke<boolean>("cancel_active_scan", { scanId: activeScanId });
      if (requested) setScanState("cancellation_requested");
    } catch (error) {
      setScanError(formatInvokeError(error, t("unknownApplicationError")));
    }
  };

  const activateDatabasePackage = async () => {
    setDatabaseState("running");
    setDatabaseError(null);

    try {
      const result = await invoke<DatabaseActivationResult>("pick_database_package_and_activate");
      setDatabaseActivation(result);
      await refreshDatabaseStatus();
      await refreshAgentStatus();
    } catch (error) {
      setDatabaseError(formatInvokeError(error, t("unknownApplicationError")));
    } finally {
      setDatabaseState("idle");
    }
  };

  useEffect(() => {
    let active = true;
    invoke<DashboardSnapshot>("get_dashboard_snapshot")
      .then((result) => active && setSnapshot(result))
      .catch(() => active && setLoadError(true));
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    void refreshAgentStatus();
    void refreshDatabaseStatus();
    const interval = window.setInterval(() => void refreshAgentStatus(), 10_000);
    return () => window.clearInterval(interval);
  }, []);

  useEffect(() => {
    if (!sidebarOpen) return;

    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key === "Escape") setSidebarOpen(false);
    };
    window.addEventListener("keydown", closeOnEscape);
    return () => window.removeEventListener("keydown", closeOnEscape);
  }, [sidebarOpen]);

  useEffect(() => {
    if (!activeScanId) return;

    let disposed = false;
    let timeoutId: number | undefined;
    const poll = async () => {
      let continuePolling = false;
      try {
        const status = await invoke<ScanStatus>("get_scan_status", { scanId: activeScanId });
        if (disposed) return;
        setActiveScanPath(status.selectedPath);
        setActiveScanProgress((current) =>
          scanProgressEquals(current, status.progress) ? current : status.progress,
        );

        if (status.state === "cancellation_requested") {
          setScanState("cancellation_requested");
          continuePolling = true;
        } else if (status.state === "running") {
          continuePolling = true;
        } else {
          if (status.result) setScanResult(status.result);
          if (status.error) setScanError(status.error);
          setActiveScanId(null);
          setActiveScanPath(null);
          setActiveScanProgress(null);
          setScanState("idle");
          void refreshAgentStatus();
        }
      } catch (error) {
        if (disposed) return;
        setScanError(formatInvokeError(error, t("unknownApplicationError")));
        setActiveScanId(null);
        setActiveScanPath(null);
        setActiveScanProgress(null);
        setScanState("idle");
      }

      if (!disposed && continuePolling) {
        timeoutId = window.setTimeout(() => void poll(), 400);
      }
    };

    void poll();
    return () => {
      disposed = true;
      if (timeoutId !== undefined) window.clearTimeout(timeoutId);
    };
  }, [activeScanId]);

  useEffect(() => {
    document.documentElement.lang = language;
    window.localStorage.setItem("ergenekon.language", language);
  }, [language]);

  useEffect(() => {
    if (previousPageRef.current === activePage) return;
    previousPageRef.current = activePage;
    dashboardRef.current?.scrollTo({ top: 0 });
    const title = activePage === "home" ? homeTitleRef.current : scanTitleRef.current;
    title?.focus({ preventScroll: true });
  }, [activePage]);

  if (loadError) {
    return (
      <main className="center-screen" role="alert">
        <BrandMark large />
        <h1>{t("startupErrorTitle")}</h1>
        <p>{t("startupError")}</p>
        <small>{t("startupErrorHint")}</small>
      </main>
    );
  }

  if (!snapshot) {
    return (
      <main aria-live="polite" className="center-screen" role="status">
        <BrandMark large />
        <p className="loading-label">{t("loading")}</p>
        <div className="loading-line" aria-hidden="true" />
      </main>
    );
  }

  const databaseReady =
    databaseStatus?.state === "active" && databaseStatus.signatureCount > 0;
  const agentDatabaseReady =
    agentStatus?.state === "running" &&
    agentStatus.signatureCount > 0 &&
    typeof databaseStatus?.version === "string" &&
    agentStatus.databaseVersion === databaseStatus.version &&
    agentStatus.signatureCount === databaseStatus.signatureCount;
  const homeStatus: HomeStatus =
    !agentStatus || !databaseStatus
      ? "checking"
      : agentStatus.state !== "running"
        ? "offline"
        : databaseStatus.state === "error"
          ? "degraded"
          : !databaseReady
            ? "database_required"
            : agentDatabaseReady
              ? "ready"
              : "degraded";
  const homeContent = homeStatusContent[homeStatus];
  const scanAvailable = homeStatus === "ready";

  const runHomeAction = () => {
    if (homeStatus === "ready") {
      void startScan("file");
    } else if (homeStatus === "offline" || homeStatus === "degraded") {
      void Promise.all([refreshAgentStatus(), refreshDatabaseStatus()]);
    } else if (homeStatus === "database_required") {
      void activateDatabasePackage();
    }
  };

  return (
    <div className="app-shell">
      <aside className={`sidebar ${sidebarOpen ? "sidebar--open" : ""}`} id="primary-navigation">
        <div className="brand">
          <BrandMark />
          <div>
            <strong>{snapshot.productName}</strong>
            <span>{t("appSubtitle")}</span>
          </div>
        </div>

        <nav aria-label={t("securityCenter")} className="navigation">
          {navigation.map((item) => {
            const isActive = item.available && item.id === activePage;
            return (
              <button
                aria-current={isActive ? "page" : undefined}
                className={`navigation__item ${isActive ? "navigation__item--active" : ""}`}
                disabled={!item.available}
                key={item.labelKey}
                onClick={() => {
                  if (item.id === "home" || item.id === "scan") {
                    setActivePage(item.id);
                    setSidebarOpen(false);
                  }
                }}
                type="button"
              >
                <Icon name={item.icon} />
                <span>{t(item.labelKey)}</span>
                {!item.available && <small>{t("comingSoon")}</small>}
              </button>
            );
          })}
        </nav>

        <div className="sidebar__footer">
          <div className="secure-runtime">
            <Icon name="lock" size={16} />
            <span>{t("unprivilegedInterface")}</span>
          </div>
          <span>v{snapshot.appVersion} · {snapshot.platform}</span>
        </div>
      </aside>

      {sidebarOpen && (
        <button
          aria-label={t("closeMenu")}
          className="sidebar-backdrop"
          onClick={() => setSidebarOpen(false)}
          type="button"
        />
      )}

      <main className="workspace">
        <header className="topbar">
          <button
            aria-controls="primary-navigation"
            aria-expanded={sidebarOpen}
            aria-label={t(sidebarOpen ? "closeMenu" : "openMenu")}
            className="icon-button menu-button"
            onClick={() => setSidebarOpen((open) => !open)}
            type="button"
          >
            <Icon name="menu" />
          </button>
          <div className="topbar__copy">
            <span>{t("securityCenter")}</span>
            <strong>{t(activePage === "scan" ? "scanWorkspace" : "overview")}</strong>
          </div>
          <div
            aria-live="polite"
            className={`runtime-status runtime-status--${agentStatus?.state ?? "checking"}`}
            role="status"
          >
            <span className="runtime-status__dot" />
            <div>
              <span>{t("agentStatus")}</span>
              <strong>
                {!agentStatus
                  ? t("agentChecking")
                  : agentStatus.state === "running"
                    ? t("agentOnline")
                    : t("agentOffline")}
              </strong>
            </div>
          </div>
          <div className="language-switch" aria-label="Language / Dil" role="group">
            {(["tr", "en"] as const).map((option) => (
              <button
                aria-pressed={language === option}
                className={language === option ? "language-switch__active" : ""}
                key={option}
                onClick={() => setLanguage(option)}
                type="button"
              >
                {option.toUpperCase()}
              </button>
            ))}
          </div>
        </header>

        <div className={`dashboard dashboard--${activePage}`} ref={dashboardRef}>
          <section
            aria-labelledby="protection-title"
            className={`hero hero--${homeStatus} home-only`}
          >
            <div className="hero__content">
              <div className="hero__eyebrow">
                <span className="status-dot" />
                {t(homeContent.eyebrowKey)}
              </div>
              <h1 id="protection-title" ref={homeTitleRef} tabIndex={-1}>
                {t(homeContent.titleKey)}
              </h1>
              <p>{t(homeContent.descriptionKey)}</p>
              <div className="milestone-note">
                <div className="milestone-note__icon">
                  <Icon name={homeContent.icon} size={18} />
                </div>
                <div>
                  <span>{t("recommendedAction")}</span>
                  <strong>{t(homeContent.actionHintKey)}</strong>
                </div>
                <button
                  className="primary-action"
                  disabled={
                    homeStatus === "checking" ||
                    scanState !== "idle" ||
                    databaseState === "running"
                  }
                  onClick={runHomeAction}
                  type="button"
                >
                  {databaseState === "running"
                    ? t("databaseActivating")
                    : scanState === "selecting"
                      ? t("scanStarting")
                      : scanState === "running"
                        ? t("scanning")
                        : scanState === "cancellation_requested"
                          ? t("scanCancellationRequested")
                          : t(homeContent.actionLabelKey)}
                </button>
              </div>
            </div>
            <div className="hero-shield" aria-hidden="true">
              <div className="hero-shield__ring hero-shield__ring--outer" />
              <div className="hero-shield__ring hero-shield__ring--inner" />
              <div className="hero-shield__core"><Icon name="shield" size={48} /></div>
            </div>
          </section>

          {activePage === "scan" && (
            <section className="section scan-workspace" aria-labelledby="scan-title">
              <div className="section-heading">
                <div>
                  <span>{t("firstCapability")}</span>
                  <h1 id="scan-title" ref={scanTitleRef} tabIndex={-1}>
                    {t("scanWorkspaceTitle")}
                  </h1>
                </div>
                <button
                  className="secondary-action"
                  disabled={scanState !== "idle"}
                  onClick={() => void refreshAgentStatus()}
                  type="button"
                >
                  {t("refreshAgent")}
                </button>
              </div>

              <div className="scan-grid">
                <section aria-labelledby="agent-status-title" className="panel scan-panel">
                  <div className="panel__header">
                    <div>
                      <span>{t("agentStatus")}</span>
                      <h2 id="agent-status-title">
                        {!agentStatus
                          ? t("agentChecking")
                          : agentStatus.state === "running"
                            ? t("agentOnline")
                            : t("agentOffline")}
                      </h2>
                    </div>
                    <span
                      className={`agent-indicator agent-indicator--${agentStatus?.state ?? "unavailable"}`}
                    />
                  </div>
                  <p>{t("scanWorkspaceIntro")}</p>
                  <div className="scan-stats">
                    <div>
                      <strong>{agentStatus?.agentVersion ?? "—"}</strong>
                      <span>{t("agentVersion")}</span>
                    </div>
                    <div>
                      <strong>{agentStatus?.signatureCount.toLocaleString(language) ?? "0"}</strong>
                      <span>{t("knownSignatures")}</span>
                    </div>
                    <div>
                      <strong>{agentStatus?.databaseVersion ?? "—"}</strong>
                      <span>{t("databaseVersion")}</span>
                    </div>
                  </div>
                  {agentStatus?.lastError && (
                    <p className="inline-error" role="alert">{agentStatus.lastError}</p>
                  )}
                </section>

                <section
                  aria-busy={scanState !== "idle"}
                  aria-labelledby="scan-result-title"
                  className="panel scan-panel"
                >
                  <div className="panel__header">
                    <div>
                      <span>{t("lastScan")}</span>
                      <h2 aria-live="polite" id="scan-result-title">
                        {scanResultTitle(scanResult, t)}
                      </h2>
                    </div>
                    <Icon name="scan" size={20} />
                  </div>

                  <div className="scan-actions">
                    <button
                      className="wide-action"
                      disabled={
                        !scanAvailable || scanState !== "idle" || databaseState === "running"
                      }
                      onClick={() => void startScan("file")}
                      type="button"
                    >
                      {t("selectFileAndScan")}
                    </button>
                    <button
                      className="secondary-action"
                      disabled={
                        !scanAvailable || scanState !== "idle" || databaseState === "running"
                      }
                      onClick={() => void startScan("folder")}
                      type="button"
                    >
                      {t("selectFolderAndScan")}
                    </button>
                  </div>

                  {!scanAvailable && (
                    <p className="inline-warning">
                      {homeStatus === "checking"
                        ? t("statusCheckingHint")
                        : homeStatus === "offline"
                          ? t("statusOfflineHint")
                          : homeStatus === "degraded"
                            ? t("statusDatabaseErrorHint")
                            : t("databaseRequiredForScan")}
                    </p>
                  )}

                  {activeScanPath && scanState !== "idle" && (
                    <div className="scan-live-status">
                      <div>
                        <strong aria-live="polite" role="status">
                          {scanState === "cancellation_requested"
                            ? t("scanCancellationRequested")
                            : t("scanInProgress")}
                        </strong>
                        <code>{activeScanProgress?.currentPath ?? activeScanPath}</code>
                        {activeScanProgress && (
                          <span className="scan-live-metrics">
                            {t("filesSeen")}: {activeScanProgress.filesSeen.toLocaleString(language)} · {t("filesScanned")}: {activeScanProgress.filesScanned.toLocaleString(language)} · {t("bytesScanned")}: {formatBytes(activeScanProgress.bytesScanned, language)}
                          </span>
                        )}
                      </div>
                      <button
                        className="secondary-action"
                        disabled={scanState === "cancellation_requested"}
                        onClick={() => void cancelScan()}
                        type="button"
                      >
                        {t("cancelScan")}
                      </button>
                    </div>
                  )}

                  <div>
                    {scanError && <p className="inline-error" role="alert">{scanError}</p>}
                    {!scanError && !scanResult && <p>{t("noScanYet")}</p>}
                    {!scanError && scanResult && renderScanResult(scanResult, language, t)}
                  </div>
                </section>
              </div>
            </section>
          )}

          <section className="section home-only" aria-labelledby="modules-title">
            <div className="section-heading">
              <div>
                <span>{t("productLayers")}</span>
                <h2 id="modules-title">{t("protectionModules")}</h2>
              </div>
              <span className="section-heading__meta">{t("moduleCount", { count: snapshot.modules.length })}</span>
            </div>

            <div className="module-grid">
              {snapshot.modules.map((module) => {
                const content = moduleContent[module.id];
                return (
                  <article className="module-card" key={module.id}>
                    <div className={`module-card__icon module-card__icon--${module.state}`}>
                      <Icon name={content.icon} size={22} />
                    </div>
                    <div className="module-card__body">
                      <h3>{t(content.nameKey)}</h3>
                      <p>{t(content.descriptionKey)}</p>
                    </div>
                    <span className={`state-badge state-badge--${module.state}`}>
                      {t(module.state === "in_development" ? "stateFoundation" : "statePlanned")}
                    </span>
                  </article>
                );
              })}
            </div>
          </section>

          <div className="lower-grid home-only">
            <section
              aria-busy={databaseState === "running"}
              aria-labelledby="database-title"
              className="panel database-panel"
            >
              <div className="panel__icon"><Icon name="database" size={22} /></div>
              <div className="panel__content">
                <span>{t("threatDatabase")}</span>
                <h2 id="database-title">{databaseStatusTitle(databaseStatus, t)}</h2>
                <p className="database-description">{t("databaseDescription")}</p>
                {databaseStatus && (
                  <details className="diagnostic-details">
                    <summary>{t("technicalDetails")}</summary>
                    <small className="trust-note">
                      {t("databaseTrustNote", {
                        fingerprint: databaseStatus.publicKeyFingerprint,
                      })}
                    </small>
                  </details>
                )}
                <div className="database-stats">
                  <div>
                    <strong>
                      {(databaseStatus?.signatureCount ?? snapshot.threatDatabase.signatureCount).toLocaleString(language)}
                    </strong>
                    <span>{t("activeSignatures")}</span>
                  </div>
                  <div>
                    <strong>{databaseStatus?.version ?? snapshot.threatDatabase.version ?? "—"}</strong>
                    <span>{t("databaseVersion")}</span>
                  </div>
                </div>
                <button
                  className="wide-action wide-action--compact"
                  disabled={databaseState === "running" || scanState !== "idle"}
                  onClick={activateDatabasePackage}
                  type="button"
                >
                  {databaseState === "running" ? t("databaseActivating") : t("activateDatabase")}
                </button>
                {databaseActivation && renderDatabaseActivation(databaseActivation, language, t)}
                {databaseError && <p className="inline-error" role="alert">{databaseError}</p>}
                {databaseStatus?.lastError && <p className="inline-error" role="alert">{databaseStatus.lastError}</p>}
              </div>
            </section>

            <section className="panel activity-panel" aria-labelledby="activity-title">
              <div className="panel__header">
                <div>
                  <span>{t("localLog")}</span>
                  <h2 id="activity-title">{t("recentActivity")}</h2>
                </div>
                <Icon name="activity" size={20} />
              </div>
              <div className="activity-list">
                {snapshot.activities.map((activity) => (
                  <article className="activity-item" key={activity.id}>
                    <span className="activity-item__marker" />
                    <div>
                      <strong>{t("activityFoundationTitle")}</strong>
                      <p>{t("activityFoundationDescription")}</p>
                    </div>
                    <Icon name="chevron" size={16} />
                  </article>
                ))}
              </div>
            </section>
          </div>
        </div>
      </main>
    </div>
  );
}

type TranslateFn = (key: TranslationKey, variables?: Record<string, string | number>) => string;

function databaseStatusTitle(status: DatabaseStatus | null, t: TranslateFn): string {
  if (!status) return t("databaseChecking");
  if (status.state === "active") return t("databaseActive");
  if (status.state === "error") return t("databaseErrorTitle");
  return t("databaseNotInstalled");
}

function renderDatabaseActivation(
  result: DatabaseActivationResult,
  language: Language,
  t: TranslateFn,
): ReactNode {
  if (result.state === "cancelled_by_user") {
    return <p>{t("databaseActivationCancelled")}</p>;
  }

  if (result.state === "rejected") {
    return <p className="inline-error" role="alert">{result.error ?? t("databaseActivationRejected")}</p>;
  }

  if (!result.summary) return null;

  return (
    <div className="activation-summary">
      <p className="inline-success" role="status">{t("databaseActivationSucceeded")}</p>
      {result.agentRestartError && (
        <p className="inline-warning" role="alert">
          {t("databaseAgentRestartFailed", { error: result.agentRestartError })}
        </p>
      )}
      <div className="scan-stats">
        <div>
          <strong>{result.summary.version}</strong>
          <span>{t("databaseVersion")}</span>
        </div>
        <div>
          <strong>{result.summary.releaseSequence.toLocaleString(language)}</strong>
          <span>{t("releaseSequence")}</span>
        </div>
        <div>
          <strong>{result.summary.signatureCount.toLocaleString(language)}</strong>
          <span>{t("activeSignatures")}</span>
        </div>
      </div>
    </div>
  );
}

function scanResultTitle(result: ScanCommandResult | null, t: TranslateFn): string {
  if (!result) return t("noScanYet");
  if (result.state === "cancelled_by_user") return t("scanCancelled");
  if (result.state === "agent_rejected") return t("scanRejected");
  const detectionCount = result.report?.detections.length ?? 0;
  return detectionCount > 0
    ? t(
        detectionCount === 1 ? "scanCompletedDetectionOne" : "scanCompletedDetectionMany",
        { count: detectionCount },
      )
    : t("scanCompletedNoKnownMatch");
}

function renderScanResult(
  result: ScanCommandResult,
  language: Language,
  t: TranslateFn,
): ReactNode {
  if (result.state === "cancelled_by_user") {
    return <p>{result.selectedPath ? t("scanCancelledDescription") : t("scanPickerCancelledDescription")}</p>;
  }

  if (result.state === "agent_rejected") {
    return (
      <p className="inline-error">
        {t("scanRejectedDescription")} {result.errorCode && `${t("errorCode")}: ${result.errorCode}`}
      </p>
    );
  }

  if (!result.report) return null;

  const report = result.report;
  return (
    <div className="scan-result">
      <div className="path-row">
        <span>{t("path")}</span>
        <code>{result.selectedPath ?? report.target}</code>
      </div>
      <div className="scan-stats">
        <div>
          <strong>{report.filesSeen.toLocaleString(language)}</strong>
          <span>{t("filesSeen")}</span>
        </div>
        <div>
          <strong>{report.filesScanned.toLocaleString(language)}</strong>
          <span>{t("filesScanned")}</span>
        </div>
        <div>
          <strong>{formatBytes(report.bytesScanned, language)}</strong>
          <span>{t("bytesScanned")}</span>
        </div>
      </div>
      {report.reportTruncated && <p className="inline-warning" role="status">{t("reportTruncated")}</p>}
      {report.detections.length > 0 ? (
        <div className="result-list result-list--danger">
          <strong>{t("detections")}</strong>
          {report.detections.slice(0, RESULT_PREVIEW_LIMIT).map((detection) => (
            <article key={`${detection.path}-${detection.signatureId}`}>
              <span>{detection.threatName}</span>
              <code>{detection.path}</code>
              <code>{detection.sha256}</code>
            </article>
          ))}
          {report.detections.length > RESULT_PREVIEW_LIMIT && (
            <p className="inline-warning">
              {t("additionalResultsHidden", {
                count: report.detections.length - RESULT_PREVIEW_LIMIT,
              })}
            </p>
          )}
        </div>
      ) : (
        <p className="inline-success" role="status">{t("noKnownMatchDescription")}</p>
      )}
      {report.issues.length > 0 && (
        <div className="result-list">
          <strong>{t("issues")}</strong>
          {report.issues.slice(0, RESULT_PREVIEW_LIMIT).map((issue) => (
            <article key={`${issue.path}-${issue.code}`}>
              <span>{issue.code}</span>
              <code>{issue.path}</code>
            </article>
          ))}
          {report.issues.length > RESULT_PREVIEW_LIMIT && (
            <p className="inline-warning">
              {t("additionalResultsHidden", {
                count: report.issues.length - RESULT_PREVIEW_LIMIT,
              })}
            </p>
          )}
        </div>
      )}
    </div>
  );
}

function formatBytes(bytes: number, language: Language): string {
  return new Intl.NumberFormat(language, {
    maximumFractionDigits: 1,
    style: "unit",
    unit: "byte",
    unitDisplay: "short",
  }).format(bytes);
}

function scanProgressEquals(left: ScanProgress | null, right: ScanProgress | null): boolean {
  if (left === right) return true;
  if (!left || !right) return false;

  return (
    left.scanId === right.scanId &&
    left.target === right.target &&
    left.currentPath === right.currentPath &&
    left.filesSeen === right.filesSeen &&
    left.filesScanned === right.filesScanned &&
    left.bytesScanned === right.bytesScanned
  );
}

function formatInvokeError(error: unknown, fallback: string): string {
  if (typeof error === "string") return error;
  if (error instanceof Error) return error.message;
  return fallback;
}

export default App;
