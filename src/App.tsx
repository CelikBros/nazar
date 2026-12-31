import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode, type RefObject } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  detectLanguage,
  LANGUAGE_STORAGE_KEY,
  translate,
  type Language,
  type TranslationKey,
} from "./i18n";
import {
  productAreas,
  roadmapModules,
  roadmapPhases,
  type ProductAreaId,
  type RoadmapModuleId,
  type RoadmapModuleState,
  type RoadmapPhaseId,
  type RoadmapPhaseState,
} from "./productRoadmap";
import {
  RESULT_INITIAL_COUNT,
  initialVisibleResultCount,
  nextVisibleResultCount,
  remainingResultCount,
} from "./resultPagination.js";
import { groupCoverageIssues, scanHeadline } from "./scanHeadline.js";
import {
  coverageClasses,
  coverageIssueKeys,
  coverageSourceKeys,
  engineNameKeys,
  engineStateKeys,
  engineStatusKeys,
  type ContentEngineHealth,
  type CoverageIssueCode,
  type ScanReport,
  type SignatureSource,
} from "./scanReport";
import {
  ConsentWindow,
  SignaturePanel,
  WithdrawWindow,
  formatDate,
  signatureLineText,
  signatureText,
  useSignatureUpdates,
} from "./SignaturePanel";
import {
  answerOrder,
  consentOffer,
  homeNotice,
  reportSignatures,
  type LastScan,
} from "./signatureView.js";
import nazarMarkUrl from "../assets/brand/nazar-mark.svg";
import "./App.css";

type ModuleId = "scanner" | "realtime" | "firewall" | "vpn";
type ModuleState = "in_development" | "planned";
type PageId = "home" | "scan" | ProductAreaId | "roadmap";
type HomeStatus =
  | "checking"
  | "engine_checking"
  | "database_required"
  | "ready"
  | "offline"
  | "degraded"
  | "engine_not_configured"
  | "engine_unavailable"
  | "no_signatures";
type ReadinessState = "checking" | "ready" | "warning" | "error";
type Tone = "ready" | "warning" | "error" | "neutral";
type ScanUiState = "idle" | "selecting" | "queued" | "running" | "cancellation_requested";
type DatabaseUiState = "idle" | "running";
type DatabaseTrustMode = "development_demo" | "preview" | "stable";
type AgentErrorCode =
  | "agent_busy"
  | "unauthorized"
  | "unsupported_protocol"
  | "invalid_request"
  | "invalid_path"
  | "frame_too_large"
  | "scan_cancelled"
  | "scan_failed"
  | "scan_limit_exceeded"
  | "scan_timed_out"
  | "signature_generation_gone";

type DashboardSnapshot = {
  productName: string;
  appVersion: string;
  buildId: string;
  releaseChannel: "development" | "preview" | "stable";
  buildProfile: "debug" | "release";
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
  databaseReleaseSequence: number | null;
  databasePackageSha256: string | null;
  signatureCount: number;
  contentEngine: ContentEngineHealth | null;
  processId: number | null;
  lastError: string | null;
};

type ResultListKind = "detections" | "issues";

type ResultPaginationState = {
  report: ScanReport;
  visibleDetections: number;
  visibleIssues: number;
  focusTarget: ResultListKind | null;
};

type ScanCommandResult = {
  state: "completed" | "agent_rejected" | "cancelled_by_user" | "timed_out";
  selectedPath: string | null;
  report: ScanReport | null;
  errorCode: AgentErrorCode | null;
  databaseTrustMode: DatabaseTrustMode | null;
  developmentFixture: boolean;
};

type ScanStartResult = {
  state: "started" | "cancelled_by_user";
  scanId: string | null;
  selectedPath: string | null;
};

type ScanStatus = {
  scanId: string;
  selectedPath: string;
  state: "queued" | "running" | "cancellation_requested" | "completed" | "agent_rejected" | "cancelled_by_user" | "timed_out" | "failed";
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
  packageSha256: string | null;
  signatureCount: number;
  trustMode: DatabaseTrustMode;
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
    packageSha256: string;
  } | null;
  error: string | null;
  agentRestartError: string | null;
};

type DevelopmentFixtureScanStartResult = {
  databaseActivation: DatabaseActivationResult;
  scan: ScanStartResult | null;
  scanError: string | null;
};

type IconName =
  | "activity"
  | "alert"
  | "check"
  | "chevron"
  | "database"
  | "exclamation"
  | "firewall"
  | "home"
  | "lock"
  | "menu"
  | "neutral"
  | "planned"
  | "progress"
  | "quarantine"
  | "roadmap"
  | "scan"
  | "shield"
  | "sparkles"
  | "vpn";

/** An area is planned while none of its modules can be used yet. */
const navigationAreas = productAreas.map((area) => ({
  ...area,
  planned: area.moduleIds.every((moduleId) => {
    const state = roadmapModules.find((module) => module.id === moduleId)?.state;
    return state !== undefined && isPlannedState(state);
  }),
}));

function isPlannedState(state: RoadmapModuleState): boolean {
  return state === "planned" || state === "next" || state === "scope";
}

type ThemeChoice = "system" | "light" | "dark";

const THEME_STORAGE_KEY = "nazar.theme";
const themeOptions: ReadonlyArray<{ id: ThemeChoice; labelKey: TranslationKey }> = [
  { id: "system", labelKey: "themeSystem" },
  { id: "light", labelKey: "themeLight" },
  { id: "dark", labelKey: "themeDark" },
];

function savedTheme(): ThemeChoice {
  const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
  return saved === "light" || saved === "dark" ? saved : "system";
}

const roadmapPhaseStateKeys: Record<RoadmapPhaseState, TranslationKey> = {
  completed: "roadmapPhaseCompleted",
  in_progress: "roadmapPhaseInProgress",
  next: "roadmapPhaseNext",
  planned: "roadmapPhasePlanned",
};

const roadmapModuleStateKeys: Record<RoadmapModuleState, TranslationKey> = {
  verified: "roadmapModuleVerified",
  available_preview: "roadmapModuleAvailablePreview",
  in_progress: "roadmapModuleInProgress",
  next: "roadmapModuleNext",
  planned: "roadmapModulePlanned",
  scope: "roadmapModuleScope",
};

const homeStatusContent: Record<
  HomeStatus,
  {
    eyebrowKey: TranslationKey;
    titleKey: TranslationKey;
    descriptionKey: TranslationKey;
    actionLabelKey: TranslationKey;
  }
> = {
  checking: {
    eyebrowKey: "statusChecking",
    titleKey: "statusCheckingTitle",
    descriptionKey: "statusCheckingDescription",
    actionLabelKey: "statusChecking",
  },
  engine_checking: {
    eyebrowKey: "statusEngineChecking",
    titleKey: "statusEngineCheckingTitle",
    descriptionKey: "statusEngineCheckingDescription",
    actionLabelKey: "statusEngineChecking",
  },
  engine_unavailable: {
    eyebrowKey: "statusEngineUnavailable",
    titleKey: "statusEngineUnavailableTitle",
    descriptionKey: "statusEngineUnavailableDescription",
    actionLabelKey: "recheckEngine",
  },
  engine_not_configured: {
    eyebrowKey: "statusEngineNotConfigured",
    titleKey: "statusEngineNotConfiguredTitle",
    descriptionKey: "developmentManualScanBoundary",
    actionLabelKey: "runHarmlessTestScan",
  },
  no_signatures: {
    eyebrowKey: "engineStateNoSignatures",
    titleKey: "sigHomeNoneTitle",
    descriptionKey: "sigStateNone",
    actionLabelKey: "sigOpen",
  },
  database_required: {
    eyebrowKey: "statusSetupRequired",
    titleKey: "statusDatabaseRequiredTitle",
    descriptionKey: "statusDatabaseRequiredDescription",
    actionLabelKey: "selectDatabasePackage",
  },
  ready: {
    eyebrowKey: "statusScanReady",
    titleKey: "statusScanReadyTitle",
    descriptionKey: "statusScanReadyDescription",
    actionLabelKey: "openScan",
  },
  offline: {
    eyebrowKey: "statusAttention",
    titleKey: "statusOfflineTitle",
    descriptionKey: "statusOfflineDescription",
    actionLabelKey: "refreshStatus",
  },
  degraded: {
    eyebrowKey: "statusAttention",
    titleKey: "statusDatabaseErrorTitle",
    descriptionKey: "statusDatabaseErrorDescription",
    actionLabelKey: "refreshStatus",
  },
};

function Icon({
  className = "",
  name,
  size = 20,
}: {
  className?: string;
  name: IconName;
  size?: number;
}) {
  const paths: Record<IconName, ReactNode> = {
    activity: <path d="M4 18V9m6 9V5m6 13v-6m6 6V3" />,
    alert: <path d="M12 4 2.8 20h18.4L12 4Zm0 6v4.5m0 2.7v.1" />,
    check: (
      <>
        <circle cx="12" cy="12" r="9" />
        <path d="m8 12.3 2.7 2.7L16 9.6" />
      </>
    ),
    chevron: <path d="m9 18 6-6-6-6" />,
    database: (
      <>
        <ellipse cx="12" cy="5" rx="8" ry="3" />
        <path d="M4 5v6c0 1.66 3.58 3 8 3s8-1.34 8-3V5M4 11v6c0 1.66 3.58 3 8 3s8-1.34 8-3v-6" />
      </>
    ),
    exclamation: (
      <>
        <circle cx="12" cy="12" r="9" />
        <path d="M12 7.5v5m0 3.4v.1" />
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
    neutral: (
      <>
        <circle cx="12" cy="12" r="9" />
        <path d="M8.5 12h7" />
      </>
    ),
    planned: <circle cx="12" cy="12" r="9" strokeDasharray="3 3.28" />,
    progress: (
      <>
        <circle cx="12" cy="12" r="9" />
        <path d="M12 7v5l3.2 2" />
      </>
    ),
    quarantine: <path d="M4 7h16M6 7V4h12v3M7 7l1 14h8l1-14M10 11v6m4-6v6" />,
    roadmap: <path d="M5 6h14M5 12h9M5 18h12" />,
    scan: (
      <>
        <path d="M4 8V4h4m8 0h4v4M4 16v4h4m8 0h4v-4" />
        <circle cx="11" cy="11" r="4" />
        <path d="m14 14 4 4" />
      </>
    ),
    shield: <path d="M12 3 4.5 6v5.5c0 4.6 3.2 8 7.5 9.5 4.3-1.5 7.5-4.9 7.5-9.5V6L12 3Zm-3 9h6" />,
    sparkles: (
      <>
        <path d="m12 3 1.25 3.35L16.6 7.6l-3.35 1.25L12 12.2l-1.25-3.35L7.4 7.6l3.35-1.25L12 3Z" />
        <path d="m18.2 13.2.8 2.05 2.05.8-2.05.8-.8 2.05-.8-2.05-2.05-.8 2.05-.8.8-2.05Z" />
        <path d="m5.3 13.8.65 1.65 1.65.65-1.65.65-.65 1.65-.65-1.65-1.65-.65 1.65-.65.65-1.65Z" />
      </>
    ),
    vpn: (
      <>
        <circle cx="12" cy="12" r="9" />
        <path d="M3 12h18M12 3c2.3 2.5 3.5 5.5 3.5 9s-1.2 6.5-3.5 9c-2.3-2.5-3.5-5.5-3.5-9S9.7 5.5 12 3Z" />
      </>
    ),
  };

  return (
    <svg aria-hidden="true" className={`icon ${className}`} fill="none" height={size} viewBox="0 0 24 24" width={size}>
      <g stroke="currentColor" strokeLinecap="round" strokeLinejoin="round" strokeWidth="1.7">
        {paths[name]}
      </g>
    </svg>
  );
}

function BrandMark({ large = false }: { large?: boolean }) {
  return (
    <div className={`brand-mark ${large ? "brand-mark--large" : ""}`}>
      <img
        alt=""
        aria-hidden="true"
        className="brand-mark__symbol"
        draggable={false}
        src={nazarMarkUrl}
      />
    </div>
  );
}

function NavigationItem({
  active,
  icon,
  label,
  onSelect,
  quiet = false,
}: {
  active: boolean;
  icon: IconName;
  label: string;
  onSelect: () => void;
  quiet?: boolean;
}) {
  return (
    <button
      aria-current={active ? "page" : undefined}
      className={`navigation__item ${active ? "navigation__item--active" : ""} ${quiet ? "navigation__item--quiet" : ""}`}
      onClick={onSelect}
      type="button"
    >
      <Icon name={icon} size={16} />
      <span>{label}</span>
    </button>
  );
}

const toneIcons: Record<Tone, IconName> = {
  ready: "check",
  warning: "exclamation",
  error: "alert",
  neutral: "neutral",
};

/** Colour and shape repeat a condition that the text beside the icon states. */
function ToneIcon({ name, size = 16, tone }: { name?: IconName; size?: number; tone: Tone }) {
  return (
    <Icon className={`tone-icon tone-icon--${tone}`} name={name ?? toneIcons[tone]} size={size} />
  );
}

/** A step of the plan: only a passed gate is green, and what does not exist yet stays grey. */
function PlanIcon({ state }: { state: RoadmapPhaseState }) {
  return (
    <ToneIcon
      name={state === "completed" ? "check" : state === "in_progress" ? "progress" : "planned"}
      tone={state === "completed" ? "ready" : "neutral"}
    />
  );
}

/** One capability as a row: its icon, what it is, and its state in words. */
function ModuleRow({
  children,
  heading: Heading,
  id,
  module,
  selected = false,
  t,
}: {
  children?: ReactNode;
  heading: "h2" | "h4";
  id?: string;
  module: (typeof roadmapModules)[number];
  selected?: boolean;
  t: TranslateFn;
}) {
  return (
    <article
      className={`area-module ${isPlannedState(module.state) ? "area-module--planned" : ""} ${selected ? "area-module--selected" : ""}`}
      data-state={module.state}
      id={id}
      tabIndex={selected ? -1 : undefined}
    >
      <Icon name={module.icon} size={18} />
      <div className="area-module__copy">
        <Heading>{t(module.nameKey)}</Heading>
        <p>{t(module.descriptionKey)}</p>
      </div>
      <span className="area-module__state">
        {module.phaseId && `${module.phaseId} · `}
        {t(roadmapModuleStateKeys[module.state])}
      </span>
      {children}
    </article>
  );
}

function toneOf(state: ReadinessState): Tone {
  return state === "checking" ? "neutral" : state;
}

/** A condition is always written out; the dot only repeats it. */
function StatusText({
  children,
  state,
  testId,
}: {
  children: ReactNode;
  state: ReadinessState;
  testId?: string;
}) {
  return (
    <span className={`status-text status-text--${state}`} data-testid={testId}>
      {children}
    </span>
  );
}

function App() {
  const [language, setLanguage] = useState<Language>(detectLanguage);
  const [theme, setTheme] = useState<ThemeChoice>(savedTheme);
  const [snapshot, setSnapshot] = useState<DashboardSnapshot | null>(null);
  const [agentStatus, setAgentStatus] = useState<AgentStatus | null>(null);
  const [databaseStatus, setDatabaseStatus] = useState<DatabaseStatus | null>(null);
  const [activePage, setActivePage] = useState<PageId>("home");
  const [roadmapPhase, setRoadmapPhase] = useState<RoadmapPhaseId>("M4");
  const [roadmapModule, setRoadmapModule] = useState<RoadmapModuleId | null>(null);
  const [scanState, setScanState] = useState<ScanUiState>("idle");
  const [activeScanId, setActiveScanId] = useState<string | null>(null);
  const [activeScanPath, setActiveScanPath] = useState<string | null>(null);
  const [activeScanProgress, setActiveScanProgress] = useState<ScanProgress | null>(null);
  const [scanStartedAt, setScanStartedAt] = useState<number | null>(null);
  const [scanResult, setScanResult] = useState<ScanCommandResult | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [lastScanAt, setLastScanAt] = useState<number | null>(null);
  const [databaseState, setDatabaseState] = useState<DatabaseUiState>("idle");
  const [developmentTestRunning, setDevelopmentTestRunning] = useState(false);
  const [databaseActivation, setDatabaseActivation] = useState<DatabaseActivationResult | null>(null);
  const [databaseError, setDatabaseError] = useState<string | null>(null);
  const [engineError, setEngineError] = useState<string | null>(null);
  const [loadError, setLoadError] = useState(false);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [signatureWindow, setSignatureWindow] = useState<"consent" | "withdraw" | null>(null);
  const agentAnswers = useRef(answerOrder());
  const signatureTitleRef = useRef<HTMLHeadingElement>(null);
  const signaturesWantedRef = useRef(false);
  const activeScanIdRef = useRef<string | null>(null);
  const dashboardRef = useRef<HTMLDivElement>(null);
  const sidebarRef = useRef<HTMLElement>(null);
  const menuButtonRef = useRef<HTMLButtonElement>(null);
  const homeTitleRef = useRef<HTMLHeadingElement>(null);
  const scanTitleRef = useRef<HTMLHeadingElement>(null);
  const areaTitleRef = useRef<HTMLHeadingElement>(null);
  const roadmapTitleRef = useRef<HTMLHeadingElement>(null);
  const roadmapPhaseTitleRef = useRef<HTMLHeadingElement>(null);
  const previousPageRef = useRef<PageId>(activePage);
  const previousRoadmapPhaseRef = useRef<RoadmapPhaseId>(roadmapPhase);
  const t = (key: TranslationKey, variables?: Record<string, string | number>) =>
    translate(language, key, variables);
  const updateActiveScanId = (scanId: string | null) => {
    activeScanIdRef.current = scanId;
    setActiveScanId(scanId);
    setScanStartedAt(scanId ? Date.now() : null);
  };

  const refreshAgentStatus = () => {
    const number = agentAnswers.current.ask();
    const take = (status: AgentStatus) => {
      if (agentAnswers.current.take(number)) setAgentStatus(status);
    };
    return invoke<AgentStatus>("get_agent_status")
      .then(take)
      .catch((error) =>
        take({
          state: "unavailable",
          agentVersion: null,
          protocolVersion: null,
          platform: null,
          databaseVersion: null,
          databaseReleaseSequence: null,
          databasePackageSha256: null,
          signatureCount: 0,
          contentEngine: null,
          processId: null,
          lastError: formatInvokeError(error, t("unknownApplicationError")),
        }),
      );
  };
  const signatureUpdates = useSignatureUpdates(
    () => void refreshAgentStatus(),
    () => {
      // The control that was used may be gone or out of use; the keyboard goes on at the title.
      const used = document.activeElement;
      if (used && used !== document.body && !used.matches(":disabled")) return;
      const title = signatureTitleRef.current ?? homeTitleRef.current ?? scanTitleRef.current;
      title?.focus({ preventScroll: true });
    },
  );

  const refreshDatabaseStatus = () =>
    invoke<DatabaseStatus>("get_database_status")
      .then(setDatabaseStatus)
      .catch((error) =>
        setDatabaseStatus({
          state: "error",
          version: null,
          releaseSequence: null,
          packageSha256: null,
          signatureCount: 0,
          trustMode: "development_demo",
          publicKeyFingerprint: t("unknownValue"),
          lastError: formatInvokeError(error, t("unknownApplicationError")),
        }),
      );

  const refreshAllStatuses = async () => {
    if (isRefreshing) return;
    setIsRefreshing(true);
    try {
      await Promise.all([refreshAgentStatus(), refreshDatabaseStatus()]);
    } finally {
      setIsRefreshing(false);
    }
  };

  const recheckContentEngine = async () => {
    if (isRefreshing) return;
    setIsRefreshing(true);
    setEngineError(null);
    try {
      const status = await invoke<AgentStatus>("recheck_content_engine");
      agentAnswers.current.discard();
      setAgentStatus(status);
    } catch (error) {
      setEngineError(formatInvokeError(error, t("unknownApplicationError")));
    } finally {
      setIsRefreshing(false);
    }
  };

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
          databaseTrustMode: null,
          developmentFixture: false,
        });
        setScanState("idle");
        return;
      }

      setScanResult(null);
      updateActiveScanId(result.scanId);
      setActiveScanPath(result.selectedPath);
      setActiveScanProgress(null);
      setScanState("queued");
      setActivePage("scan");
    } catch (error) {
      setScanError(formatInvokeError(error, t("unknownApplicationError")));
      setActivePage("scan");
      setScanState("idle");
    }
  };

  const cancelScan = async () => {
    if (!activeScanId) return;
    const scanId = activeScanId;

    try {
      const requested = await invoke<boolean>("cancel_active_scan", { scanId });
      if (requested && activeScanIdRef.current === scanId) {
        setScanState("cancellation_requested");
      }
    } catch (error) {
      if (activeScanIdRef.current === scanId) {
        setScanError(formatInvokeError(error, t("unknownApplicationError")));
      }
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

  const startDevelopmentFixtureScan = async () => {
    setDevelopmentTestRunning(true);
    setDatabaseState("running");
    setDatabaseError(null);
    setDatabaseActivation(null);
    setScanError(null);
    setScanResult(null);
    setScanState("selecting");

    try {
      const result = await invoke<DevelopmentFixtureScanStartResult>(
        "start_development_fixture_scan",
      );
      setDatabaseActivation(result.databaseActivation);
      await Promise.all([refreshDatabaseStatus(), refreshAgentStatus()]);
      setActivePage("scan");

      if (result.scanError) {
        setScanError(result.scanError);
      }
      if (!result.scan || !result.scan.scanId || !result.scan.selectedPath) {
        setScanState("idle");
        return;
      }

      updateActiveScanId(result.scan.scanId);
      setActiveScanPath(result.scan.selectedPath);
      setActiveScanProgress(null);
      setScanState("queued");
    } catch (error) {
      setScanError(formatInvokeError(error, t("unknownApplicationError")));
      setActivePage("scan");
      setScanState("idle");
    } finally {
      setDatabaseState("idle");
      setDevelopmentTestRunning(false);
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

  const contentEngineState = agentStatus?.contentEngine?.state ?? null;
  useEffect(() => {
    if (contentEngineState !== "checking") return;
    const interval = window.setInterval(() => void refreshAgentStatus(), 1_500);
    return () => window.clearInterval(interval);
  }, [contentEngineState]);

  useEffect(() => {
    if (!sidebarOpen) return;

    const sidebar = sidebarRef.current;
    const focusable = sidebar
      ? Array.from(sidebar.querySelectorAll<HTMLButtonElement>('button:not([disabled])'))
      : [];
    (focusable.find((element) => element.getAttribute("aria-current") === "page") ?? focusable[0])?.focus();

    const handleSidebarKeyboard = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setSidebarOpen(false);
        return;
      }
      if (event.key !== "Tab" || focusable.length === 0) return;

      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    window.addEventListener("keydown", handleSidebarKeyboard);
    return () => {
      window.removeEventListener("keydown", handleSidebarKeyboard);
      menuButtonRef.current?.focus();
    };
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
        } else if (status.state === "queued") {
          setScanState("queued");
          continuePolling = true;
        } else if (status.state === "running") {
          setScanState("running");
          continuePolling = true;
        } else {
          if (status.result) setScanResult(status.result);
          setLastScanAt(Date.now());
          // A finished scan also clears an earlier failed cancel request, so its result is not hidden.
          setScanError(status.error ?? null);
          updateActiveScanId(null);
          setActiveScanPath(null);
          setActiveScanProgress(null);
          setScanState("idle");
          void refreshAgentStatus();
        }
      } catch (error) {
        if (disposed) return;
        setScanError(formatInvokeError(error, t("unknownApplicationError")));
        updateActiveScanId(null);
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
    window.localStorage.setItem(LANGUAGE_STORAGE_KEY, language);
  }, [language]);

  useLayoutEffect(() => {
    const systemDark = window.matchMedia("(prefers-color-scheme: dark)");
    const applyTheme = () => {
      document.documentElement.dataset.theme =
        theme === "system" ? (systemDark.matches ? "dark" : "light") : theme;
    };
    applyTheme();
    window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    systemDark.addEventListener("change", applyTheme);
    return () => systemDark.removeEventListener("change", applyTheme);
  }, [theme]);

  useEffect(() => {
    if (previousPageRef.current === activePage) return;
    previousPageRef.current = activePage;
    dashboardRef.current?.scrollTo({ top: 0 });
    // The page element is reused between pages, so its own scroll position is reset too.
    dashboardRef.current?.firstElementChild?.scrollTo({ top: 0 });
    if (signaturesWantedRef.current) {
      signaturesWantedRef.current = false;
      signatureTitleRef.current?.focus({ preventScroll: true });
      return;
    }
    const title =
      activePage === "home"
        ? homeTitleRef.current
        : activePage === "scan"
          ? scanTitleRef.current
          : activePage === "roadmap"
            ? roadmapTitleRef.current
            : areaTitleRef.current;
    title?.focus({ preventScroll: true });
  }, [activePage]);

  useEffect(() => {
    if (activePage !== "roadmap" || !roadmapModule) return;
    const card = document.getElementById(`roadmap-module-${roadmapModule}`);
    card?.focus({ preventScroll: true });
    card?.scrollIntoView({ block: "nearest" });
  }, [activePage, roadmapModule]);

  useEffect(() => {
    if (previousRoadmapPhaseRef.current === roadmapPhase) return;
    previousRoadmapPhaseRef.current = roadmapPhase;
    if (activePage !== "roadmap" || roadmapModule) return;
    roadmapPhaseTitleRef.current?.focus({ preventScroll: true });
  }, [activePage, roadmapModule, roadmapPhase]);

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
  const developmentDemoActive =
    databaseReady && databaseStatus?.trustMode === "development_demo";
  const scanIsDevelopmentDemo =
    scanResult?.state === "completed" &&
    scanResult.developmentFixture &&
    scanResult.databaseTrustMode === "development_demo" &&
    Boolean(scanResult.report?.databasePackageSha256);
  const databaseVersion = databaseStatus?.version;
  const databaseReleaseSequence = databaseStatus?.releaseSequence;
  const databasePackageSha256 = databaseStatus?.packageSha256;
  const databaseSignatureCount = databaseStatus?.signatureCount;
  const databaseIdentityReady =
    typeof databaseVersion === "string" &&
    databaseVersion.length > 0 &&
    Number.isSafeInteger(databaseReleaseSequence) &&
    (databaseReleaseSequence ?? 0) > 0 &&
    typeof databasePackageSha256 === "string" &&
    /^[0-9a-f]{64}$/.test(databasePackageSha256);
  const agentDatabaseReady =
    agentStatus?.state === "running" &&
    agentStatus.signatureCount > 0 &&
    databaseIdentityReady &&
    agentStatus.databaseVersion === databaseVersion &&
    agentStatus.databaseReleaseSequence === databaseReleaseSequence &&
    agentStatus.databasePackageSha256 === databasePackageSha256 &&
    agentStatus.signatureCount === databaseSignatureCount;
  const isDevelopmentBuild = snapshot.releaseChannel === "development";
  const databaseAbsent =
    databaseStatus?.state === "not_installed" &&
    agentStatus?.state === "running" &&
    agentStatus.databasePackageSha256 === null &&
    agentStatus.signatureCount === 0;
  // A broken database also keeps the Agent from starting, so it is named before the Agent.
  // Mirrors ensure_general_scan_allowed: the demo database of development builds is a toy, so
  // there the content engine decides; preview and stable builds need the signed database.
  const engineScanReady =
    isDevelopmentBuild &&
    contentEngineState === "ready" &&
    (databaseAbsent || agentDatabaseReady);
  const homeStatus: HomeStatus =
    !agentStatus || !databaseStatus
      ? "checking"
      : databaseStatus.state === "error"
        ? "degraded"
        : agentStatus.state !== "running"
          ? "offline"
          : contentEngineState === "checking"
            ? "engine_checking"
            : isDevelopmentBuild && contentEngineState === "unavailable"
              ? "engine_unavailable"
              : isDevelopmentBuild && contentEngineState === "no_signatures"
                ? "no_signatures"
                : isDevelopmentBuild && contentEngineState !== "ready"
                  ? "engine_not_configured"
                  : engineScanReady || (!isDevelopmentBuild && agentDatabaseReady)
                    ? "ready"
                    : !isDevelopmentBuild && !databaseReady
                      ? "database_required"
                      : "degraded";
  const homeContent =
    homeStatus === "ready" && engineScanReady
      ? {
          eyebrowKey: "statusEngineReady" as const,
          titleKey: "statusEngineReadyTitle" as const,
          descriptionKey: "statusEngineReadyDescription" as const,
          actionLabelKey: "openScan" as const,
        }
      : homeStatusContent[homeStatus];
  const manualScanAvailable = homeStatus === "ready";
  const manualScanBlockKey: TranslationKey | null =
    homeStatus === "ready"
      ? null
      : homeStatus === "engine_checking"
        ? "engineCheckingReason"
        : homeStatus === "engine_unavailable"
          ? "engineUnavailableReason"
          : homeStatus === "no_signatures"
            ? "sigScanBlocked"
            : homeStatus === "engine_not_configured"
              ? "developmentManualScanBoundary"
              : homeStatus === "checking"
                ? "statusCheckingHint"
                : homeStatus === "offline"
                  ? "statusOfflineHint"
                  : homeStatus === "degraded"
                    ? "statusDatabaseErrorHint"
                    : "databaseRequiredForScan";
  const scanIsActive =
    scanState === "queued" || scanState === "running" || scanState === "cancellation_requested";
  const databaseNeedsSync =
    databaseReady && agentStatus?.state === "running" && !agentDatabaseReady;
  const agentReadiness: ReadinessState = !agentStatus
    ? "checking"
    : agentStatus.state === "running"
      ? "ready"
      : "error";
  const databaseReadiness: ReadinessState = !databaseStatus
    ? "checking"
    : databaseStatus.state === "error"
      ? "error"
      : databaseReady
        ? databaseNeedsSync
          ? "warning"
          : "ready"
        : "warning";
  const scanReadiness: ReadinessState = manualScanAvailable
    ? "ready"
    : homeStatus === "checking" || homeStatus === "engine_checking"
      ? "checking"
      : homeStatus === "offline" ||
          homeStatus === "degraded" ||
          homeStatus === "engine_unavailable"
        ? "error"
        : "warning";
  const engineReadiness: ReadinessState =
    contentEngineState === "ready"
      ? "ready"
      : contentEngineState === "checking" || contentEngineState === null
        ? "checking"
        : contentEngineState === "not_configured" || contentEngineState === "no_signatures"
          ? "warning"
          : "error";
  const contentEngineText = !agentStatus
    ? t("componentChecking")
    : contentEngineState === null
      ? t("engineStateUnknown")
      : contentEngineState === "ready" && agentStatus.contentEngine?.identity
        ? t("engineReadyVersion", {
            version: agentStatus.contentEngine.identity.programVersion,
          })
        : t(engineStateKeys[contentEngineState]);
  const hashEngineText = !agentDatabaseReady
    ? t("hashEngineEmpty")
    : developmentDemoActive
      ? t("hashEngineDemo")
      : t("hashEngineRecords", { count: agentStatus.signatureCount.toLocaleString(language) });
  const databaseValueKey: TranslationKey =
    databaseReadiness === "checking"
      ? "componentChecking"
      : databaseReadiness === "error"
        ? "componentNeedsAttention"
        : !databaseReady
          ? "databaseNotInstalled"
          : databaseNeedsSync
            ? "componentOutOfSync"
            : developmentDemoActive
              ? "componentDemoActive"
              : "componentActive";
  const canManageDatabase = databaseStatus !== null;
  const scanStatusKey: TranslationKey =
    scanState === "cancellation_requested"
      ? "scanCancellationRequested"
      : scanState === "queued"
        ? "scanQueued"
        : scanState === "running"
          ? "scanInProgress"
          : homeContent.eyebrowKey;
  const selectedRoadmapPhase =
    roadmapPhases.find((phase) => phase.id === roadmapPhase) ?? roadmapPhases[0];
  const selectedRoadmapModules = selectedRoadmapPhase.moduleIds
    .map((moduleId) => roadmapModules.find((module) => module.id === moduleId))
    .filter((module): module is (typeof roadmapModules)[number] => Boolean(module));
  const selectedProductArea = productAreas.find((area) => area.id === activePage);
  const selectedAreaModules = (selectedProductArea?.moduleIds ?? [])
    .map((moduleId) => roadmapModules.find((module) => module.id === moduleId))
    .filter((module): module is (typeof roadmapModules)[number] => Boolean(module));
  const showAreaDatabaseFeedback =
    selectedProductArea?.id === "security" &&
    (databaseActivation !== null || databaseError !== null);

  const openRoadmap = (
    phaseId: RoadmapPhaseId = "M4",
    moduleId: RoadmapModuleId | null = null,
  ) => {
    setRoadmapPhase(phaseId);
    setRoadmapModule(moduleId);
    setActivePage("roadmap");
    setSidebarOpen(false);
  };

  const openProductArea = (areaId: ProductAreaId) => {
    setActivePage(areaId);
    setSidebarOpen(false);
  };

  const openUpdates = () => {
    signaturesWantedRef.current = activePage !== "security";
    openProductArea("security");
    signatureTitleRef.current?.focus();
  };
  const askConsent = () => {
    signatureUpdates.clearFeedback();
    setSignatureWindow("consent");
  };
  /** The place for signatures says why, when nothing has started. */
  const updateSignatures = () =>
    void signatureUpdates.checkNow().then((running) => {
      if (!running) openUpdates();
    });

  const runAreaModuleAction = (moduleId: RoadmapModuleId, phaseId: RoadmapPhaseId | null) => {
    if (moduleId === "on_demand_scan") {
      setActivePage("scan");
      return;
    }
    if (moduleId === "threat_database") {
      void activateDatabasePackage();
      return;
    }
    openRoadmap(phaseId ?? "M4", moduleId);
  };

  const lastScanFoundMatch =
    manualScanAvailable &&
    !scanError &&
    !scanIsDevelopmentDemo &&
    scanResult?.state === "completed" &&
    (scanResult.report?.findings.length ?? 0) > 0;
  const lastScanState: LastScan = scanIsDevelopmentDemo
    ? null
    : lastScanFoundMatch
      ? "finding"
      : scanError || (scanResult && scanResult.state !== "cancelled_by_user" && !scanResult.report)
        ? "no_result"
        : scanResult?.report && scanHeadline(scanResult.report).coverage === "incomplete"
          ? "incomplete"
          : null;
  const signatureView = {
    engineBuiltAt: agentStatus?.contentEngine?.identity?.signaturesBuiltAt ?? null,
    engineState: contentEngineState,
    language,
    now: Math.floor(Date.now() / 1_000),
    t,
    updates: signatureUpdates,
  };
  const signatureLine = signatureLineText(signatureView);
  const notice =
    scanIsActive || (homeStatus !== "ready" && homeStatus !== "no_signatures")
      ? null
      : homeNotice({
          ...signatureView,
          error: signatureUpdates.error,
          lastScan: lastScanState,
          scanReady: manualScanAvailable,
          status: signatureUpdates.status,
        });
  const consentLabelKey: TranslationKey =
    contentEngineState === "no_signatures" ? "sigAskDownload" : "sigAskUpdates";
  const noticeActions: Record<
    NonNullable<typeof notice>["action"],
    { labelKey: TranslationKey; run: () => void }
  > = {
    consent: { labelKey: consentLabelKey, run: askConsent },
    update: { labelKey: "sigUpdateNow", run: updateSignatures },
    open_updates: { labelKey: "sigOpen", run: openUpdates },
    open_scan: { labelKey: "openScan", run: () => setActivePage("scan") },
  };
  // Green only says that a scan can be started; Nazar has no active protection to report.
  const homeTone: Tone =
    scanIsActive || homeStatus === "checking" || homeStatus === "engine_checking"
      ? "neutral"
      : notice
        ? notice.tone
        : manualScanAvailable
          ? "ready"
          : "warning";
  const lastScanTone = scanTone(scanResult, scanError, scanIsDevelopmentDemo);
  const lastScanTitle = scanError
    ? t("scanGaveNoResult")
    : scanResultTitle(scanResult, language, t, scanIsDevelopmentDemo);
  const lastScanTime =
    lastScanAt === null
      ? null
      : new Intl.DateTimeFormat(language, { hour: "2-digit", minute: "2-digit" }).format(lastScanAt);
  const lastReport = scanError ? null : (scanResult?.report ?? null);
  // In development builds the hash database blocks nothing and its demo record protects nothing.
  const hashTone: Tone =
    isDevelopmentBuild &&
    (databaseStatus?.state === "not_installed" || (developmentDemoActive && agentDatabaseReady))
      ? "neutral"
      : toneOf(databaseReadiness);
  const engineWillExamine = contentEngineState === "ready" || contentEngineState === "checking";
  const scanSteps = (
    <>
      <h3>{t("scanStepsTitle")}</h3>
      <ol>
        <li>{t("scanStepList")}</li>
        {agentDatabaseReady && <li>{t("scanStepHashCompare")}</li>}
        {engineWillExamine && (
          <>
            <li>{t("scanStepLoad")}</li>
            <li>{t("scanStepExamine")}</li>
          </>
        )}
      </ol>
      {engineWillExamine && <p>{t("scanStepsUnknown")}</p>}
    </>
  );
  const scanButtons = (
    <div className="scan-actions">
      <button
        className={activePage === "scan" ? "primary-action" : "secondary-action"}
        disabled={!manualScanAvailable || scanState !== "idle" || databaseState === "running"}
        onClick={() => void startScan("file")}
        type="button"
      >
        {t("selectFileAndScan")}
      </button>
      <button
        className="secondary-action"
        disabled={!manualScanAvailable || scanState !== "idle" || databaseState === "running"}
        onClick={() => void startScan("folder")}
        type="button"
      >
        {t("selectFolderAndScan")}
      </button>
    </div>
  );
  const runHomeAction = () => {
    if (scanIsActive) {
      setActivePage("scan");
    } else if (notice) {
      noticeActions[notice.action].run();
    } else if (homeStatus === "ready") {
      setActivePage("scan");
    } else if (homeStatus === "engine_unavailable") {
      void recheckContentEngine();
    } else if (homeStatus === "offline" || homeStatus === "degraded") {
      void refreshAllStatuses();
    } else if (homeStatus === "engine_not_configured") {
      void startDevelopmentFixtureScan();
    } else if (homeStatus === "database_required") {
      void activateDatabasePackage();
    }
  };

  return (
    <div className="app-shell">
      <aside
        className={`sidebar ${sidebarOpen ? "sidebar--open" : ""}`}
        id="primary-navigation"
        ref={sidebarRef}
      >
        <div className="brand">
          <BrandMark />
          <div>
            <strong>{snapshot.productName}</strong>
            <span>{t("appSubtitle")}</span>
          </div>
        </div>

        <nav aria-label={t("securityCenter")} className="navigation">
          <NavigationItem
            active={activePage === "home"}
            icon="home"
            label={t("navHome")}
            onSelect={() => {
              setActivePage("home");
              setSidebarOpen(false);
            }}
          />
          <NavigationItem
            active={activePage === "scan"}
            icon="scan"
            label={t("navScan")}
            onSelect={() => {
              setActivePage("scan");
              setSidebarOpen(false);
            }}
          />
          {navigationAreas.filter((area) => !area.planned).map((area) => (
            <NavigationItem
              active={activePage === area.id}
              icon={area.icon}
              key={area.id}
              label={t(area.nameKey)}
              onSelect={() => openProductArea(area.id)}
            />
          ))}

          <div className="navigation__group-label">{t("roadmapNavigationGroup")}</div>
          {navigationAreas.filter((area) => area.planned).map((area) => (
            <NavigationItem
              active={activePage === area.id}
              icon={area.icon}
              key={area.id}
              label={t(area.nameKey)}
              onSelect={() => openProductArea(area.id)}
              quiet
            />
          ))}
          <NavigationItem
            active={activePage === "roadmap"}
            icon="roadmap"
            label={t("navRoadmap")}
            onSelect={() => openRoadmap()}
            quiet
          />
        </nav>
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
            ref={menuButtonRef}
            type="button"
          >
            <Icon name="menu" />
          </button>
          <p className="preview-notice" role="note">
            <strong>{t("developmentPreview")}</strong>
            <span>{t("noActiveProtection")}</span>
          </p>
          <div aria-label={t("themeLabel")} className="segmented" role="group">
            {themeOptions.map(({ id, labelKey }) => (
              <button
                aria-pressed={theme === id}
                data-theme-option={id}
                key={id}
                onClick={() => setTheme(id)}
                type="button"
              >
                {t(labelKey)}
              </button>
            ))}
          </div>
          <div className="segmented" aria-label="Language / Dil" role="group">
            {(["tr", "en"] as const).map((option) => (
              <button
                aria-label={option === "tr" ? "Türkçe" : "English"}
                aria-pressed={language === option}
                key={option}
                lang={option}
                onClick={() => setLanguage(option)}
                type="button"
              >
                {option.toUpperCase()}
              </button>
            ))}
          </div>
        </header>

        <div className={`dashboard dashboard--${activePage}`} ref={dashboardRef}>
          {activePage === "home" ? (
            <div className="page page--home">
              <section aria-labelledby="protection-title" className="pane home-state">
                <div className={`state-mark state-mark--${homeTone}`}>
                  <Icon
                    name={
                      homeTone === "error"
                        ? "alert"
                        : homeTone === "warning"
                          ? "exclamation"
                          : notice?.kind === "no_signatures_updating"
                            ? "progress"
                            : "scan"
                    }
                    size={26}
                  />
                </div>
                <div aria-live="polite" className="home-state__text">
                  <h1 id="protection-title" ref={homeTitleRef} tabIndex={-1}>
                    {scanIsActive
                      ? t(scanStatusKey)
                      : notice
                        ? notice.title
                          ? signatureText(notice.title, language, t)
                          : lastScanTitle
                        : t(homeContent.titleKey)}
                  </h1>
                  <p>
                    {scanIsActive
                      ? t("scanMayLeave")
                      : notice
                        ? notice.text.map((part) => signatureText(part, language, t)).join(" ")
                        : t(homeContent.descriptionKey)}
                  </p>
                </div>
                <button
                  className="primary-action"
                  data-testid="home-primary-action"
                  disabled={
                    (homeStatus === "checking" && !scanIsActive) ||
                    (homeStatus === "engine_checking" && !scanIsActive) ||
                    scanState === "selecting" ||
                    isRefreshing ||
                    databaseState === "running"
                  }
                  onClick={runHomeAction}
                  type="button"
                >
                  {databaseState === "running"
                    ? t(
                        developmentTestRunning
                          ? "developmentTestPreparing"
                          : "databaseActivating",
                      )
                    : scanState === "selecting"
                      ? t("scanStarting")
                      : scanIsActive
                        ? t("viewActiveScan")
                        : isRefreshing
                          ? t("statusChecking")
                          : t(
                              notice
                                ? noticeActions[notice.action].labelKey
                                : homeContent.actionLabelKey,
                            )}
                </button>
              </section>

              <section aria-labelledby="health-title" className="pane">
                <h2 className="pane__title" id="health-title">{t("liveStatus")}</h2>
                <div className="pane__body">
                  <ul className="component-list">
                    <li>
                      <ToneIcon name="activity" size={18} tone={toneOf(agentReadiness)} />
                      <span>{t("localScanService")}</span>
                      <strong>
                        {!agentStatus
                          ? t("componentChecking")
                          : agentStatus.state === "running"
                            ? t("componentRunning")
                            : t("componentUnavailable")}
                      </strong>
                      <small>
                        {agentStatus?.agentVersion &&
                          t("engineVersion", { version: agentStatus.agentVersion })}
                      </small>
                    </li>
                    <li>
                      <ToneIcon name="shield" size={18} tone={toneOf(engineReadiness)} />
                      <span>{t("contentEngine")}</span>
                      <strong>
                        {contentEngineState
                          ? t(engineStateKeys[contentEngineState])
                          : agentStatus
                            ? "–"
                            : t("componentChecking")}
                      </strong>
                      <small>
                        {agentStatus && !contentEngineState && t("engineStateUnknown")}
                        {agentStatus?.contentEngine?.identity &&
                          t("engineVersion", {
                            version: agentStatus.contentEngine.identity.programVersion,
                          })}
                      </small>
                    </li>
                    <li data-testid="signature-line">
                      <ToneIcon name="progress" size={18} tone={signatureLine.tone} />
                      <span>{t("sigTitle")}</span>
                      <strong>{signatureLine.value}</strong>
                      <small className="component-list__more">
                        <span>{signatureLine.detail}</span>
                        <button className="text-action" onClick={openUpdates} type="button">
                          {t("sigOpen")}
                        </button>
                      </small>
                    </li>
                    <li>
                      <ToneIcon name="database" size={18} tone={hashTone} />
                      <span>{t("knownHashDatabase")}</span>
                      <strong>{t(databaseValueKey)}</strong>
                      <small>
                        {developmentDemoActive
                          ? t("hashEngineDemo")
                          : `${(databaseStatus?.signatureCount ?? 0).toLocaleString(language)} ${t("knownHashes")}`}
                      </small>
                    </li>
                  </ul>
                  <div className="health-feedback">
                    {renderEngineError(engineError, t)}
                    {databaseActivation && renderDatabaseActivation(databaseActivation, language, t)}
                    {databaseError && (
                      <>
                        <p className="inline-error" role="alert">{t("databaseOperationFailed")}</p>
                        {renderTechnicalError(databaseError, t)}
                      </>
                    )}
                  </div>
                  <details className="diagnostic-details">
                    <summary>{t("technicalDetails")}</summary>
                    <dl className="diagnostic-grid">
                      <div>
                        <dt>{t("scanMethod")}</dt>
                        <dd>
                          {t(
                            contentEngineState === "ready"
                              ? "contentAndHashMatching"
                              : "exactHashMatching",
                          )}
                        </dd>
                      </div>
                      <div><dt>{t("databaseVersion")}</dt><dd>{databaseStatus?.version ?? "—"}</dd></div>
                      {agentStatus?.contentEngine?.identity && (
                        <div className="diagnostic-grid__wide">
                          <dt>{t("signatureSources")}</dt>
                          <dd>
                            <SignatureSourceList
                              sources={agentStatus.contentEngine.identity.signatureSources}
                              t={t}
                            />
                          </dd>
                        </div>
                      )}
                      {databaseStatus && (
                        <div className="diagnostic-grid__wide">
                          <dt>{t("databaseTrust")}</dt>
                          <dd>
                            {formatDatabaseTrustMode(databaseStatus.trustMode, t)} ·{" "}
                            <code>{databaseStatus.publicKeyFingerprint}</code>
                          </dd>
                        </div>
                      )}
                      {databaseStatus?.packageSha256 && (
                        <div className="diagnostic-grid__wide">
                          <dt>{t("databasePackageDigest")}</dt>
                          <dd><code>{databaseStatus.packageSha256}</code></dd>
                        </div>
                      )}
                      {agentStatus?.lastError && (
                        <div className="diagnostic-grid__wide">
                          <dt>{t("technicalError")}</dt>
                          <dd>{agentStatus.lastError}</dd>
                        </div>
                      )}
                      {databaseStatus?.lastError && (
                        <div className="diagnostic-grid__wide">
                          <dt>{t("technicalError")}</dt>
                          <dd>{databaseStatus.lastError}</dd>
                        </div>
                      )}
                    </dl>
                  </details>
                </div>
                {canManageDatabase && homeStatus !== "database_required" && (
                  <div className="pane__footer">
                    <button
                      className="secondary-action"
                      disabled={databaseState === "running" || scanState !== "idle"}
                      onClick={activateDatabasePackage}
                      type="button"
                    >
                      {databaseState === "running"
                        ? t("databaseActivating")
                        : databaseStatus?.state === "active"
                          ? t("selectNewDatabasePackage")
                          : t("selectDatabasePackage")}
                    </button>
                  </div>
                )}
              </section>

              <section aria-labelledby="last-scan-title" className="pane">
                <h2 className="pane__title" id="last-scan-title">
                  {t("lastScan")}
                  {lastScanTime && !scanIsActive && <span>{lastScanTime}</span>}
                </h2>
                <div className="pane__body">
                  {!lastScanFoundMatch && (
                    <p className="last-scan__headline">
                      <ToneIcon size={18} tone={scanIsActive ? "neutral" : lastScanTone} />
                      <strong>{scanIsActive ? t("waitingForResult") : lastScanTitle}</strong>
                    </p>
                  )}
                  <div className="path-row">
                    <span>{t("path")}</span>
                    <code>{(lastReport && (scanResult?.selectedPath ?? lastReport.target)) ?? "–"}</code>
                  </div>
                  <CoverageTable
                    counts={lastReport?.coverageCounts ?? null}
                    findingCount={lastReport?.findings.length ?? null}
                    findingTone={scanIsDevelopmentDemo ? "neutral" : "error"}
                    labelledBy="last-scan-title"
                    language={language}
                    t={t}
                  />
                  {!lastReport && !scanIsActive && manualScanAvailable && (
                    <p className="muted">{t("noScanDescription")}</p>
                  )}
                  <p className="muted">{t("localProcessingNote")}</p>
                </div>
                <div className="pane__footer">{scanButtons}</div>
              </section>
            </div>
          ) : activePage === "scan" ? (
            <div className="page page--scan">
              <div className="scan-workbench">
                <section className="pane" aria-labelledby="scan-title">
                  <h1 className="pane__title" id="scan-title" ref={scanTitleRef} tabIndex={-1}>
                    {t("scanWorkspaceTitle")}
                  </h1>
                  <div className="pane__body scan-controls">
                    <p className="muted">{t("scanWorkspaceIntro")}</p>

                    <div className="scan-readiness">
                      <StatusText state={scanIsActive ? "checking" : scanReadiness}>
                        {t(scanStatusKey)}
                      </StatusText>
                    </div>

                    {scanButtons}

                    {databaseStatus && !databaseReady && !isDevelopmentBuild && (
                      <button
                        className="prerequisite-action prerequisite-action--database"
                        disabled={databaseState === "running" || scanState !== "idle"}
                        onClick={activateDatabasePackage}
                        type="button"
                      >

                        {databaseState === "running"
                          ? t("databaseActivating")
                          : t("selectDatabasePackage")}
                      </button>
                    )}
                    {(homeStatus === "offline" || homeStatus === "degraded") && (
                      <button
                        className="prerequisite-action"
                        disabled={scanState !== "idle" || isRefreshing}
                        onClick={() => void refreshAllStatuses()}
                        type="button"
                      >
                        {t(isRefreshing ? "statusChecking" : "refreshStatus")}
                      </button>
                    )}

                    {manualScanBlockKey === "developmentManualScanBoundary" ? (
                      <p className="inline-warning">{t("developmentManualScanBoundary")}</p>
                    ) : manualScanBlockKey ? (
                      <p
                        className={
                          scanReadiness === "checking" ? "inline-note" : "inline-warning"
                        }
                        role="status"
                      >
                        {t(manualScanBlockKey)}
                      </p>
                    ) : null}
                    {homeStatus === "engine_unavailable" && (
                      <button
                        className="prerequisite-action"
                        data-testid="recheck-content-engine"
                        disabled={
                          scanState !== "idle" || isRefreshing || databaseState === "running"
                        }
                        onClick={() => void recheckContentEngine()}
                        type="button"
                      >
                        {t(isRefreshing ? "statusEngineChecking" : "recheckEngine")}
                      </button>
                    )}
                    {renderEngineError(engineError, t)}
                    {homeStatus === "no_signatures" &&
                      (consentOffer(signatureUpdates.status) === "offer" ? (
                        <button className="prerequisite-action" onClick={askConsent} type="button">
                          {t("sigAskDownload")}
                        </button>
                      ) : (
                        <button className="prerequisite-action" onClick={openUpdates} type="button">
                          {t("sigOpen")}
                        </button>
                      ))}

                    <section aria-labelledby="engines-now-title" className="scan-controls__part engine-list">
                      <h3 id="engines-now-title">{t("enginesNow")}</h3>
                      <ul>
                        <li>
                          <strong>{t("engineClamav")}</strong>
                          <StatusText state={engineReadiness} testId="content-engine-state">
                            {contentEngineText}
                          </StatusText>
                        </li>
                        <li>
                          <strong>{t("sigTitle")}</strong>
                          <StatusText
                            state={
                              signatureLine.tone === "neutral" ? "checking" : signatureLine.tone
                            }
                          >
                            {[signatureLine.value, signatureLine.detail].filter(Boolean).join(" · ")}
                          </StatusText>
                          <button className="text-action" onClick={openUpdates} type="button">
                            {t("sigOpen")}
                          </button>
                        </li>
                        <li>
                          <strong>{t("engineNazarHash")}</strong>
                          <StatusText
                            state={
                              hashTone === "neutral"
                                ? "checking"
                                : agentDatabaseReady
                                  ? "ready"
                                  : databaseReadiness === "error"
                                    ? "error"
                                    : "warning"
                            }
                          >
                            {hashEngineText}
                          </StatusText>
                        </li>
                      </ul>
                      <p>{t("enginesNowNote")}</p>
                    </section>

                    {snapshot.releaseChannel === "development" && (
                      <section
                        aria-labelledby="development-test-title"
                        className="scan-controls__part development-test-card"
                      >
                        <h3 id="development-test-title">{t("developmentTestTitle")}</h3>
                        <p>{t("developmentTestDescription")}</p>
                        <button
                          className="secondary-action"
                          data-testid="development-demo-scan"
                          disabled={
                            scanState !== "idle" ||
                            databaseState === "running" ||
                            developmentTestRunning
                          }
                          onClick={() => void startDevelopmentFixtureScan()}
                          type="button"
                        >
                          {developmentTestRunning
                            ? t("developmentTestPreparing")
                            : t("runHarmlessTestScan")}
                        </button>
                        <p>{t("developmentTestBoundary")}</p>
                      </section>
                    )}

                    <div className="scan-database-feedback">
                      {databaseActivation &&
                        renderDatabaseActivation(databaseActivation, language, t)}
                      {databaseError && (
                        <>
                          <p className="inline-error" role="alert">
                            {t("databaseOperationFailed")}
                          </p>
                          {renderTechnicalError(databaseError, t)}
                        </>
                      )}
                    </div>
                    <details className="diagnostic-details scan-diagnostics">
                      <summary>{t("technicalDetails")}</summary>
                      <dl className="diagnostic-grid">
                        <div><dt>{t("agentVersion")}</dt><dd>{agentStatus?.agentVersion ?? "—"}</dd></div>
                        <div><dt>{t("knownHashes")}</dt><dd>{agentStatus?.signatureCount.toLocaleString(language) ?? "0"}</dd></div>
                        <div><dt>{t("databaseVersion")}</dt><dd>{agentStatus?.databaseVersion ?? "—"}</dd></div>
                        {agentStatus?.contentEngine?.identity && (
                          <div className="diagnostic-grid__wide">
                            <dt>{t("signatureSources")}</dt>
                            <dd>
                              <SignatureSourceList
                                sources={agentStatus.contentEngine.identity.signatureSources}
                                t={t}
                              />
                            </dd>
                          </div>
                        )}
                        {isDevelopmentBuild &&
                          (contentEngineState === "not_configured" ||
                            contentEngineState === "unavailable") && (
                            <div className="diagnostic-grid__wide">
                              <dt>{t("contentEngine")}</dt>
                              <dd>{t("engineSetupHint")}</dd>
                            </div>
                          )}
                        {agentStatus?.lastError && (
                          <div className="diagnostic-grid__wide">
                            <dt>{t("technicalError")}</dt>
                            <dd>{agentStatus.lastError}</dd>
                          </div>
                        )}
                      </dl>
                    </details>
                  </div>
                </section>

                <section className="pane scan-results" aria-labelledby="scan-result-title">
                  <p className="pane__title">
                    {t(scanIsActive ? "currentScan" : "lastScan")}
                    {lastScanTime && !scanIsActive && <span>{lastScanTime}</span>}
                  </p>
                  <div className="scan-results__header">
                    <ToneIcon size={22} tone={scanIsActive ? "neutral" : lastScanTone} />
                    <h2 aria-live="polite" id="scan-result-title">
                      {scanIsActive
                        ? t("waitingForResult")
                        : lastScanTitle}
                    </h2>
                  </div>

                  {activeScanPath && scanState !== "idle" && (
                    <div className="scan-live-status">
                      <div>
                        <strong aria-atomic="true" aria-live="polite" role="status">
                          {scanState === "cancellation_requested"
                            ? t("scanCancellationRequested")
                            : scanState === "queued"
                              ? t("scanQueued")
                              : t("scanInProgress")}
                        </strong>
                        <div className="progress-line" aria-hidden="true"><span /></div>
                        {scanStartedAt !== null && <ElapsedTime startedAt={scanStartedAt} t={t} />}
                        {activeScanProgress?.currentPath && (
                          <span className="scan-live-metrics">{t("scanLastReportedFile")}</span>
                        )}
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

                  <div className="scan-results__body" aria-busy={scanState !== "idle"}>
                    {scanError && (
                      <>
                        <p className="inline-error" role="alert">{t("scanOperationFailed")}</p>
                        {renderTechnicalError(scanError, t)}
                      </>
                    )}
                    {scanIsActive && (
                      <div className="scan-waiting" data-testid="scan-waiting">
                        {scanSteps}
                        <p>{t("scanMayLeave")}</p>
                      </div>
                    )}
                    {!scanIsActive && !scanError && !scanResult && (
                      <div className="scan-waiting">
                        {manualScanAvailable && <p>{t("noScanDescription")}</p>}
                        {(manualScanAvailable || engineWillExamine) && (
                          <section className="report-part">{scanSteps}</section>
                        )}
                        <section aria-labelledby="scan-classes-title" className="report-part">
                          <h3 id="scan-classes-title">{t("coverageHeading")}</h3>
                          <CoverageTable
                            counts={null}
                            hints
                            labelledBy="scan-classes-title"
                            language={language}
                            t={t}
                          />
                        </section>
                      </div>
                    )}
                    {!scanError &&
                      scanResult &&
                      <ScanResultView
                        language={language}
                        result={scanResult}
                        scannedAt={lastScanAt}
                        t={t}
                      />}
                  </div>
                </section>
              </div>
            </div>
          ) : activePage === "roadmap" ? (
            <div className="page page--roadmap">
              <header className="pane page-summary">
                <h1 id="roadmap-title" ref={roadmapTitleRef} tabIndex={-1}>
                  {t("roadmapTitle")}
                </h1>
                <p>{t("roadmapIntro")}</p>
                <p>{t("roadmapTruthNote")}</p>
              </header>

              <section aria-labelledby="roadmap-phases-title" className="pane">
                <h2 className="pane__title" id="roadmap-phases-title">{t("roadmapEyebrow")}</h2>
                <div className="pane__body roadmap-phase-list">
                  {roadmapPhases.map((phase) => {
                    const isSelected = phase.id === selectedRoadmapPhase.id;
                    return (
                      <button
                        aria-controls="roadmap-phase-detail"
                        aria-pressed={isSelected}
                        className={`roadmap-phase ${isSelected ? "roadmap-phase--selected" : ""}`}
                        data-state={phase.state}
                        key={phase.id}
                        onClick={() => {
                          setRoadmapPhase(phase.id);
                          setRoadmapModule(null);
                        }}
                        type="button"
                      >
                        <PlanIcon state={phase.state} />
                        <strong>{phase.id}</strong>
                        <span>{t(phase.titleKey)}</span>
                        <small>{t(roadmapPhaseStateKeys[phase.state])}</small>
                      </button>
                    );
                  })}
                </div>
                <p className="pane__footer muted">{t("roadmapSource")}</p>
              </section>

              <section
                aria-labelledby={`roadmap-phase-${selectedRoadmapPhase.id}`}
                aria-live="polite"
                className="pane"
                id="roadmap-phase-detail"
              >
                <h2
                  className="pane__title"
                  id={`roadmap-phase-${selectedRoadmapPhase.id}`}
                  ref={roadmapPhaseTitleRef}
                  tabIndex={-1}
                >
                  {selectedRoadmapPhase.id} · {t(selectedRoadmapPhase.titleKey)}
                  <span>{t(roadmapPhaseStateKeys[selectedRoadmapPhase.state])}</span>
                </h2>
                <div className="pane__body">
                  <p>{t(selectedRoadmapPhase.summaryKey)}</p>
                  <dl className="roadmap-facts">
                    <div>
                      <dt>{t("roadmapDependencies")}</dt>
                      <dd>{t(selectedRoadmapPhase.dependencyKey)}</dd>
                    </div>
                    <div>
                      <dt>{t("roadmapCompletionGate")}</dt>
                      <dd>{t(selectedRoadmapPhase.gateKey)}</dd>
                    </div>
                  </dl>
                  <h3>{t("roadmapRelatedModules")}</h3>
                  <div className="area-module-grid">
                    {selectedRoadmapModules.map((module) => (
                      <ModuleRow
                        heading="h4"
                        id={`roadmap-module-${module.id}`}
                        key={module.id}
                        module={module}
                        selected={roadmapModule === module.id}
                        t={t}
                      />
                    ))}
                  </div>
                </div>
              </section>
            </div>
          ) : selectedProductArea ? (
            <div className={`page page--area page--${selectedProductArea.id}`}>
              {selectedProductArea.id === "security" && (
                <SignaturePanel
                  {...signatureView}
                  onAsk={askConsent}
                  onWithdraw={() => {
                    signatureUpdates.clearFeedback();
                    setSignatureWindow("withdraw");
                  }}
                  renderTone={(tone, size) => <ToneIcon size={size} tone={tone} />}
                  titleRef={signatureTitleRef}
                />
              )}
              <section
                aria-labelledby={`area-title-${selectedProductArea.id}`}
                className="pane"
              >
                <h1
                  className="pane__title"
                  id={`area-title-${selectedProductArea.id}`}
                  ref={areaTitleRef}
                  tabIndex={-1}
                >
                  {t(selectedProductArea.nameKey)}
                  <span>{t("productAreaModuleCount", { count: selectedAreaModules.length })}</span>
                </h1>
                <div className="pane__body">
                  <p className="muted">{t(selectedProductArea.descriptionKey)}</p>

                  {selectedProductArea.id === "intelligence" && (
                    <div className="notice intelligence-boundary">
                      <ToneIcon name="planned" tone="neutral" />
                      <div>
                        <strong>{t("intelligenceBoundaryTitle")}</strong>
                        <p>{t("intelligenceBoundaryDescription")}</p>
                      </div>
                      <span>M7 · {t("roadmapModulePlanned")}</span>
                    </div>
                  )}

                  {showAreaDatabaseFeedback && (
                    <div className="health-feedback">
                      {databaseActivation &&
                        renderDatabaseActivation(databaseActivation, language, t)}
                      {databaseError && (
                        <>
                          <p className="inline-error" role="alert">
                            {t("databaseOperationFailed")}
                          </p>
                          {renderTechnicalError(databaseError, t)}
                        </>
                      )}
                    </div>
                  )}

                  {[false, true].map((planned) => {
                    const modules = selectedAreaModules.filter(
                      (module) => isPlannedState(module.state) === planned,
                    );
                    if (modules.length === 0) return null;
                    return (
                      <div className="area-module-grid" key={String(planned)}>
                        {planned && (
                          <p className="area-module-grid__label">{t("roadmapNavigationGroup")}</p>
                        )}
                        {modules.map((module) => (
                          <ModuleRow heading="h2" key={module.id} module={module} t={t}>
                            <button
                              className="secondary-action"
                              disabled={
                                module.id === "threat_database" &&
                                (databaseState === "running" || scanState !== "idle")
                              }
                              onClick={() => runAreaModuleAction(module.id, module.phaseId)}
                              type="button"
                            >
                              {module.id === "on_demand_scan"
                                ? t("openScan")
                                : module.id === "threat_database"
                                  ? t(
                                      databaseState === "running"
                                        ? "databaseActivating"
                                        : "selectDatabasePackage",
                                    )
                                  : t("viewRoadmapDetail")}
                            </button>
                          </ModuleRow>
                        ))}
                      </div>
                    );
                  })}
                </div>
                <div className="pane__footer">
                  <button className="secondary-action" onClick={() => openRoadmap()} type="button">
                    {t("openRoadmap")}
                  </button>
                </div>
              </section>
            </div>
          ) : null}
        </div>
      </main>

      <footer className="status-bar">
        <StatusText state={engineReadiness}>
          {t("engineClamav")}: {contentEngineText}
        </StatusText>
        <span aria-live="polite" role="status">
          {scanIsActive
            ? t(scanStatusKey)
            : lastScanTime
              ? `${t("lastScan")}: ${lastScanTime}`
              : t("noScanYet")}
        </span>
        <span aria-label={t("buildMetadata")} className="build-metadata">
          v{snapshot.appVersion} · {t("buildLabel")} {snapshot.buildId} ·{" "}
          {formatReleaseChannel(snapshot.releaseChannel, t)} ·{" "}
          {formatBuildProfile(snapshot.buildProfile, t)} · {formatPlatform(snapshot.platform)}
        </span>
      </footer>

      {signatureWindow === "consent" && (
        <ConsentWindow
          onAgreed={updateSignatures}
          onClose={() => setSignatureWindow(null)}
          t={t}
          updates={signatureUpdates}
        />
      )}
      {signatureWindow === "withdraw" && (
        <WithdrawWindow
          onClose={() => setSignatureWindow(null)}
          t={t}
          updates={signatureUpdates}
        />
      )}
    </div>
  );
}

type TranslateFn = (key: TranslationKey, variables?: Record<string, string | number>) => string;

function renderDatabaseActivation(
  result: DatabaseActivationResult,
  language: Language,
  t: TranslateFn,
): ReactNode {
  if (result.state === "cancelled_by_user") {
    return <p className="inline-note" role="status">{t("databaseActivationCancelled")}</p>;
  }

  if (result.state === "rejected") {
    return (
      <div className="activation-summary">
        <p className="inline-error" role="alert">{t("databaseActivationRejected")}</p>
        {result.error && renderTechnicalError(result.error, t)}
      </div>
    );
  }

  if (!result.summary) return null;

  return (
    <div className="activation-summary">
      <p className="inline-success" role="status">{t("databaseActivationSucceeded")}</p>
      {result.agentRestartError && (
        <>
          <p className="inline-warning" role="alert">{t("databaseAgentRestartFailed")}</p>
          {renderTechnicalError(result.agentRestartError, t)}
        </>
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

/** Findings and gaps stand side by side in the title: neither hides the other. */
function headlineText(report: ScanReport, language: Language, t: TranslateFn): string {
  const { kind, coverage, matchedFiles, atLeast } = scanHeadline(report);
  if (kind === "no_files") return t("headlineNoFiles");
  if (kind === "no_known_gap") return t("headlineNoKnownGap");
  if (kind === "unverified") return t("headlineUnverified");
  if (kind === "incomplete") return t("headlineIncomplete");
  const finding = t(
    atLeast
      ? "headlineFindingAtLeast"
      : matchedFiles === 1
        ? "headlineFindingOne"
        : "headlineFindingMany",
    { count: matchedFiles.toLocaleString(language) },
  );
  if (coverage === "no_known_gap") return finding;
  return `${finding}; ${t(
    coverage === "incomplete" ? "headlineAlsoIncomplete" : "headlineAlsoUnverified",
  )}`;
}

function scanResultTitle(
  result: ScanCommandResult | null,
  language: Language,
  t: TranslateFn,
  developmentDemoActive: boolean,
): string {
  if (!result) return t("noScanYet");
  if (result.state === "cancelled_by_user") return t("scanCancelled");
  if (result.state === "timed_out") return t("scanTimedOut");
  if (result.state === "agent_rejected" || !result.report) return t("scanRejected");
  const findingCount = result.report.findings.length;
  if (developmentDemoActive && findingCount > 0) {
    return t(
      findingCount === 1
        ? "developmentScanCompletedDetectionOne"
        : "developmentScanCompletedDetectionMany",
      { count: findingCount },
    );
  }
  if (developmentDemoActive && scanHeadline(result.report).coverage !== "incomplete") {
    return t("developmentScanCompletedNoMatch");
  }
  return headlineText(result.report, language, t);
}

function scanTone(
  result: ScanCommandResult | null,
  scanError: string | null,
  developmentDemo: boolean,
): Tone {
  if (scanError) return "warning";
  if (!result || result.state === "cancelled_by_user") return "neutral";
  if (!result.report) return "warning";
  const { kind, coverage } = scanHeadline(result.report);
  if (developmentDemo) {
    return result.report.findings.length > 0 && coverage !== "incomplete" ? "neutral" : "warning";
  }
  if (kind === "finding") return "error";
  if (kind === "no_files") return "neutral";
  return coverage === "no_known_gap" ? "ready" : "warning";
}

/** The five classes with their counts; a dash stands where there is no result yet. */
function CoverageTable({
  counts,
  findingCount,
  findingTone = "error",
  hints = false,
  labelledBy,
  language,
  t,
}: {
  counts: ScanReport["coverageCounts"] | null;
  findingCount?: number | null;
  findingTone?: Tone;
  hints?: boolean;
  labelledBy: string;
  language: Language;
  t: TranslateFn;
}) {
  return (
    <table aria-labelledby={labelledBy} className="coverage-table">
      <tbody>
        {coverageClasses.map(({ id, labelKey, hintKey }) => {
          const count = counts?.[id] ?? 0;
          const tone: Tone =
            count === 0 || id === "structureVerified"
              ? "neutral"
              : id === "examined"
                ? "ready"
                : "warning";
          return (
            <tr
              className={count === 0 ? "coverage-table__none" : undefined}
              data-coverage={id}
              key={id}
            >
              <th scope="row">
                <ToneIcon name={count > 0 && tone === "neutral" ? "check" : undefined} tone={tone} />
                {t(labelKey)}
              </th>
              {hints && <td>{t(hintKey)}</td>}
              <td className="count">{counts ? count.toLocaleString(language) : "–"}</td>
            </tr>
          );
        })}
        {findingCount !== undefined && (
          <tr className={findingCount ? undefined : "coverage-table__none"}>
            <th scope="row">
              <ToneIcon tone={findingCount ? findingTone : "neutral"} />
              {t("detections")}
            </th>
            <td className="count">{findingCount?.toLocaleString(language) ?? "–"}</td>
          </tr>
        )}
      </tbody>
    </table>
  );
}

function ScanResultView({
  result,
  language,
  scannedAt,
  t,
}: {
  result: ScanCommandResult;
  /** Milliseconds since 1970. */
  scannedAt: number | null;
  language: Language;
  t: TranslateFn;
}): ReactNode {
  if (result.state === "cancelled_by_user") {
    return (
      <p className="inline-note" role="status">
        {result.selectedPath ? t("scanCancelledDescription") : t("scanPickerCancelledDescription")}
      </p>
    );
  }

  if (result.state === "timed_out") {
    return (
      <div>
        <p className="inline-error" role="alert">{t("scanTimedOutDescription")}</p>
        {result.errorCode && renderTechnicalError(result.errorCode, t)}
      </div>
    );
  }

  if (result.state === "agent_rejected") {
    return (
      <div>
        <p className="inline-error">
          {result.errorCode === "signature_generation_gone"
            ? agentErrorLabel(result.errorCode, t)
            : `${t("scanRejectedDescription")}${
                result.errorCode ? ` ${agentErrorLabel(result.errorCode, t)}.` : ""
              }`}
        </p>
        {result.errorCode && renderTechnicalError(result.errorCode, t)}
      </div>
    );
  }

  if (!result.report) {
    return (
      <p className="inline-error" role="alert">
        {t("scanRejectedDescription")}
      </p>
    );
  }

  return (
    <CompletedScanReport
      databaseTrustMode={result.databaseTrustMode}
      developmentFixture={result.developmentFixture}
      language={language}
      report={result.report}
      scannedAt={scannedAt}
      selectedPath={result.selectedPath}
      t={t}
    />
  );
}

function CompletedScanReport({
  databaseTrustMode,
  developmentFixture,
  language,
  report,
  scannedAt,
  selectedPath,
  t,
}: {
  databaseTrustMode: DatabaseTrustMode | null;
  developmentFixture: boolean;
  language: Language;
  report: ScanReport;
  scannedAt: number | null;
  selectedPath: string | null;
  t: TranslateFn;
}) {
  const gaps = useMemo(() => groupCoverageIssues(report.coverageIssues), [report]);
  const [pagination, setPagination] = useState<ResultPaginationState>(() =>
    createResultPagination(report),
  );
  const detectionStatusRef = useRef<HTMLParagraphElement>(null);
  const issueStatusRef = useRef<HTMLParagraphElement>(null);
  const detectionActionRef = useRef<HTMLButtonElement>(null);
  const issueActionRef = useRef<HTMLButtonElement>(null);
  const activePagination =
    pagination.report === report ? pagination : createResultPagination(report);

  useEffect(() => {
    if (pagination.report !== report) {
      setPagination(createResultPagination(report));
    }
  }, [pagination.report, report]);

  useEffect(() => {
    if (pagination.report !== report || pagination.focusTarget === null) return;
    const statusTarget =
      pagination.focusTarget === "detections"
        ? detectionStatusRef.current
        : issueStatusRef.current;
    const actionTarget =
      pagination.focusTarget === "detections"
        ? detectionActionRef.current
        : issueActionRef.current;
    const remaining =
      pagination.focusTarget === "detections"
        ? remainingResultCount(pagination.visibleDetections, report.findings.length)
        : remainingResultCount(pagination.visibleIssues, gaps.length);
    if (remaining === 0) {
      statusTarget?.focus({ preventScroll: true });
      statusTarget?.scrollIntoView({ block: "nearest" });
    } else {
      actionTarget?.scrollIntoView({ block: "nearest" });
    }
    setPagination((current) =>
      current.report === report ? { ...current, focusTarget: null } : current,
    );
  }, [gaps, pagination.focusTarget, pagination.report, report]);

  const revealMore = (kind: ResultListKind) => {
    setPagination((current) => {
      const active = current.report === report ? current : createResultPagination(report);
      const total = kind === "detections" ? report.findings.length : gaps.length;
      const visible =
        kind === "detections" ? active.visibleDetections : active.visibleIssues;
      const next = nextVisibleResultCount(visible, total);
      return {
        ...active,
        visibleDetections: kind === "detections" ? next : active.visibleDetections,
        visibleIssues: kind === "issues" ? next : active.visibleIssues,
        focusTarget: next > visible ? kind : null,
      };
    });
  };

  const hasDatabaseIdentity =
    (databaseTrustMode === "development_demo" ||
      databaseTrustMode === "preview" ||
      databaseTrustMode === "stable") &&
    typeof report.databaseVersion === "string" &&
    report.databaseVersion.length > 0 &&
    Number.isSafeInteger(report.databaseReleaseSequence) &&
    (report.databaseReleaseSequence ?? -1) >= 0 &&
    /^[0-9a-f]{64}$/.test(report.databasePackageSha256 ?? "") &&
    Number.isSafeInteger(report.signatureCount) &&
    report.signatureCount > 0;
  const developmentDemoScan =
    developmentFixture && databaseTrustMode === "development_demo" && hasDatabaseIdentity;
  const headline = scanHeadline(report);
  const matchedNames = [...new Set(report.findings.map((finding) => finding.path))].map(fileName);
  const contentEngineReport = report.engines.find((engine) => engine.id === "clamav");
  const signaturesBuiltAt = contentEngineReport?.signaturesBuiltAt ?? null;
  const signaturesUsed = reportSignatures(
    signaturesBuiltAt,
    scannedAt === null ? null : Math.floor(scannedAt / 1_000),
  );
  return (
    <div className="scan-result">
      {developmentDemoScan ? (
        <p
          className="inline-warning"
          data-testid="development-result-boundary"
          role="status"
        >
          {t("developmentResultBoundary")}
        </p>
      ) : (
        <div className="result-verdict" data-headline={headline.kind} data-testid="scan-verdict">
          {headline.kind === "finding" && (
            <p className="notice">
              <ToneIcon tone="error" />
              <span>
                <strong>
                  {matchedNames.slice(0, 3).join(", ")}
                  {matchedNames.length > 3 && " …"}
                </strong>
                {t("verdictFinding")}
              </span>
            </p>
          )}
          {headline.kind === "no_files" ? (
            <p className="notice">
              <ToneIcon tone="neutral" />
              <span>{t("verdictNoFiles")}</span>
            </p>
          ) : headline.coverage !== "no_known_gap" ? (
            <p className="notice">
              <ToneIcon tone="warning" />
              <span>
                {t(headline.coverage === "incomplete" ? "verdictIncomplete" : "verdictUnverified")}
              </span>
            </p>
          ) : (
            headline.kind === "no_known_gap" && (
              <p className="notice">
                <ToneIcon tone="ready" />
                <span>{t("noKnownMatchDescription")}</span>
              </p>
            )
          )}
        </div>
      )}
      <div className="path-row">
        <span>{t("path")}</span>
        <code>{selectedPath ?? report.target}</code>
      </div>
      {signaturesUsed && signaturesBuiltAt !== null && (
        <div className="path-row" data-testid="scan-signature-date">
          <span>{t("sigReportDate")}</span>
          {formatDate(signaturesBuiltAt, language)}
        </div>
      )}
      {signaturesUsed?.warning && (
        <p className="inline-warning">{signatureText(signaturesUsed.warning, language, t)}</p>
      )}
      {report.reportTruncated && <p className="inline-warning" role="status">{t("reportTruncated")}</p>}

      <section aria-labelledby="scan-coverage-title" className="report-part">
        <h3 id="scan-coverage-title">{t("coverageHeading")}</h3>
        <p className="report-part__summary" data-testid="scan-coverage-summary">
          {t("coverageSummary", {
            examined: report.coverageCounts.examined.toLocaleString(language),
            total: report.filesSeen.toLocaleString(language),
          })}
        </p>
        <CoverageTable
          counts={report.coverageCounts}
          hints
          labelledBy="scan-coverage-title"
          language={language}
          t={t}
        />
        {contentEngineReport && contentEngineReport.status !== "ran" && (
          <p className="inline-warning">
            {contentEngineReport.status === "not_configured"
              ? t("coverageEngineNotConfigured")
              : t("coverageEngineProblem", {
                  engine: t("engineClamav"),
                  status: t(engineStatusKeys[contentEngineReport.status] ?? "unknownValue"),
                })}
          </p>
        )}
        {gaps.length > 0 && (
          <div className="result-list">
            <strong id="scan-result-issues-heading">{t("issues")}</strong>
            <div
              aria-labelledby="scan-result-issues-heading"
              className="result-list__entries"
              id="scan-result-issues-list"
              role="list"
            >
              {gaps.slice(0, activePagination.visibleIssues).map((gap, index) => (
                <article className="gap" data-result-index={index} key={gap.path} role="listitem">
                  <ToneIcon tone="warning" />
                  <strong>{fileName(gap.path)}</strong>
                  <div>
                    {gap.reasons.map(({ code, sources }) => (
                      <p key={code}>
                        {scanIssueLabel(code, t)}{" "}
                        <small>
                          {t("noticedBy", {
                            sources: sources
                              .map((source) => t(coverageSourceKeys[source] ?? "unknownValue"))
                              .join(", "),
                          })}
                        </small>
                      </p>
                    ))}
                    <code>{gap.path}</code>
                  </div>
                </article>
              ))}
            </div>
            <ResultPager
              actionRef={issueActionRef}
              kind="issues"
              listId="scan-result-issues-list"
              onShowMore={() => revealMore("issues")}
              statusRef={issueStatusRef}
              t={t}
              totalCount={gaps.length}
              visibleCount={activePagination.visibleIssues}
            />
          </div>
        )}
        {report.coverageCounts.coverageUnverified > 0 && (
          <p className="report-part__note">{t("coverageUnlistedNote")}</p>
        )}
      </section>

      <section aria-labelledby="scan-result-detections-heading" className="report-part">
        <h3 id="scan-result-detections-heading">{t("findingsHeading")}</h3>
        {report.findings.length > 0 ? (
          <div className="result-list result-list--danger">
            <div
              aria-labelledby="scan-result-detections-heading"
              className="result-list__entries"
              id="scan-result-detections-list"
              role="list"
            >
              {report.findings
                .slice(0, activePagination.visibleDetections)
                .map((finding, index) => (
                  <article
                    className="finding"
                    data-result-index={index}
                    key={`${finding.path}-${finding.engineId}-${finding.ruleName}`}
                    role="listitem"
                  >
                    <ToneIcon tone={developmentDemoScan ? "neutral" : "error"} />
                    <div>
                      <strong>{fileName(finding.path)}</strong>
                      <code>{finding.path}</code>
                      <dl className="fact-list">
                        <div>
                          <dt>{t("findingRule")}</dt>
                          <dd><span>{finding.ruleName}</span></dd>
                        </div>
                        <div>
                          <dt>{t("findingEngine")}</dt>
                          <dd>{t(engineNameKeys[finding.engineId])}</dd>
                        </div>
                        <div>
                          <dt>SHA-256</dt>
                          <dd><code>{finding.sha256}</code></dd>
                        </div>
                      </dl>
                    </div>
                  </article>
                ))}
            </div>
            <ResultPager
              actionRef={detectionActionRef}
              kind="detections"
              listId="scan-result-detections-list"
              onShowMore={() => revealMore("detections")}
              statusRef={detectionStatusRef}
              t={t}
              totalCount={report.findings.length}
              visibleCount={activePagination.visibleDetections}
            />
          </div>
        ) : (
          <p className="report-part__note">
            {t(
              developmentDemoScan
                ? "developmentDemoNoMatchDescription"
                : "noKnownMatchDescription",
            )}
          </p>
        )}
      </section>

      <section aria-labelledby="scan-action-title" className="report-part">
        <h3 id="scan-action-title">{t("actionHeading")}</h3>
        <div className="notice">
          <ToneIcon tone="neutral" />
          <p data-testid="scan-action-statement">{t("actionReportOnly")}</p>
        </div>
      </section>

      <details
        className="diagnostic-details scan-result-provenance"
        data-testid="scan-result-provenance"
        data-trust-mode={databaseTrustMode ?? undefined}
      >
        <summary>{t("examinedByHeading")}</summary>
        <dl className="diagnostic-grid">
          {report.engines.map((engine) => (
            <div className="diagnostic-grid__wide" data-engine={engine.id} key={engine.id}>
              <dt>{t(engineNameKeys[engine.id])}</dt>
              <dd>
                {t(engineStatusKeys[engine.status] ?? "unknownValue")}
                {engine.programVersion &&
                  ` · ${t("engineVersion", { version: engine.programVersion })}`}
                {engine.id === "nazar-hash" &&
                  report.signatureCount === 0 &&
                  ` · ${t("hashEngineNoRecords")}`}
                <SignatureSourceList sources={engine.signatureSources} t={t} />
              </dd>
            </div>
          ))}
          <div>
            <dt>{t("filesScanned")}</dt>
            <dd>{report.filesScanned.toLocaleString(language)}</dd>
          </div>
          <div>
            <dt>{t("bytesScanned")}</dt>
            <dd>{formatBytes(report.bytesScanned, language)}</dd>
          </div>
          {hasDatabaseIdentity && databaseTrustMode && (
            <>
              <div>
                <dt>{t("databaseTrust")}</dt>
                <dd data-testid="scan-result-trust-mode">
                  {formatDatabaseTrustMode(databaseTrustMode, t)}
                </dd>
              </div>
              <div>
                <dt>{t("databaseVersion")}</dt>
                <dd data-testid="scan-result-database-version">{report.databaseVersion}</dd>
              </div>
              <div>
                <dt>{t("releaseSequence")}</dt>
                <dd data-testid="scan-result-release-sequence">
                  {report.databaseReleaseSequence?.toLocaleString(language)}
                </dd>
              </div>
              <div>
                <dt>{t("activeSignatures")}</dt>
                <dd data-testid="scan-result-signature-count">
                  {report.signatureCount.toLocaleString(language)}
                </dd>
              </div>
              <div className="diagnostic-grid__wide">
                <dt>{t("databasePackageDigest")}</dt>
                <dd>
                  <code data-testid="scan-result-package-sha256">
                    {report.databasePackageSha256}
                  </code>
                </dd>
              </div>
            </>
          )}
        </dl>
      </details>
    </div>
  );
}

function createResultPagination(report: ScanReport): ResultPaginationState {
  return {
    report,
    visibleDetections: initialVisibleResultCount(report.findings.length),
    visibleIssues: initialVisibleResultCount(groupCoverageIssues(report.coverageIssues).length),
    focusTarget: null,
  };
}

function ResultPager({
  actionRef,
  kind,
  listId,
  onShowMore,
  statusRef,
  t,
  totalCount,
  visibleCount,
}: {
  actionRef: RefObject<HTMLButtonElement | null>;
  kind: ResultListKind;
  listId: string;
  onShowMore: () => void;
  statusRef: RefObject<HTMLParagraphElement | null>;
  t: TranslateFn;
  totalCount: number;
  visibleCount: number;
}) {
  if (totalCount <= RESULT_INITIAL_COUNT) return null;

  const remaining = remainingResultCount(visibleCount, totalCount);
  const nextVisibleCount = nextVisibleResultCount(visibleCount, totalCount);
  const nextPageCount = nextVisibleCount - visibleCount;
  const sectionLabel = t(kind === "detections" ? "detections" : "issues");
  const buttonLabel = t("showMoreResults", {
    count: nextPageCount,
    remaining,
  });

  return (
    <div className="result-pagination">
      <p
        aria-atomic="true"
        aria-live="polite"
        className="result-pagination__status"
        data-testid={`scan-${kind}-pagination-status`}
        ref={statusRef}
        role="status"
        tabIndex={remaining === 0 ? -1 : undefined}
      >
        {remaining === 0
          ? t("resultListComplete", { count: totalCount })
          : t("resultListProgress", {
              visible: visibleCount,
              total: totalCount,
              remaining,
            })}
      </p>
      {remaining > 0 && (
        <button
          aria-controls={listId}
          aria-label={`${sectionLabel}: ${buttonLabel}`}
          className="secondary-action result-pagination__action"
          data-testid={`scan-${kind}-show-more`}
          onClick={onShowMore}
          ref={actionRef}
          type="button"
        >
          {buttonLabel}
        </button>
      )}
    </div>
  );
}

function ElapsedTime({ startedAt, t }: { startedAt: number; t: TranslateFn }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const interval = window.setInterval(() => setNow(Date.now()), 1_000);
    return () => window.clearInterval(interval);
  }, []);
  const total = Math.max(0, Math.floor((now - startedAt) / 1_000));
  const minutes = Math.floor(total / 60);
  return (
    <span className="scan-live-metrics" data-testid="scan-elapsed">
      {minutes === 0
        ? t("scanElapsedSeconds", { seconds: total })
        : t("scanElapsedMinutes", { minutes, seconds: total % 60 })}
    </span>
  );
}

function SignatureSourceList({ sources, t }: { sources: SignatureSource[]; t: TranslateFn }) {
  if (sources.length === 0) return null;
  return (
    <ul className="signature-sources">
      {sources.map(({ name, identity }) => (
        <li key={name}>
          <span>{name}</span>{" "}
          {identity.startsWith("version:") ? (
            t("signatureVersion", { version: identity.slice("version:".length) })
          ) : (
            <code>{identity}</code>
          )}
        </li>
      ))}
    </ul>
  );
}

function renderEngineError(message: string | null, t: TranslateFn): ReactNode {
  return message ? (
    <>
      <p className="inline-error" role="alert">{t("engineRecheckFailed")}</p>
      {renderTechnicalError(message, t)}
    </>
  ) : null;
}

function fileName(path: string): string {
  return path.split(/[\\/]/).filter(Boolean).pop() ?? path;
}

const agentErrorTranslationKeys: Record<AgentErrorCode, TranslationKey> = {
  agent_busy: "errorAgentBusy",
  unauthorized: "errorUnauthorized",
  unsupported_protocol: "errorUnsupportedProtocol",
  invalid_request: "errorInvalidRequest",
  invalid_path: "errorInvalidPath",
  frame_too_large: "errorFrameTooLarge",
  scan_cancelled: "errorScanCancelled",
  scan_failed: "errorScanFailed",
  scan_limit_exceeded: "errorScanLimitExceeded",
  scan_timed_out: "errorScanTimedOut",
  signature_generation_gone: "errorSignatureGenerationGone",
};

function scanIssueLabel(code: CoverageIssueCode, t: TranslateFn): string {
  return t(coverageIssueKeys[code] ?? "issueUnknown");
}

function agentErrorLabel(code: AgentErrorCode, t: TranslateFn): string {
  return t(agentErrorTranslationKeys[code] ?? "errorUnknown");
}

function renderTechnicalError(message: string, t: TranslateFn): ReactNode {
  return (
    <details className="technical-error">
      <summary>{t("technicalDetails")}</summary>
      <code>{message}</code>
    </details>
  );
}

function formatPlatform(platform: string): string {
  const normalized = platform.toLowerCase();
  if (normalized === "windows") return "Windows";
  if (normalized === "linux") return "Linux";
  if (normalized === "macos" || normalized === "darwin") return "macOS";
  return platform;
}

function formatReleaseChannel(
  channel: DashboardSnapshot["releaseChannel"],
  t: TranslateFn,
): string {
  if (channel === "stable") return t("channelStable");
  if (channel === "preview") return t("channelPreview");
  return t("channelDevelopment");
}

function formatBuildProfile(
  profile: DashboardSnapshot["buildProfile"],
  t: TranslateFn,
): string {
  return t(profile === "release" ? "profileRelease" : "profileDebug");
}

function formatDatabaseTrustMode(
  mode: DatabaseStatus["trustMode"],
  t: TranslateFn,
): string {
  if (mode === "stable") return t("trustStable");
  if (mode === "preview") return t("trustPreview");
  return t("trustDevelopmentDemo");
}

function formatBytes(bytes: number, language: Language): string {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  const safeBytes = Number.isFinite(bytes) && bytes > 0 ? bytes : 0;
  const unitIndex = Math.min(
    safeBytes === 0 ? 0 : Math.floor(Math.log(safeBytes) / Math.log(1024)),
    units.length - 1,
  );
  const value = safeBytes / 1024 ** unitIndex;
  const formatted = new Intl.NumberFormat(language, {
    maximumFractionDigits: unitIndex === 0 ? 0 : 1,
  }).format(value);
  return `${formatted} ${units[unitIndex]}`;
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
