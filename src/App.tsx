import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { invoke } from "@tauri-apps/api/core";
import { ExportWindow } from "./ExportWindow";
import { formatBytes, formatWhen, signatureText } from "./formatting.js";
import { HistoryPage } from "./HistoryPage";
import { entryTime, lastEndedScan, newerUnreadable, noLastScanKey, savingNote } from "./historyView.js";
import {
  detectLanguage,
  LANGUAGE_STORAGE_KEY,
  translate,
  trialKeys,
  type Language,
  type TranslateFn,
  type TranslationKey,
} from "./i18n";
import { Icon, ToneIcon, type IconName, type Tone } from "./Icon";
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
import { NoticesWindow } from "./NoticesWindow";
import type { ReportedScan } from "./reportText.js";
import {
  engineRemark,
  isHarmlessTest,
  scanTitle,
  scanTone,
  type ScanEnd,
} from "./resultText.js";
import { scanHeadline, summarizeReport } from "./scanHeadline.js";
import {
  CoverageTable,
  ScanEndNotice,
  ScanResultView,
  SignatureSourceList,
  formatDatabaseTrustMode,
  renderTechnicalError,
} from "./ScanResultView";
import { ShownName, ShownPlace } from "./ShownName";
import type {
  ScanHistory,
  ScanHistoryEntry,
  ScanHistoryState,
  ScanRecord,
  ScanSaving,
} from "./scanHistory";
import {
  engineStateKeys,
  quickPlaceKeys,
  type ContentEngineHealth,
  type DatabaseTrustMode,
  type QuickPlace,
  type ScanCommandResult,
  type ScanScope,
} from "./scanReport";
import {
  ConsentWindow,
  SignaturePanel,
  WithdrawWindow,
  signatureLineText,
  useSignatureUpdates,
} from "./SignaturePanel";
import { answerOrder, consentOffer, homeNotice, type LastScan } from "./signatureView.js";
import { useUsbSticks, UsbSticks, type UsbStick } from "./UsbSticks";
import { useScanHistory } from "./useScanHistory";
import nazarMarkUrl from "../assets/brand/nazar-mark.svg";
import "./App.css";

type ModuleId = "scanner" | "realtime" | "firewall" | "vpn";
type ModuleState = "in_development" | "planned";
type PageId = "home" | "scan" | "history" | ProductAreaId | "roadmap";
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
type ScanUiState = "idle" | "selecting" | "queued" | "running" | "cancellation_requested";
type DatabaseUiState = "idle" | "running";
type DashboardSnapshot = {
  productName: string;
  appVersion: string;
  buildId: string;
  releaseChannel: "development" | "preview" | "stable";
  trial: boolean;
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

type ScanStartResult = {
  state: "started" | "cancelled_by_user";
  scanId: string | null;
  /** `null` for a quick scan. */
  selectedPath: string | null;
};

/** What is scanned: one place, or for the quick scan the places that the Agent knows itself. */
type ScanPlace = { scope: ScanScope; selectedPath: string | null };

type ScanChoice = "file" | "folder" | "quick" | UsbStick;

type ScanStatus = {
  scanId: string;
  scope: ScanScope;
  selectedPath: string | null;
  state: "queued" | "running" | "cancellation_requested" | "completed" | "agent_rejected" | "cancelled_by_user" | "timed_out" | "failed";
  progress: ScanProgress | null;
  result: ScanCommandResult | null;
  error: string | null;
  historyId?: string | null;
  /** `null` until the scan has ended. */
  history?: ScanSaving | null;
  /** As in the record, in seconds since 1970; `null` until the scan has ended. */
  endedAt?: number | null;
};

/** How the scan on the scan page ended, and what became of its record. */
type LastEnd = {
  state: ScanHistoryState;
  scope: ScanScope;
  selectedPath: string | null;
  id: string | null;
  saving: ScanSaving | null;
  /** The list was read after the end. */
  listed: boolean;
  /** Taken from the history after a start; it was not made in this session. */
  entry: ScanHistoryEntry | null;
};

type ScanProgress = {
  scanId: string;
  target: string;
  /** Only in a quick scan. */
  place?: QuickPlace;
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

/**
 * An area is planned while none of its modules can be used yet. The history stands in the place of
 * the activity center until that has more to show; the roadmap still names it.
 */
const navigationAreas = productAreas.map((area) => ({
  ...area,
  planned: area.moduleIds.every((moduleId) => {
    const state = roadmapModules.find((module) => module.id === moduleId)?.state;
    return state !== undefined && isPlannedState(state);
  }),
})).filter((area) => area.id !== "activity");

function isPlannedState(state: RoadmapModuleState): boolean {
  return state === "planned" || state === "next" || state === "scope";
}

/** What the program answers when the chosen stick is no longer there. */
const USB_STICK_GONE = "usb_stick_gone";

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
  const [activeScanPlace, setActiveScanPlace] = useState<ScanPlace | null>(null);
  const [activeScanProgress, setActiveScanProgress] = useState<ScanProgress | null>(null);
  const [scanStartedAt, setScanStartedAt] = useState<number | null>(null);
  const [scanResult, setScanResult] = useState<ScanCommandResult | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [lastScanAt, setLastScanAt] = useState<number | null>(null);
  const [lastEnd, setLastEnd] = useState<LastEnd | null>(null);
  /** The error belongs to a scan that never began or whose end is not known. */
  const [errorWithoutEnd, setErrorWithoutEnd] = useState(false);
  const [pickerClosed, setPickerClosed] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [exported, setExported] = useState(false);
  const [noticesOpen, setNoticesOpen] = useState(false);
  const [historyVisit, setHistoryVisit] = useState(0);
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
  const historyTitleRef = useRef<HTMLHeadingElement>(null);
  const areaTitleRef = useRef<HTMLHeadingElement>(null);
  const roadmapTitleRef = useRef<HTMLHeadingElement>(null);
  const roadmapPhaseTitleRef = useRef<HTMLHeadingElement>(null);
  const scansBegunRef = useRef(0);
  const previousPageRef = useRef<PageId>(activePage);
  const previousRoadmapPhaseRef = useRef<RoadmapPhaseId>(roadmapPhase);
  const t = (key: TranslationKey, variables?: Record<string, string | number>) =>
    translate(language, (snapshot?.trial && trialKeys[key]) || key, variables);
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

  const forgetLastScan = () => {
    scansBegunRef.current += 1;
    setScanResult(null);
    setScanError(null);
    setLastScanAt(null);
    setLastEnd(null);
    setExporting(false);
    setExported(false);
  };

  /** After a start, home and the status bar go on with the newest scan of the history. */
  const restoreLastScan = async (history: ScanHistory | null, begun = scansBegunRef.current) => {
    const entry = history && lastEndedScan(history.entries);
    if (!entry) return;
    // Without its report a completed scan is no longer called completed.
    const record = await invoke<ScanRecord>("get_scan_record", { id: entry.id }).catch(() => null);
    if (scansBegunRef.current !== begun) return;
    setScanResult(record?.result ?? null);
    setLastScanAt(entryTime(entry));
    setLastEnd({
      state:
        entry.state === "completed" && !record?.result?.report ? "unreadable" : entry.state,
      scope: entry.scope,
      selectedPath: entry.selectedPath,
      id: entry.id,
      saving: "saved",
      listed: true,
      entry,
    });
  };

  const scans = useScanHistory((deletedId, history) => {
    // What was deleted does not stay on home either.
    if (!lastEnd?.id || lastEnd.saving !== "saved") return;
    const kept = history?.available
      ? history.entries.some(({ id }) => id === lastEnd.id)
      : deletedId !== null && deletedId !== lastEnd.id;
    if (kept) return;
    forgetLastScan();
    void restoreLastScan(history);
  });

  const startScan = async (choice: ScanChoice) => {
    setScanState("selecting");
    setScanError(null);
    setErrorWithoutEnd(false);
    setPickerClosed(false);

    try {
      const result = await (choice === "quick"
        ? invoke<ScanStartResult>("start_quick_scan")
        : choice === "file"
          ? invoke<ScanStartResult>("pick_file_and_start_scan", { language })
          : choice === "folder"
            ? invoke<ScanStartResult>("pick_folder_and_start_scan", { language })
            : invoke<ScanStartResult>("scan_usb_stick", { id: choice.id, language }));
      if (result.state === "cancelled_by_user" || !result.scanId) {
        // Nothing was scanned, so the last scan stays the last one.
        setPickerClosed(true);
        setScanState("idle");
        return;
      }

      forgetLastScan();
      updateActiveScanId(result.scanId);
      setActiveScanPlace({
        scope: choice === "quick" ? "quick" : "place",
        selectedPath: result.selectedPath,
      });
      setActiveScanProgress(null);
      setScanState("queued");
      setActivePage("scan");
    } catch (error) {
      setScanError(formatInvokeError(error, t("unknownApplicationError")));
      setErrorWithoutEnd(true);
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
    setErrorWithoutEnd(false);
    setPickerClosed(false);
    setScanError(null);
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
        setErrorWithoutEnd(true);
      }
      if (!result.scan || !result.scan.scanId || !result.scan.selectedPath) {
        setScanState("idle");
        return;
      }

      forgetLastScan();
      updateActiveScanId(result.scan.scanId);
      setActiveScanPlace({ scope: "place", selectedPath: result.scan.selectedPath });
      setActiveScanProgress(null);
      setScanState("queued");
    } catch (error) {
      setScanError(formatInvokeError(error, t("unknownApplicationError")));
      setErrorWithoutEnd(true);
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
    // A scan can begin while the list is still being read.
    const begun = scansBegunRef.current;
    void scans.refresh().then((history) => restoreLastScan(history, begun));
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
        setActiveScanPlace((current) =>
          current?.scope === status.scope && current.selectedPath === status.selectedPath
            ? current
            : { scope: status.scope, selectedPath: status.selectedPath },
        );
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
          setScanResult(status.result);
          setLastScanAt(status.endedAt ?? Math.floor(Date.now() / 1_000));
          setLastEnd({
            state: status.state,
            scope: status.scope,
            selectedPath: status.selectedPath,
            id: status.historyId ?? null,
            saving: status.history ?? null,
            listed: false,
            entry: null,
          });
          // A finished scan also clears an earlier failed cancel request, so its result is not hidden.
          setScanError(status.error ?? null);
          setErrorWithoutEnd(false);
          updateActiveScanId(null);
          setActiveScanPlace(null);
          setActiveScanProgress(null);
          setScanState("idle");
          void refreshAgentStatus();
          const begun = scansBegunRef.current;
          const relist = async () => {
            const history = await scans.refresh();
            if (!history || scansBegunRef.current !== begun) return;
            setLastEnd((current) => current && { ...current, listed: true });
          };
          void relist();
          if (!status.history) {
            // A slow disk: the record may still be on its way, so the note is corrected once.
            window.setTimeout(async () => {
              const later = await invoke<ScanStatus>("get_scan_status", {
                scanId: activeScanId,
              }).catch(() => null);
              const saving = later?.history;
              if (!saving || scansBegunRef.current !== begun) return;
              setLastEnd(
                (current) =>
                  current && { ...current, id: later.historyId ?? null, saving, listed: false },
              );
              void relist();
            }, 4_000);
          }
        }
      } catch (error) {
        if (disposed) return;
        setScanError(formatInvokeError(error, t("unknownApplicationError")));
        setErrorWithoutEnd(true);
        updateActiveScanId(null);
        setActiveScanPlace(null);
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
          : activePage === "history"
            ? historyTitleRef.current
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

  const reportedScan = useMemo<ReportedScan | null>(
    () =>
      lastEnd && {
        state: lastEnd.state,
        result: scanResult,
        endedAt: lastScanAt,
        harmlessTest: isHarmlessTest(
          scanResult ??
            lastEnd.entry ?? { developmentFixture: false, databaseTrustMode: null },
        ),
        programVersion: lastEnd.entry
          ? lastEnd.entry.programVersion
          : (snapshot?.appVersion ?? null),
        scope: lastEnd.scope,
        selectedPath: lastEnd.selectedPath,
        technicalError: scanError,
      },
    [lastEnd, scanResult, lastScanAt, scanError, snapshot],
  );

  // Only on Windows does the Agent know such places, and only there are sticks listed.
  const quickScanAvailable = snapshot?.platform === "windows";
  const usbSticks = useUsbSticks(quickScanAvailable && activePage === "scan");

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
      : scanError ||
          (lastEnd &&
            !["cancelled_by_user", "unreadable"].includes(lastEnd.state) &&
            !scanResult?.report)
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
  const lastScanEnd: ScanEnd | null = lastEnd && {
    state: lastEnd.state,
    summary: scanResult?.report ? summarizeReport(scanResult.report) : null,
    harmlessTest: scanIsDevelopmentDemo,
  };
  const lastScanTone: Tone =
    scanError && errorWithoutEnd ? "warning" : lastScanEnd ? scanTone(lastScanEnd) : "neutral";
  const lastScanTitle =
    scanError && errorWithoutEnd
      ? t("scanGaveNoResult")
      : lastScanEnd
        ? scanTitle(lastScanEnd, language, t)
        : t(noLastScanKey(scans.history, scans.error !== null));
  const lastScanTime =
    lastScanAt === null ? null : formatWhen(lastScanAt, Math.floor(Date.now() / 1_000), language);
  // An error of a new attempt does not carry the time of the scan before it.
  const lastScanTitleTime = scanError && errorWithoutEnd ? null : lastScanTime;
  const lastScanNote = lastEnd && !errorWithoutEnd && savingNote(lastEnd, scans.history);
  const lastReport = scanError ? null : (scanResult?.report ?? null);
  // What did not start has no place, and the one of the scan before it does not stand in for it.
  const failedStart = scanError !== null && errorWithoutEnd;
  const lastScanPlace: ScanPlace = failedStart || !lastEnd ? { scope: "place", selectedPath: null } : lastEnd;
  // In development builds the hash database blocks nothing and its demo record protects nothing.
  const hashTone: Tone =
    isDevelopmentBuild &&
    (databaseStatus?.state === "not_installed" || (developmentDemoActive && agentDatabaseReady))
      ? "neutral"
      : toneOf(databaseReadiness);
  const engineWillExamine = contentEngineState === "ready" || contentEngineState === "checking";
  const quickScanActive = scanIsActive && activeScanPlace?.scope === "quick";
  const scanSteps = (
    <>
      <h3>{t("scanStepsTitle")}</h3>
      <ol>
        <li>{t(quickScanActive ? "quickStepList" : "scanStepList")}</li>
        <li>{t("scanStepHash")}</li>
        {agentDatabaseReady && <li>{t("scanStepHashCompare")}</li>}
        {engineWillExamine && (
          <>
            <li>{t("scanStepLoad")}</li>
            <li>{t("scanStepExamine")}</li>
          </>
        )}
      </ol>
      {engineWillExamine && <p>{t("scanStepsInParts")}</p>}
      <p>{t(quickScanActive ? "quickStepsLimit" : "scanStepsLimit")}</p>
      {engineWillExamine && <p>{t("scanStepsUnknown")}</p>}
    </>
  );
  const noScanKey = quickScanAvailable ? "noScanDescriptionQuick" : "noScanDescription";
  const scanBlocked = !manualScanAvailable || scanState !== "idle" || databaseState === "running";
  const scanButtons = (
    <div className="scan-actions">
      {activePage === "home" && quickScanAvailable && notice && (
        // The large button of home has something else to say then.
        <button
          className="secondary-action"
          disabled={scanBlocked}
          onClick={() => void startScan("quick")}
          type="button"
        >
          {t("quickScan")}
        </button>
      )}
      <button
        className={
          activePage === "scan" && !quickScanAvailable ? "primary-action" : "secondary-action"
        }
        disabled={scanBlocked}
        onClick={() => void startScan("file")}
        type="button"
      >
        {t("selectFileAndScan")}
      </button>
      <button
        className="secondary-action"
        disabled={scanBlocked}
        onClick={() => void startScan("folder")}
        type="button"
      >
        {t("selectFolderAndScan")}
      </button>
    </div>
  );
  const reportWriter = {
    appVersion: snapshot.appVersion,
    platform: formatPlatform(snapshot.platform),
  };
  const runHomeAction = () => {
    if (scanIsActive) {
      setActivePage("scan");
    } else if (notice) {
      noticeActions[notice.action].run();
    } else if (homeStatus === "ready") {
      if (quickScanAvailable) void startScan("quick");
      else setActivePage("scan");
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
          <NavigationItem
            active={activePage === "history"}
            icon="activity"
            label={t("navHistory")}
            onSelect={() => {
              // Chosen again while a record is open, it leads back to the list.
              setHistoryVisit((visit) => visit + 1);
              setActivePage("history");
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
                                : homeStatus === "ready" && quickScanAvailable
                                  ? "quickScan"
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
                  {lastScanTitleTime && !scanIsActive && <span>{lastScanTitleTime}</span>}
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
                    <ShownPlace
                      scope={lastScanPlace.scope}
                      selectedPath={lastScanPlace.selectedPath}
                      t={t}
                    />
                  </div>
                  {!failedStart && newerUnreadable(scans.history, lastEnd?.id ?? null) && (
                    <p className="inline-warning" data-testid="newer-record-unreadable">
                      {t("newerRecordUnreadable")}
                    </p>
                  )}
                  <CoverageTable
                    counts={lastReport?.coverageCounts ?? null}
                    findingCount={lastReport?.findings.length ?? null}
                    findingTone={scanIsDevelopmentDemo ? "neutral" : "error"}
                    labelledBy="last-scan-title"
                    language={language}
                    t={t}
                  />
                  {lastReport && engineRemark(lastReport, t) && (
                    <p className="inline-warning">{engineRemark(lastReport, t)}</p>
                  )}
                  {!lastReport && !scanIsActive && manualScanAvailable && (
                    <p className="muted">{t(noScanKey)}</p>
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

                    {quickScanAvailable && (
                      <div className="quick-scan">
                        <button
                          aria-describedby="quick-scan-where"
                          className="primary-action"
                          data-testid="start-quick-scan"
                          disabled={scanBlocked}
                          onClick={() => void startScan("quick")}
                          type="button"
                        >
                          {t("quickScan")}
                        </button>
                        <p className="muted" id="quick-scan-where">{t("quickScanWhere")}</p>
                      </div>
                    )}
                    {scanButtons}
                    <UsbSticks
                      disabled={scanBlocked}
                      language={language}
                      onScan={(stick) => void startScan(stick)}
                      sticks={usbSticks}
                      t={t}
                    />
                    {pickerClosed && (
                      <p className="inline-note" role="status">
                        {t("scanPickerCancelledDescription")}
                      </p>
                    )}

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
                          !snapshot.trial &&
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
                    {lastScanTitleTime && !scanIsActive && <span>{lastScanTitleTime}</span>}
                  </p>
                  <div className="scan-results__header">
                    <ToneIcon size={22} tone={scanIsActive ? "neutral" : lastScanTone} />
                    <h2 aria-live="polite" id="scan-result-title">
                      {scanIsActive
                        ? t("waitingForResult")
                        : lastScanTitle}
                    </h2>
                  </div>

                  {activeScanPlace && scanState !== "idle" && (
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
                        {quickScanActive && activeScanProgress?.place && (
                          <span data-testid="scan-current-place">
                            {t("quickCurrentPlace", {
                              place: t(quickPlaceKeys[activeScanProgress.place] ?? "unknownValue"),
                            })}
                          </span>
                        )}
                        {activeScanProgress?.currentPath && (
                          <span className="scan-live-metrics">{t("scanLastReportedFile")}</span>
                        )}
                        {quickScanActive && !activeScanProgress?.currentPath ? (
                          <span>{t("quickScan")}</span>
                        ) : (
                          <code>
                            <ShownName>
                              {activeScanProgress?.currentPath ?? activeScanPlace.selectedPath ?? ""}
                            </ShownName>
                          </code>
                        )}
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
                        <p className="inline-error" role="alert">
                          {t(scanError === USB_STICK_GONE ? "usbGone" : "scanOperationFailed")}
                        </p>
                        {scanError !== USB_STICK_GONE && renderTechnicalError(scanError, t)}
                      </>
                    )}
                    {scanIsActive && (
                      <div className="scan-waiting" data-testid="scan-waiting">
                        {scanSteps}
                        <p>{t("scanMayLeave")}</p>
                      </div>
                    )}
                    {!scanIsActive && !scanError && lastEnd && !scanResult && (
                      <ScanEndNotice
                        errorCode={null}
                        scope={lastEnd.scope}
                        state={lastEnd.state}
                        t={t}
                      />
                    )}
                    {!scanIsActive && !scanError && !lastEnd && !scanResult && (
                      <div className="scan-waiting">
                        {manualScanAvailable && <p>{t(noScanKey)}</p>}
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
                        fromHistory={Boolean(lastEnd?.entry)}
                        language={language}
                        result={scanResult}
                        scannedAt={lastScanAt}
                        scope={lastEnd?.scope ?? "place"}
                        t={t}
                      />}
                  </div>
                  {lastScanNote && !scanIsActive && (
                    <div className="pane__footer scan-results__footer">
                      {lastEnd.state !== "unreadable" && (
                        <button
                          className="secondary-action"
                          onClick={() => {
                            setExported(false);
                            setExporting(true);
                          }}
                          type="button"
                        >
                          {t("exportOpen")}
                        </button>
                      )}
                      <p
                        aria-live="polite"
                        className={lastScanNote.tone === "warning" ? "inline-warning" : "muted"}
                        data-testid="scan-saving-note"
                      >
                        {exported && `${t("exportSaved")} `}
                        {t(lastScanNote.key)}
                      </p>
                    </div>
                  )}
                </section>
              </div>
            </div>
          ) : activePage === "history" ? (
            <HistoryPage
              key={historyVisit}
              language={language}
              now={Math.floor(Date.now() / 1_000)}
              scans={scans}
              t={t}
              titleRef={historyTitleRef}
              writer={reportWriter}
            />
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
              : lastScanTitle}
        </span>
        <span aria-label={t("buildMetadata")} className="build-metadata">
          v{snapshot.appVersion} · {t("buildLabel")} {snapshot.buildId} ·{" "}
          {formatReleaseChannel(snapshot.releaseChannel, t)} ·{" "}
          {/* The compiler setting "release" would read as if the trial were one. */}
          {!snapshot.trial && `${formatBuildProfile(snapshot.buildProfile, t)} · `}
          {formatPlatform(snapshot.platform)}
        </span>
        {/* Only the trial build carries foreign programs and the notices for them. */}
        {snapshot.trial && (
          <span>
            <button
              className="text-action"
              data-testid="open-notices"
              onClick={() => setNoticesOpen(true)}
              type="button"
            >
              {t("noticesOpen")}
            </button>
          </span>
        )}
      </footer>

      {noticesOpen && <NoticesWindow onClose={() => setNoticesOpen(false)} t={t} />}

      {exporting && reportedScan && (
        <ExportWindow
          language={language}
          onClose={() => setExporting(false)}
          onSaved={() => {
            setExporting(false);
            setExported(true);
          }}
          scan={reportedScan}
          t={t}
          writer={reportWriter}
        />
      )}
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

function renderEngineError(message: string | null, t: TranslateFn): ReactNode {
  return message ? (
    <>
      <p className="inline-error" role="alert">{t("engineRecheckFailed")}</p>
      {renderTechnicalError(message, t)}
    </>
  ) : null;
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

function scanProgressEquals(left: ScanProgress | null, right: ScanProgress | null): boolean {
  if (left === right) return true;
  if (!left || !right) return false;

  return (
    left.scanId === right.scanId &&
    left.target === right.target &&
    left.place === right.place &&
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
