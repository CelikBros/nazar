import type { TranslationKey } from "./i18n";

/** The report and engine types of the Agent protocol (crates/nazar-protocol), with their texts. */

export type EngineId = "nazar-hash" | "clamav";
export type EngineStatus = "ran" | "not_configured" | "unavailable" | "failed" | "timed_out";
export type ContentEngineState = "not_configured" | "checking" | "ready" | "no_signatures" | "unavailable";
export type OverallCoverage = "no_known_gap" | "unverified" | "incomplete";
export type CoverageSource = "nazar" | "clamav";

export type CoverageIssueCode =
  | "additional_streams"
  | "depth_limit_reached"
  | "entry_unavailable"
  | "file_changed"
  | "file_too_large"
  | "file_unavailable"
  | "link_or_reparse_point_skipped"
  | "metadata_unavailable"
  | "unsupported_file_type"
  | "damaged_archive"
  | "embedded_archive"
  | "encrypted_content"
  | "inconsistent_archive"
  | "inspection_failed"
  | "limit_exceeded"
  | "unsupported_compression"
  | "unsupported_container"
  | "zip64_entry"
  | "changed_during_scan"
  | "engine_error"
  | "engine_interrupted"
  | "engine_no_result"
  | "engine_skipped"
  | "unreadable"
  | "unsupported_path"
  | "network_place"
  | "startup_entry_without_file"
  | "startup_entry_unclear";

export type SignatureSource = { name: string; identity: string };

export type ContentEngineHealth = {
  state: ContentEngineState;
  identity: {
    id: EngineId;
    programVersion: string;
    signatureSources: SignatureSource[];
    /** Absent for signatures from a folder of the developer. */
    signatureGeneration: number | null;
    /** The newest build date, in seconds since 1970. */
    signaturesBuiltAt: number | null;
  } | null;
};

export type CoverageCounts = {
  examined: number;
  structureVerified: number;
  coverageUnverified: number;
  partiallyExamined: number;
  notExamined: number;
};

export type CoverageIssue = { path: string; source: CoverageSource; code: CoverageIssueCode };

/** What is true of the whole scan and of no single path. */
export type ScanNoteCode =
  | "cloud_only_files"
  | "cloud_only_folders"
  | "time_limit"
  | "file_limit"
  | "engine_stopped"
  | "signatures_changed"
  | "other_kind"
  | "too_large"
  | "unseen_programs";

export type ScanNote = { code: ScanNoteCode; count: number };

/** `quick`: the Agent looked only at the places it knows itself; such a report is never without a gap. */
export type ScanScope = "place" | "quick";
export type QuickPlace = "downloads" | "startup" | "desktop" | "temporary" | "programs";

/** One place of a quick scan. A file that lies in two of them is counted in the first. */
export type QuickPlaceReport = {
  place: QuickPlace;
  /** Of the files that were meant to be examined; all places together give the counts of the report. */
  counts: CoverageCounts;
  /** Among `counts.notExamined`. */
  notReached: number;
  /** Among `counts.notExamined`. */
  tooLarge: number;
  /** Beside `counts`. */
  otherKind: number;
  /** Beside `counts`. */
  cloudOnly: number;
  /** Entries of the startup, not files, that start nothing. No gap. Left out when there is none. */
  withoutEffect?: number;
  /** `false`: there may be more than was listed. */
  complete: boolean;
};

export type ScanReport = {
  /** Empty for a quick scan. */
  target: string;
  /** Left out for one place. */
  scope?: ScanScope;
  /** Only for a quick scan. */
  places?: QuickPlaceReport[];
  /** The names of the entries that `withoutEffect` counts. */
  entriesWithoutEffect?: string[];
  databaseVersion: string | null;
  databaseReleaseSequence: number | null;
  databasePackageSha256: string | null;
  signatureCount: number;
  filesSeen: number;
  filesScanned: number;
  bytesScanned: number;
  engines: Array<{
    id: EngineId;
    programVersion: string | null;
    signatureSources: SignatureSource[];
    signatureGeneration: number | null;
    signaturesBuiltAt: number | null;
    status: EngineStatus;
  }>;
  coverageCounts: CoverageCounts;
  overallCoverage: OverallCoverage;
  findings: Array<{ path: string; sha256: string; engineId: EngineId; ruleName: string }>;
  coverageIssues: CoverageIssue[];
  scanNotes: ScanNote[];
  /** `false`: a limit ended the list, and there are more files than `filesSeen`. */
  fileListComplete: boolean;
  actions: never[];
  actionPolicy: "report_only";
  reportTruncated: boolean;
};

export type DatabaseTrustMode = "development_demo" | "preview" | "stable";
export type AgentErrorCode =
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
  | "signature_generation_gone"
  | "quick_scan_unavailable";

export type ScanCommandResult = {
  state: "completed" | "agent_rejected" | "cancelled_by_user" | "timed_out";
  selectedPath: string | null;
  report: ScanReport | null;
  errorCode: AgentErrorCode | null;
  databaseTrustMode: DatabaseTrustMode | null;
  developmentFixture: boolean;
};

export const agentErrorKeys: Record<AgentErrorCode, TranslationKey> = {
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
  quick_scan_unavailable: "errorQuickScanUnavailable",
};

export const engineNameKeys: Record<EngineId, TranslationKey> = {
  "nazar-hash": "engineNazarHash",
  clamav: "engineClamav",
};

export const engineStatusKeys: Record<EngineStatus, TranslationKey> = {
  ran: "engineStatusRan",
  not_configured: "engineStatusNotConfigured",
  unavailable: "engineStatusUnavailable",
  failed: "engineStatusFailed",
  timed_out: "engineStatusTimedOut",
};

export const engineStateKeys: Record<ContentEngineState, TranslationKey> = {
  not_configured: "engineStateNotConfigured",
  checking: "engineStateChecking",
  ready: "engineStateReady",
  no_signatures: "engineStateNoSignatures",
  unavailable: "engineStateUnavailable",
};

export const coverageSourceKeys: Record<CoverageSource, TranslationKey> = {
  nazar: "sourceNazar",
  clamav: "sourceClamav",
};

/** From best to worst, as the Agent orders them. */
export const coverageClasses: ReadonlyArray<{
  id: keyof CoverageCounts;
  labelKey: TranslationKey;
  hintKey: TranslationKey;
}> = [
  { id: "examined", labelKey: "coverageExamined", hintKey: "coverageExaminedHint" },
  {
    id: "structureVerified",
    labelKey: "coverageStructureVerified",
    hintKey: "coverageStructureVerifiedHint",
  },
  {
    id: "coverageUnverified",
    labelKey: "coverageUnverified",
    hintKey: "coverageUnverifiedHint",
  },
  {
    id: "partiallyExamined",
    labelKey: "coveragePartiallyExamined",
    hintKey: "coveragePartiallyExaminedHint",
  },
  { id: "notExamined", labelKey: "coverageNotExamined", hintKey: "coverageNotExaminedHint" },
];

export const coverageIssueKeys: Record<CoverageIssueCode, TranslationKey> = {
  additional_streams: "issueAdditionalStreams",
  depth_limit_reached: "issueDepthLimitReached",
  entry_unavailable: "issueEntryUnavailable",
  file_changed: "issueFileChanged",
  file_too_large: "issueFileTooLarge",
  file_unavailable: "issueFileUnavailable",
  link_or_reparse_point_skipped: "issueLinkOrReparsePointSkipped",
  metadata_unavailable: "issueMetadataUnavailable",
  unsupported_file_type: "issueUnsupportedFileType",
  damaged_archive: "issueDamagedArchive",
  embedded_archive: "issueEmbeddedArchive",
  encrypted_content: "issueEncryptedContent",
  inconsistent_archive: "issueInconsistentArchive",
  inspection_failed: "issueInspectionFailed",
  limit_exceeded: "issueLimitExceeded",
  unsupported_compression: "issueUnsupportedCompression",
  unsupported_container: "issueUnsupportedContainer",
  zip64_entry: "issueZip64Entry",
  changed_during_scan: "issueChangedDuringScan",
  engine_error: "issueEngineError",
  engine_interrupted: "issueEngineInterrupted",
  engine_no_result: "issueEngineNoResult",
  engine_skipped: "issueEngineSkipped",
  unreadable: "issueUnreadable",
  unsupported_path: "issueUnsupportedPath",
  network_place: "issueNetworkPlace",
  startup_entry_without_file: "issueStartupEntryWithoutFile",
  startup_entry_unclear: "issueStartupEntryUnclear",
};

/** In the order in which the Agent looks at them. */
export const quickPlaceKeys: Record<QuickPlace, TranslationKey> = {
  downloads: "placeDownloads",
  startup: "placeStartup",
  desktop: "placeDesktop",
  temporary: "placeTemporary",
  programs: "placePrograms",
};

/** What the person can do about a gap; `null` where no advice would really help. */
export const coverageAdviceKeys: Record<CoverageIssueCode, TranslationKey | null> = {
  additional_streams: null,
  depth_limit_reached: "adviceScanSubfolder",
  entry_unavailable: "adviceAccess",
  file_changed: "adviceChanged",
  file_too_large: "adviceIfArchive",
  file_unavailable: "adviceInUse",
  link_or_reparse_point_skipped: "adviceLink",
  metadata_unavailable: "adviceAgain",
  unsupported_file_type: null,
  damaged_archive: "adviceFetchAgain",
  embedded_archive: "adviceTrustedSource",
  encrypted_content: "advicePassword",
  inconsistent_archive: "adviceDoNotOpen",
  inspection_failed: "adviceAgain",
  // It may be an archive made to fill the disk.
  limit_exceeded: null,
  unsupported_compression: "adviceExtract",
  unsupported_container: "adviceExtract",
  zip64_entry: "adviceExtract",
  changed_during_scan: "adviceChanged",
  engine_error: "adviceAgain",
  engine_interrupted: "adviceAgain",
  engine_no_result: "adviceAgain",
  engine_skipped: null,
  unreadable: "adviceInUse",
  unsupported_path: "adviceRename",
  network_place: "adviceNetworkPlace",
  startup_entry_without_file: "adviceStartupEntry",
  startup_entry_unclear: null,
};
