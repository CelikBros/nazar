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
  | "unsupported_path";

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

export type ScanReport = {
  target: string;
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
  actions: never[];
  actionPolicy: "report_only";
  reportTruncated: boolean;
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
};
