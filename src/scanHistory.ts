import type {
  DatabaseTrustMode,
  EngineStatus,
  OverallCoverage,
  ScanCommandResult,
  ScanNote,
  ScanScope,
} from "./scanReport";

/**
 * What the desktop answers about earlier scans. Times are seconds since 1970; errors arrive as a
 * plain code.
 * Masaüstünün önceki taramalar hakkındaki yanıtları. Zamanlar 1970'ten beri geçen saniyedir;
 * hatalar düz bir kod olarak gelir.
 *
 *   get_scan_history                      -> ScanHistory
 *   get_scan_record { id }                -> ScanRecord                        not_found, unreadable
 *   delete_scan_record { id }             -> null                  not_found, in_use, not_deleted
 *   delete_scan_history                   -> ScanHistoryDeletion
 *   set_scan_history_saving { saving }    -> null                              settings_not_saved
 *   save_report_text { text, suggestedName } -> "saved" | "cancelled"     invalid_text, not_saved
 */

export type ScanHistoryState =
  | "completed"
  | "cancelled_by_user"
  | "timed_out"
  | "agent_rejected"
  | "failed"
  /** Its holder is gone: Nazar was closed or stopped before the scan ended. */
  | "interrupted"
  | "running"
  | "unreadable";

/** The part of a report that is enough to judge it the way the whole report is judged. */
export type ScanSummary = {
  scope: ScanScope;
  filesSeen: number;
  examined: number;
  coverageUnverified: number;
  overallCoverage: OverallCoverage;
  coverageIssueCount: number;
  findingCount: number;
  matchedFiles: number;
  reportTruncated: boolean;
  /** Of the content engine; `null` when the report names none. */
  contentEngineStatus: EngineStatus | null;
  scanNotes: ScanNote[];
  fileListComplete: boolean;
};

export type ScanHistoryEntry = {
  id: string;
  state: ScanHistoryState;
  startedAt: number | null;
  endedAt: number | null;
  scope: ScanScope;
  /** `null` for a quick scan. */
  selectedPath: string | null;
  /** Of the desktop that made the scan. */
  programVersion: string | null;
  developmentFixture: boolean;
  databaseTrustMode: DatabaseTrustMode | null;
  /** Only with a report. */
  summary: ScanSummary | null;
};

export type ScanHistory = {
  saving: boolean;
  keepDays: number;
  keepScans: number;
  /** `false`: the folder cannot be used; `entries` is then empty. */
  available: boolean;
  /** Newest first. */
  entries: ScanHistoryEntry[];
};

export type ScanRecord = { entry: ScanHistoryEntry; result: ScanCommandResult | null };
export type ScanHistoryDeletion = { deleted: number; remaining: number };

/** What became of the record of a scan that has ended. */
export type ScanSaving = "saved" | "not_saved" | "off";
