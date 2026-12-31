import type { Language, TranslateFn } from "./i18n";
import type { ScanHistoryState } from "./scanHistory";
import type { ScanCommandResult, ScanScope } from "./scanReport";

/** A scan that has ended, as it can be exported. */
export type ReportedScan = {
  state: ScanHistoryState;
  result: ScanCommandResult | null;
  /** Seconds since 1970. */
  endedAt: number | null;
  harmlessTest: boolean;
  /** Of the program that made the scan, when known. */
  programVersion: string | null;
  scope: ScanScope;
  /** `null` for a quick scan. */
  selectedPath: string | null;
  /** The raw text of a failure; it can hold paths. */
  technicalError: string | null;
};

export function reportText(
  scan: ReportedScan,
  options: {
    appVersion: string;
    language: Language;
    platform: string;
    t: TranslateFn;
    /** `false` leaves out paths, names, SHA-256 of files and raw error texts. */
    withNames: boolean;
  },
): string;
export function reportFileName(endedAt: number | null, t: TranslateFn): string;
