import type { Language, TranslationKey } from "./i18n";
import type { ScanEnd } from "./resultText";
import type {
  ScanHistory,
  ScanHistoryEntry,
  ScanHistoryState,
  ScanRecord,
  ScanSaving,
} from "./scanHistory";

export type HistoryAction = "delete" | "delete_all" | "saving_off" | "saving_on" | "open" | "export";

export function historyErrorKey(action: HistoryAction, error: unknown): TranslationKey;
export function entryEnd(entry: ScanHistoryEntry): ScanEnd;
export function entryTime(entry: ScanHistoryEntry): number | null;
export function examinedText(entry: ScanHistoryEntry, language: Language): string;
export function lastEndedScan(entries: readonly ScanHistoryEntry[]): ScanHistoryEntry | null;
export function newerUnreadable(history: ScanHistory | null, id: string | null): boolean;
export function asksForRecord(
  record: ScanRecord | null,
  listedState: ScanHistoryState | undefined,
): boolean;
export function noLastScanKey(history: ScanHistory | null, failed: boolean): TranslationKey;
export function savingNote(
  scan: { id: string | null; listed: boolean; saving: ScanSaving | null },
  history: ScanHistory | null,
): { key: TranslationKey; tone: "neutral" | "warning" };
