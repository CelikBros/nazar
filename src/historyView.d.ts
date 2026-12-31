import type { Language, TranslationKey } from "./i18n";
import type { ScanEnd } from "./resultText";
import type { ScanHistory, ScanHistoryEntry, ScanSaving } from "./scanHistory";

export type HistoryAction = "delete" | "delete_all" | "saving" | "open" | "export";

export function historyErrorKey(action: HistoryAction, error: unknown): TranslationKey;
export function entryEnd(entry: ScanHistoryEntry): ScanEnd;
export function entryTime(entry: ScanHistoryEntry): number | null;
export function examinedText(entry: ScanHistoryEntry, language: Language): string;
export function lastEndedScan(entries: readonly ScanHistoryEntry[]): ScanHistoryEntry | null;
export function noLastScanKey(history: ScanHistory | null, failed: boolean): TranslationKey;
export function savingNote(
  scan: { id: string | null; listed: boolean; saving: ScanSaving | null },
  history: ScanHistory | null,
): { key: TranslationKey; tone: "neutral" | "warning" };
