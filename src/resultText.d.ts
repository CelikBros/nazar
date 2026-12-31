import type { Language, TranslateFn, TranslationKey } from "./i18n";
import type { CoverageGap } from "./scanHeadline";
import type { ScanHistoryState, ScanSummary } from "./scanHistory";
import type { AgentErrorCode, DatabaseTrustMode, ScanReport } from "./scanReport";

export type ScanEnd = {
  state: ScanHistoryState;
  summary: ScanSummary | null;
  harmlessTest: boolean;
};

export function endTexts(state: ScanHistoryState): { title: TranslationKey; text: TranslationKey };
export function endText(
  state: ScanHistoryState,
  errorCode: AgentErrorCode | null,
  t: TranslateFn,
): string;
export function engineRemark(report: ScanReport, t: TranslateFn): string | null;
export function isHarmlessTest(scan: {
  developmentFixture: boolean;
  databaseTrustMode: DatabaseTrustMode | null;
}): boolean;
export function scanTitle(end: ScanEnd, language: Language, t: TranslateFn): string;
export function scanTone(end: ScanEnd): "ready" | "warning" | "error" | "neutral";
export function numbersText(report: ScanReport, language: Language, t: TranslateFn): string | null;
export function noteTexts(report: ScanReport, language: Language, t: TranslateFn): string[];
export function gapAdvice(
  gap: CoverageGap,
  report: Pick<ScanReport, "findings" | "reportTruncated">,
): TranslationKey[];
