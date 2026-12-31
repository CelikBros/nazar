import type { ScanSummary } from "./scanHistory";
import type { CoverageIssue, OverallCoverage, ScanReport } from "./scanReport";

export type ScanHeadline = {
  kind: "finding" | "no_files" | "only_cloud" | OverallCoverage;
  coverage: OverallCoverage;
  matchedFiles: number;
  /** The report was cut, so there may be more matched files than it lists. */
  atLeast: boolean;
};

export type CoverageGap = {
  path: string;
  reasons: Array<{ code: CoverageIssue["code"]; sources: Array<CoverageIssue["source"]> }>;
};

export function summarizeReport(report: ScanReport): ScanSummary;
export function onlyHashesCompared(summary: Pick<ScanSummary, "contentEngineStatus">): boolean;
export function summaryHeadline(summary: ScanSummary): ScanHeadline;
export function scanHeadline(
  report: Pick<
    ScanReport,
    "filesSeen" | "findings" | "coverageIssues" | "overallCoverage" | "reportTruncated"
  >,
): ScanHeadline;
export function groupCoverageIssues(issues: readonly CoverageIssue[]): CoverageGap[];
