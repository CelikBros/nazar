const knownCoverage = new Set(["no_known_gap", "unverified", "incomplete"]);

/** The numbers a list row has; a full report is brought to them before it is judged. */
export function summarizeReport(report) {
  return {
    filesSeen: report.filesSeen,
    examined: report.coverageCounts?.examined ?? 0,
    overallCoverage: report.overallCoverage,
    coverageIssueCount: report.coverageIssues.length,
    findingCount: report.findings.length,
    matchedFiles: new Set(report.findings.map((finding) => finding.path)).size,
    reportTruncated: report.reportTruncated,
    contentEngineStatus: report.engines?.find(({ id }) => id === "clamav")?.status ?? null,
    scanNotes: report.scanNotes ?? [],
    fileListComplete: report.fileListComplete ?? true,
  };
}

/**
 * Without a content engine that ran, a file was only read and compared by its hash, so none counts
 * as fully examined. A status that is missing is no proof of one.
 */
export function onlyHashesCompared(summary) {
  return (
    (summary.contentEngineStatus ?? null) === null ||
    ["not_configured", "unavailable"].includes(summary.contentEngineStatus)
  );
}

const cloudCodes = new Set(["cloud_only_files", "cloud_only_folders"]);

/** The best coverage the notes allow; one that is not known counts as a gap. */
function coverageByNotes({ scanNotes, fileListComplete }) {
  const notes = scanNotes ?? [];
  if (fileListComplete === false || notes.some(({ code }) => !cloudCodes.has(code))) {
    return "incomplete";
  }
  return notes.length > 0 ? "unverified" : "no_known_gap";
}

/**
 * What a completed report says first. The Agent judges the coverage; the interface may only
 * show something worse, never something better.
 * Tamamlanmış raporun ilk sözü. Kapsamı Agent değerlendirir; arayüz ancak daha kötüsünü gösterebilir.
 */
export function summaryHeadline(summary) {
  const matchedFiles = Math.max(summary.matchedFiles, summary.findingCount > 0 ? 1 : 0);
  const contradictsNoKnownGap =
    summary.overallCoverage === "no_known_gap" &&
    (summary.coverageIssueCount > 0 || summary.reportTruncated);
  const judged =
    contradictsNoKnownGap || !knownCoverage.has(summary.overallCoverage)
      ? "incomplete"
      : summary.overallCoverage;
  const byNotes = coverageByNotes(summary);
  const coverage = [judged, byNotes].includes("incomplete")
    ? "incomplete"
    : judged === "no_known_gap"
      ? byNotes
      : judged;
  let kind = coverage;
  if (matchedFiles > 0) {
    kind = "finding";
  } else if (summary.filesSeen === 0 && coverage !== "incomplete") {
    // Files that were left alone are something else than an empty place.
    kind = byNotes === "unverified" ? "only_cloud" : "no_files";
  }
  return { kind, coverage, matchedFiles, atLeast: summary.reportTruncated };
}

export function scanHeadline(report) {
  return summaryHeadline(summarizeReport(report));
}

/** One entry per file; the same reason noticed by two sources is one reason. */
export function groupCoverageIssues(issues) {
  const gaps = new Map();
  for (const { path, code, source } of issues) {
    let gap = gaps.get(path);
    if (!gap) {
      gap = { path, reasons: [] };
      gaps.set(path, gap);
    }
    const reason = gap.reasons.find((known) => known.code === code);
    if (!reason) {
      gap.reasons.push({ code, sources: [source] });
    } else if (!reason.sources.includes(source)) {
      reason.sources.push(source);
    }
  }
  return [...gaps.values()];
}
