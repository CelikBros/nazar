const knownCoverage = new Set(["no_known_gap", "unverified", "incomplete"]);

/**
 * What a completed report says first. The Agent judges the coverage; the interface may only
 * show something worse, never something better.
 * Tamamlanmış raporun ilk sözü. Kapsamı Agent değerlendirir; arayüz ancak daha kötüsünü gösterebilir.
 */
export function scanHeadline(report) {
  const matchedFiles = new Set(report.findings.map((finding) => finding.path)).size;
  const contradictsNoKnownGap =
    report.overallCoverage === "no_known_gap" &&
    (report.coverageIssues.length > 0 || report.reportTruncated);
  const coverage =
    contradictsNoKnownGap || !knownCoverage.has(report.overallCoverage)
      ? "incomplete"
      : report.overallCoverage;
  let kind = coverage;
  if (matchedFiles > 0) {
    kind = "finding";
  } else if (report.filesSeen === 0 && coverage !== "incomplete") {
    kind = "no_files";
  }
  return { kind, coverage, matchedFiles, atLeast: report.reportTruncated };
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
