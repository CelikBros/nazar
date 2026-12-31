import { onlyHashesCompared, summarizeReport, summaryHeadline } from "./scanHeadline.js";
import {
  agentErrorKeys,
  coverageAdviceKeys,
  engineStatusKeys,
  quickPlaceKeys,
} from "./scanReport.ts";

/**
 * The words for how a scan ended. List rows, the full result, home and the exported report all
 * take them from here, so that none of them can say something better than another.
 * Bir taramanın nasıl bittiğini anlatan sözler. Liste satırları, tam sonuç, ana sayfa ve dışa
 * aktarılan rapor hepsi buradan alır; hiçbiri ötekinden iyisini söyleyemez.
 */

/** A quick scan has no place that someone chose. */
const quickEndTexts = {
  cancelled_by_user: "scanCancelledQuickDescription",
  agent_rejected: "scanRejectedQuickDescription",
};

const endKeys = {
  cancelled_by_user: { title: "scanCancelled", text: "scanCancelledDescription" },
  timed_out: { title: "scanTimedOut", text: "scanTimedOutDescription" },
  agent_rejected: { title: "scanRejected", text: "scanRejectedDescription" },
  failed: { title: "scanFailed", text: "scanOperationFailed" },
  interrupted: { title: "scanInterrupted", text: "scanInterruptedDescription" },
  running: { title: "scanStillRunning", text: "scanStillRunningDescription" },
  unreadable: { title: "recordUnreadable", text: "recordUnreadableDescription" },
};

/** Title and explanation of an end without a report. What is not known counts as unreadable. */
export function endTexts(state, scope) {
  const keys = Object.hasOwn(endKeys, state) ? endKeys[state] : endKeys.unreadable;
  return scope === "quick" && Object.hasOwn(quickEndTexts, state)
    ? { ...keys, text: quickEndTexts[state] }
    : keys;
}

/** The explanation together with the reason the program gave for a refusal. */
export function endText(state, errorCode, t, scope) {
  const reason = errorCode && t(agentErrorKeys[errorCode] ?? "errorUnknown");
  // This one already says what happened and what to do.
  if (errorCode === "signature_generation_gone") return reason;
  const text = t(endTexts(state, scope).text);
  return state === "agent_rejected" && reason ? `${text} ${reason}.` : text;
}

/** The remark that belongs beside the numbers when the content engine did not do its part. */
export function engineRemark(report, t) {
  const status = summarizeReport(report).contentEngineStatus;
  if (status === null || status === "not_configured") return t("coverageEngineNotConfigured");
  if (status === "ran") return null;
  return t("coverageEngineProblem", {
    engine: t("engineClamav"),
    status: t(engineStatusKeys[status] ?? "unknownValue"),
  });
}

/** The guided harmless test; its matches are expected and are no real findings. */
export function isHarmlessTest({ developmentFixture, databaseTrustMode }) {
  return developmentFixture && databaseTrustMode === "development_demo";
}

/** What a scan looked at, in words; `null` when it is not known. */
export function placeText({ scope, selectedPath }, t) {
  return scope === "quick" ? t("quickScan") : selectedPath;
}

const plainHeadlineKeys = {
  no_files: "headlineNoFiles",
  only_cloud: "headlineOnlyCloud",
  no_known_gap: "headlineNoKnownGap",
  unverified: "headlineUnverified",
  incomplete: "headlineIncomplete",
  quick: "headlineQuick",
  quick_unverified: "headlineQuickUnverified",
  quick_incomplete: "headlineQuickIncomplete",
  quick_no_files: "headlineQuickNoFiles",
};

/** Findings and gaps stand side by side in the title: neither hides the other. */
function headlineText(summary, language, t) {
  const { kind, coverage, matchedFiles, atLeast, quick } = summaryHeadline(summary);
  if (kind !== "finding") return t(plainHeadlineKeys[kind]);
  const finding = t(
    atLeast
      ? "headlineFindingAtLeast"
      : matchedFiles === 1
        ? "headlineFindingOne"
        : "headlineFindingMany",
    { count: matchedFiles.toLocaleString(language) },
  );
  if (coverage === "no_known_gap") return finding;
  return `${finding}; ${t(
    coverage === "incomplete"
      ? "headlineAlsoIncomplete"
      : quick
        ? "headlineAlsoQuick"
        : "headlineAlsoUnverified",
  )}`;
}

/** `summary` counts only for a completed scan; without one such a scan is not called completed. */
export function scanTitle({ state, summary, harmlessTest }, language, t) {
  if (state !== "completed" || !summary) return t(endTexts(state).title);
  if (harmlessTest && summary.findingCount > 0) {
    return t(
      summary.findingCount === 1
        ? "developmentScanCompletedDetectionOne"
        : "developmentScanCompletedDetectionMany",
      { count: summary.findingCount },
    );
  }
  if (harmlessTest && summaryHeadline(summary).coverage !== "incomplete") {
    return t("developmentScanCompletedNoMatch");
  }
  return headlineText(summary, language, t);
}

export function scanTone({ state, summary, harmlessTest }) {
  if (state === "cancelled_by_user" || state === "running") return "neutral";
  if (state !== "completed" || !summary) return "warning";
  const { kind, coverage } = summaryHeadline(summary);
  if (harmlessTest) {
    return summary.findingCount > 0 && coverage !== "incomplete" ? "neutral" : "warning";
  }
  if (kind === "finding") return "error";
  // Neither good nor bad: only a few places were looked at.
  if (["no_files", "quick", "quick_no_files"].includes(kind)) return "neutral";
  return coverage === "no_known_gap" ? "ready" : "warning";
}

/** Reasons that are about something the Agent does not count as a file. */
const outsideTheCount = new Set([
  "depth_limit_reached",
  "entry_unavailable",
  "link_or_reparse_point_skipped",
  "metadata_unavailable",
  "unsupported_file_type",
]);

/** The limit that ended the scan stands before the numbers, because it explains them. */
const limitKeys = [
  ["time_limit", "numbersTimeLimit"],
  ["file_limit", "numbersFileLimit"],
];

/**
 * One sentence with the numbers: how many files were fully examined and how many were not. Only
 * the Agent's best class counts as fully examined. `null` when there was no file.
 */
export function numbersText(report, language, t) {
  if (report.scope === "quick") return quickNumbersText(report, language, t);
  const { examined, structureVerified, coverageUnverified, partiallyExamined, notExamined } =
    report.coverageCounts;
  const total = report.filesSeen;
  const listComplete = report.fileListComplete ?? true;
  const single = total === 1 && listComplete;
  // "All" would sound as if the files in the cloud were among them.
  const cloudLeft = report.scanNotes?.some(({ code }) => code.startsWith("cloud_only_"));
  const limit = limitKeys.find(([code]) => report.scanNotes?.some((note) => note.code === code));
  if (total === 0) return limit ? `${t(limit[1])}.` : null;
  const late = Math.min(
    notExamined,
    report.scanNotes?.find(({ code }) => code === "time_limit")?.count ?? 0,
  );
  const gaps = partiallyExamined + notExamined - (single ? 0 : late);
  const count = (key, number) => t(key, { count: number.toLocaleString(language) });
  const hashOnly = onlyHashesCompared(summarizeReport(report));
  const parts = [];

  if (hashOnly) {
    const read = total - notExamined;
    if (read > 0) parts.push(count(read === 1 ? "numbersHashOnlyOne" : "numbersHashOnly", read));
  } else if (single) {
    if (examined === 1) parts.push(t(cloudLeft ? "numbersSingleLocal" : "numbersSingleExamined"));
  } else if (examined === total) {
    const all = cloudLeft ? "numbersAllLocal" : "numbersAll";
    parts.push(count(listComplete ? all : "numbersAllListed", total));
  } else if (examined === 0) {
    parts.push(count("numbersNone", total));
  } else {
    parts.push(
      t(examined === 1 ? "numbersOneOf" : "numbersSome", {
        total: total.toLocaleString(language),
        count: examined.toLocaleString(language),
      }),
    );
  }

  const add = (number, singleKey, oneKey, manyKey) => {
    if (number === 0) return;
    parts.push(single ? t(singleKey) : count(number === 1 ? oneKey : manyKey, number));
  };
  add(structureVerified, "numbersSingleStructure", "numbersStructureOne", "numbersStructure");
  // The comparison by hash above names the same files.
  add(hashOnly ? 0 : coverageUnverified, "numbersSingleUnverified", "numbersUnverifiedOne", "numbersUnverified");
  if (report.reportTruncated && gaps > 0) parts.push(count("numbersGapsAtLeast", gaps));
  else add(gaps, "numbersSingleGap", "numbersGapsOne", "numbersGaps");
  if (!single && late > 0) parts.push(count(late === 1 ? "numbersLateOne" : "numbersLate", late));

  if (report.coverageIssues.some(({ code }) => outsideTheCount.has(code))) {
    parts.push(t("numbersOutside"));
  } else if (gaps === 0 && (single || late === 0) && summaryIsIncomplete(report)) {
    // All files may be examined and something else be missing, such as the end of a folder list.
    parts.push(t("numbersStillIncomplete"));
  }
  const sentence = `${parts.join(", ")}.`;
  if (limit) return `${t(limit[1])}: ${sentence}`;
  return sentence.charAt(0).toLocaleUpperCase(language) + sentence.slice(1);
}

const noteCount = (report, code) =>
  report.scanNotes?.find((note) => note.code === code)?.count ?? 0;

/** What a quick scan left out stands among its numbers. */
const countedKeys = [
  ["too_large", "numbersTooLarge"],
  ["other_kind", "numbersOtherKind"],
];

const startupCodes = new Set(["startup_entry_without_file", "startup_entry_unclear"]);

/** The same sentence for a quick scan: "all files" would sound as if it were the whole computer. */
function quickNumbersText(report, language, t) {
  const { examined, structureVerified, coverageUnverified, partiallyExamined, notExamined } =
    report.coverageCounts;
  const late = Math.min(notExamined, noteCount(report, "time_limit"));
  const tooLarge = Math.min(notExamined - late, noteCount(report, "too_large"));
  const hashOnly = onlyHashesCompared(summarizeReport(report));
  const parts = [];
  const add = (number, oneKey, manyKey) => {
    if (number > 0) {
      parts.push(t(number === 1 ? oneKey : manyKey, { count: number.toLocaleString(language) }));
    }
  };
  if (hashOnly) {
    add(report.filesSeen - notExamined, "numbersHashOnlyOne", "numbersHashOnly");
  } else {
    add(examined, "numbersQuickExaminedOne", "numbersQuickExamined");
    if (examined === 0 && report.filesSeen > 0) parts.push(t("numbersQuickNone"));
    add(coverageUnverified, "numbersUnverifiedOne", "numbersUnverified");
  }
  add(structureVerified, "numbersStructureOne", "numbersStructure");
  add(partiallyExamined + notExamined - late - tooLarge, "numbersGapsOne", "numbersGaps");
  add(late, "numbersLateOne", "numbersLate");
  for (const [code, key] of countedKeys) add(noteCount(report, code), `${key}One`, key);
  if (report.coverageIssues.some(({ code }) => startupCodes.has(code))) {
    parts.push(t("numbersStartupEntries"));
  }
  if (
    report.coverageIssues.some(({ code }) => outsideTheCount.has(code) || code === "network_place")
  ) {
    parts.push(t("numbersOutside"));
  }
  const limit = limitKeys.find(([code]) => report.scanNotes?.some((note) => note.code === code));
  if (parts.length === 0) return limit ? `${t(limit[1])}.` : null;
  const sentence = `${parts.join(", ")}.`;
  return limit
    ? `${t(limit[1])}: ${sentence}`
    : sentence.charAt(0).toLocaleUpperCase(language) + sentence.slice(1);
}

/** One row for each place of a quick scan: what was seen, what was examined, and what was not. */
export function placeRows(report, language, t) {
  const hashOnly = onlyHashesCompared(summarizeReport(report));
  return (report.places ?? []).map((place) => {
    const { counts, notReached, tooLarge, otherKind, cloudOnly, withoutEffect = 0, complete } = place;
    const total = Object.values(counts).reduce((sum, count) => sum + count, 0);
    const rest =
      total - counts.examined - counts.structureVerified - notReached - tooLarge;
    const left = [
      [otherKind, "leftOtherKind"],
      [cloudOnly, "leftCloudOnly"],
      [tooLarge, "leftTooLarge"],
      [notReached, "leftNotReached"],
      [counts.structureVerified, "leftStructureOnly"],
      [rest, "leftNotFully"],
      [place.place === "programs" ? noteCount(report, "unseen_programs") : 0, "leftUnseen"],
      [withoutEffect, "leftWithoutEffect"],
    ]
      .filter(([number]) => number > 0)
      .map(([number, key]) => t(key, { count: number.toLocaleString(language) }));
    if (!complete) left.push(t("leftListIncomplete"));
    return {
      id: place.place,
      name: t(
        Object.hasOwn(quickPlaceKeys, place.place) ? quickPlaceKeys[place.place] : "unknownValue",
      ),
      seen: `${(total + otherKind + cloudOnly).toLocaleString(language)}${complete ? "" : "+"}`,
      examined: hashOnly ? "–" : counts.examined.toLocaleString(language),
      left,
    };
  });
}

function summaryIsIncomplete(report) {
  return summaryHeadline(summarizeReport(report)).coverage === "incomplete";
}

const noteKeys = {
  engine_stopped: { one: "noteEngineStoppedOne", many: "noteEngineStopped" },
  signatures_changed: { one: "noteSignaturesChangedOne", many: "noteSignaturesChanged" },
  cloud_only_files: { one: "noteCloudFilesOne", many: "noteCloudFiles" },
  cloud_only_folders: { one: "noteCloudFoldersOne", many: "noteCloudFolders" },
  unseen_programs: { one: "noteUnseenProgramsOne", many: "noteUnseenPrograms" },
};

/**
 * One sentence for each thing that is true of the whole scan. The limits stand before the numbers
 * already; here is what follows from them.
 */
export function noteTexts(report, language, t) {
  const notes = report.scanNotes ?? [];
  const texts = [];
  const quick = report.scope === "quick";
  if (report.fileListComplete === false) texts.push(t(quick ? "noteQuickMoreFiles" : "noteMoreFiles"));
  const outOfTime = notes.some(({ code }) => code === "time_limit");
  if (report.fileListComplete === false || (outOfTime && report.filesSeen > 1)) {
    texts.push(t(quick ? "noteQuickScanPlace" : "noteScanSmallerPlace"));
  }
  for (const { code, count } of notes) {
    if (limitKeys.some(([known]) => known === code)) continue;
    if (quick && countedKeys.some(([known]) => known === code)) continue;
    const keys = Object.hasOwn(noteKeys, code) ? noteKeys[code] : null;
    texts.push(
      keys
        ? t(count === 1 ? keys.one : keys.many, { count: count.toLocaleString(language) })
        : t("noteUnknown"),
    );
  }
  return texts;
}

/** Advice that would bring the content of a file onto the disk or start it. */
const opensTheFile = new Set([
  "adviceExtract",
  "adviceFetchAgain",
  "adviceIfArchive",
  "advicePassword",
  "adviceTrustedSource",
]);

/**
 * What can be done about one file; two reasons with the same way out give it once. Nobody is told
 * to open a file that matched. A shortened report may have left out that very finding.
 */
export function gapAdvice(gap, { findings, reportTruncated }) {
  const matched =
    findings.some(({ path }) => path === gap.path) || (reportTruncated && findings.length > 0);
  return [...new Set(gap.reasons.map(({ code }) => coverageAdviceKeys[code]))].filter(
    (key) => key && !(matched && opensTheFile.has(key)),
  );
}
