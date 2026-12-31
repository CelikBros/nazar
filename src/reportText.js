import { fileName, formatDate, formatMoment, signatureText, visibleText } from "./formatting.js";
import {
  endText,
  engineRemark,
  gapAdvice,
  noteTexts,
  numbersText,
  placeRows,
  placeText,
  scanTitle,
} from "./resultText.js";
import { groupCoverageIssues, summarizeReport } from "./scanHeadline.js";
import {
  coverageClasses,
  coverageIssueKeys,
  engineNameKeys,
  engineStatusKeys,
} from "./scanReport.ts";
import { reportSignatures } from "./signatureView.js";

/**
 * The exported report as plain text. The preview shows this string and the program writes this
 * string; nothing is added on the way.
 * Dışa aktarılan raporun düz yazısı. Önizleme bu yazıyı gösterir, program bu yazıyı kaydeder;
 * arada hiçbir şey eklenmez.
 */

/**
 * Endings that name a kind of file. Any other one is left out with the name, because an ending
 * can be a name itself, such as `notes.alice`.
 */
const knownEndings = new Set(
  (
    "7z apk appx bat bin bmp bz2 cab cmd com csv dll dmg doc docm docx eml exe gif gz htm html " +
    "img iso jar jpeg jpg js json lnk log md mov mp3 mp4 msg msi msix odp ods odt pdf png ppt " +
    "pptm pptx ps1 psd py rar rtf scr sh svg sys tar tgz tif tiff txt vbs wav webp xls xlsb " +
    "xlsm xlsx xml xz zip zst"
  ).split(" "),
);

function knownEnding(path) {
  const ending = /\.([a-z0-9]+)$/i.exec(fileName(path))?.[1].toLowerCase();
  return ending && knownEndings.has(ending) ? ` (.${ending})` : "";
}

/** The same file has the same number everywhere in one report. */
function fileNumbers(t) {
  const numbers = new Map();
  return (path) => {
    if (!numbers.has(path)) numbers.set(path, numbers.size + 1);
    return `${t("reportFile", { number: numbers.get(path) })}${knownEnding(path)}`;
  };
}

export function reportText(scan, { appVersion, language, platform, t, withNames }) {
  const { state, result, endedAt, harmlessTest, programVersion, scope, technicalError } = scan;
  const report = state === "completed" ? (result?.report ?? null) : null;
  const nameOf = withNames ? visibleText : fileNumbers(t);
  // Its name tells nothing about the person, so it stands in every report.
  const quick = scope === "quick";
  const place = placeText(scan, t) ?? report?.target ?? null;
  const title = scanTitle(
    { state, summary: report && summarizeReport(report), harmlessTest },
    language,
    t,
  );
  const lines = [
    t("reportTitle"),
    `${t("reportScanTime")}: ${endedAt === null ? t("unknownValue") : formatMoment(endedAt, language)}`,
    ...(programVersion ? [`${t("reportScannedBy")}: Nazar ${visibleText(programVersion)}`] : []),
    `${t("reportWrittenBy")}: Nazar ${visibleText(appVersion)} · ${visibleText(platform)}`,
  ];
  const part = (...more) => lines.push("", ...more);

  if (!withNames) part(t(quick ? "reportNamesRemovedQuick" : "reportNamesRemoved"));
  if (harmlessTest) part(t("developmentResultBoundary"));
  part(`${t("historyColumnResult")}: ${title}`);
  if ((withNames || quick) && place !== null) lines.push(`${t("path")}: ${visibleText(place)}`);

  if (!report) {
    lines.push(
      endText(state === "completed" ? "unreadable" : state, result?.errorCode ?? null, t, scope),
    );
    if (technicalError) {
      lines.push(
        withNames
          ? `${t("technicalDetails")}: ${visibleText(technicalError)}`
          : t("reportErrorRemoved"),
      );
    }
    return `${lines.join("\n")}\n`;
  }

  const numbers = numbersText(report, language, t);
  if (numbers) lines.push(numbers);
  lines.push(...noteTexts(report, language, t));

  const places = placeRows(report, language, t);
  if (quick) {
    part(t("placesHeading"));
    for (const { name, seen, examined, left } of places) {
      lines.push(`  ${name}: ${t("placeNumbers", { seen, examined })}`);
      if (left.length > 0) lines.push(`    ${t("placeLeft")}: ${left.join(", ")}`);
    }
    lines.push(`  ${t("quickNotLookedAt")}`);
    const entries = report.entriesWithoutEffect ?? [];
    if (entries.length > 0) {
      part(t("withoutEffectHeading"), `  ${t("withoutEffectNote")}`);
      for (const entry of entries) lines.push(`  ${nameOf(entry)}`);
    }
  }

  part(t("coverageHeading"));
  for (const { id, labelKey } of coverageClasses) {
    lines.push(`  ${t(labelKey)}: ${report.coverageCounts[id].toLocaleString(language)}`);
  }
  const remark = engineRemark(report, t);
  if (remark) lines.push(`  ${remark}`);
  if (report.coverageCounts.coverageUnverified > 0) lines.push(`  ${t("coverageUnlistedNote")}`);
  if (report.reportTruncated) lines.push(`  ${t("reportTruncated")}`);

  const gaps = groupCoverageIssues(report.coverageIssues);
  if (gaps.length > 0) {
    part(t("issues"));
    for (const gap of gaps) {
      // A name stands alone on its line: whatever it says, it is not read as a reason.
      lines.push(`  ${nameOf(gap.path)}`);
      for (const { code } of gap.reasons) {
        lines.push(`    - ${t(coverageIssueKeys[code] ?? "issueUnknown")}`);
      }
      const advice = gapAdvice(gap, report).map((key) => t(key));
      if (advice.length > 0) lines.push(`    ${t("adviceLabel")}: ${advice.join(" ")}`);
    }
  }

  part(t("findingsHeading"));
  if (report.findings.length === 0) {
    lines.push(
      `  ${t(harmlessTest ? "developmentDemoNoMatchDescription" : "noKnownMatchDescription")}`,
    );
  } else if (!harmlessTest) {
    // The screen says this at its top. The matches of the harmless test are expected.
    lines.push(`  ${t("verdictFinding")}`);
  }
  for (const { path, ruleName, engineId, sha256 } of report.findings) {
    lines.push(
      `  ${nameOf(path)}`,
      `    ${t("findingRule")}: ${visibleText(ruleName)}`,
      `    ${t("findingEngine")}: ${t(engineNameKeys[engineId] ?? "unknownValue")}`,
    );
    if (withNames) lines.push(`    SHA-256: ${visibleText(sha256)}`);
  }

  part(t("actionHeading"), `  ${t("actionReportOnly")}`);

  part(t("examinedByHeading"));
  for (const engine of report.engines) {
    const facts = [t(engineStatusKeys[engine.status] ?? "unknownValue")];
    if (engine.programVersion) {
      facts.push(t("engineVersion", { version: visibleText(engine.programVersion) }));
    }
    if (engine.id === "nazar-hash" && report.signatureCount === 0) {
      facts.push(t("hashEngineNoRecords"));
    }
    if (engine.signaturesBuiltAt !== null) {
      facts.push(`${t("sigReportDate")}: ${formatDate(engine.signaturesBuiltAt, language)}`);
    }
    lines.push(`  ${t(engineNameKeys[engine.id] ?? "unknownValue")}: ${facts.join(" · ")}`);
  }
  const builtAt = report.engines.find(({ id }) => id === "clamav")?.signaturesBuiltAt ?? null;
  const warning = reportSignatures(builtAt, endedAt)?.warning;
  if (warning) lines.push(`  ${signatureText(warning, language, t)}`);
  return `${lines.join("\n")}\n`;
}

/** The name offered in the save window; it tells nothing about the scanned place. */
export function reportFileName(endedAt, t) {
  if (endedAt === null) return `${t("reportFileName")}.txt`;
  const time = new Date(endedAt * 1_000);
  const two = (number) => String(number).padStart(2, "0");
  const day = `${time.getFullYear()}-${two(time.getMonth() + 1)}-${two(time.getDate())}`;
  return `${t("reportFileName")}-${day}-${two(time.getHours())}${two(time.getMinutes())}.txt`;
}
