import { Fragment, useEffect, useMemo, useRef, useState, type ReactNode, type RefObject } from "react";
import { fileName, formatBytes, formatDate, formatMoment, signatureText } from "./formatting.js";
import type { Language, TranslateFn, TranslationKey } from "./i18n";
import { ToneIcon, type Tone } from "./Icon";
import {
  RESULT_INITIAL_COUNT,
  initialVisibleResultCount,
  nextVisibleResultCount,
  remainingResultCount,
} from "./resultPagination.js";
import {
  endText,
  engineRemark,
  gapAdvice,
  noteTexts,
  numbersText,
  placeRows,
} from "./resultText.js";
import {
  groupCoverageIssues,
  onlyHashesCompared,
  scanHeadline,
  seenFiles,
  summarizeReport,
} from "./scanHeadline.js";
import { ShownName, ShownPlace } from "./ShownName";
import type { ScanHistoryState } from "./scanHistory";
import {
  coverageClasses,
  coverageIssueKeys,
  coverageSourceKeys,
  engineNameKeys,
  engineStatusKeys,
  type AgentErrorCode,
  type ScanScope,
  type CoverageIssueCode,
  type DatabaseTrustMode,
  type ScanCommandResult,
  type ScanReport,
  type SignatureSource,
} from "./scanReport";
import { reportSignatures } from "./signatureView.js";

type ResultListKind = "detections" | "issues";

type ResultPaginationState = {
  report: ScanReport;
  visibleDetections: number;
  visibleIssues: number;
  focusTarget: ResultListKind | null;
};

/** The five classes with their counts; a dash stands where there is no result yet. */
export function CoverageTable({
  counts,
  findingCount,
  findingTone = "error",
  hints = false,
  labelledBy,
  language,
  t,
}: {
  counts: ScanReport["coverageCounts"] | null;
  findingCount?: number | null;
  findingTone?: Tone;
  hints?: boolean;
  labelledBy: string;
  language: Language;
  t: TranslateFn;
}) {
  return (
    <table aria-labelledby={labelledBy} className="coverage-table">
      <tbody>
        {coverageClasses.map(({ id, labelKey, hintKey }) => {
          const count = counts?.[id] ?? 0;
          const tone: Tone =
            count === 0 || id === "structureVerified"
              ? "neutral"
              : id === "examined"
                ? "ready"
                : "warning";
          return (
            <tr
              className={count === 0 ? "coverage-table__none" : undefined}
              data-coverage={id}
              key={id}
            >
              <th scope="row">
                <ToneIcon name={count > 0 && tone === "neutral" ? "check" : undefined} tone={tone} />
                {t(labelKey)}
              </th>
              {hints && <td>{t(hintKey)}</td>}
              <td className="count">{counts ? count.toLocaleString(language) : "–"}</td>
            </tr>
          );
        })}
        {findingCount !== undefined && (
          <tr className={findingCount ? undefined : "coverage-table__none"}>
            <th scope="row">
              <ToneIcon tone={findingCount ? findingTone : "neutral"} />
              {t("detections")}
            </th>
            <td className="count">{findingCount?.toLocaleString(language) ?? "–"}</td>
          </tr>
        )}
      </tbody>
    </table>
  );
}

/** The places of a quick scan, and in words what was left out in each of them. */
function PlaceTable({
  language,
  report,
  t,
}: {
  language: Language;
  report: ScanReport;
  t: TranslateFn;
}) {
  const entries = report.entriesWithoutEffect ?? [];
  return (
    <section aria-labelledby="scan-places-title" className="report-part">
      <h3 id="scan-places-title">{t("placesHeading")}</h3>
      <table aria-labelledby="scan-places-title" className="place-table" data-testid="scan-places">
        <thead>
          <tr>
            <th scope="col">{t("placeColumn")}</th>
            <th className="count" scope="col">{t("placeSeen")}</th>
            <th className="count" scope="col">{t("placeExamined")}</th>
            <th scope="col">{t("placeLeft")}</th>
          </tr>
        </thead>
        <tbody>
          {placeRows(report, language, t).map(({ id, name, seen, examined, left }) => (
            <tr data-place={id} key={id}>
              <th scope="row">{name}</th>
              <td className="count">{seen}</td>
              <td className="count">{examined}</td>
              <td>{left.length === 0 ? "–" : left.map((reason) => <span key={reason}>{reason}</span>)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="report-part__note">{t("quickNotLookedAt")}</p>
      {entries.length > 0 && (
        <details className="diagnostic-details" data-testid="entries-without-effect">
          <summary>{t("withoutEffectHeading")}</summary>
          <p className="report-part__note">{t("withoutEffectNote")}</p>
          <ul className="entry-list">
            {entries.map((entry) => (
              <li key={entry}><code><ShownName>{entry}</ShownName></code></li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}

/** What an end without a report means; each kind has its own words. */
export function ScanEndNotice({
  errorCode,
  scope,
  state,
  t,
}: {
  errorCode: AgentErrorCode | null;
  scope: ScanScope;
  state: ScanHistoryState;
  t: TranslateFn;
}) {
  const quiet = state === "cancelled_by_user" || state === "running";
  return (
    <div>
      <p className={quiet ? "inline-note" : "inline-error"} role="status">
        {endText(state, errorCode, t, scope)}
      </p>
      {errorCode && renderTechnicalError(errorCode, t)}
    </div>
  );
}

export function ScanResultView({
  fromHistory = false,
  result,
  language,
  scannedAt,
  scope,
  t,
}: {
  /** Says when it was made and that the files may be others by now. */
  fromHistory?: boolean;
  result: ScanCommandResult;
  /** Seconds since 1970. */
  scannedAt: number | null;
  scope: ScanScope;
  language: Language;
  t: TranslateFn;
}): ReactNode {
  if (result.state !== "completed" || !result.report) {
    return (
      <ScanEndNotice
        errorCode={result.errorCode}
        scope={scope}
        state={result.state === "completed" ? "unreadable" : result.state}
        t={t}
      />
    );
  }

  return (
    <>
      {fromHistory && (
        <p className="inline-note old-result-note" data-testid="old-result-note">
          {t("oldResultNote", {
            time: scannedAt === null ? t("unknownValue") : formatMoment(scannedAt, language),
          })}
        </p>
      )}
      <CompletedScanReport
        databaseTrustMode={result.databaseTrustMode}
        developmentFixture={result.developmentFixture}
        language={language}
        report={result.report}
        scannedAt={scannedAt}
        selectedPath={result.selectedPath}
        t={t}
      />
    </>
  );
}

function CompletedScanReport({
  databaseTrustMode,
  developmentFixture,
  language,
  report,
  scannedAt,
  selectedPath,
  t,
}: {
  databaseTrustMode: DatabaseTrustMode | null;
  developmentFixture: boolean;
  language: Language;
  report: ScanReport;
  scannedAt: number | null;
  selectedPath: string | null;
  t: TranslateFn;
}) {
  const gaps = useMemo(() => groupCoverageIssues(report.coverageIssues), [report]);
  const [pagination, setPagination] = useState<ResultPaginationState>(() =>
    createResultPagination(report),
  );
  const detectionStatusRef = useRef<HTMLParagraphElement>(null);
  const issueStatusRef = useRef<HTMLParagraphElement>(null);
  const detectionActionRef = useRef<HTMLButtonElement>(null);
  const issueActionRef = useRef<HTMLButtonElement>(null);
  const activePagination =
    pagination.report === report ? pagination : createResultPagination(report);

  useEffect(() => {
    if (pagination.report !== report) {
      setPagination(createResultPagination(report));
    }
  }, [pagination.report, report]);

  useEffect(() => {
    if (pagination.report !== report || pagination.focusTarget === null) return;
    const statusTarget =
      pagination.focusTarget === "detections"
        ? detectionStatusRef.current
        : issueStatusRef.current;
    const actionTarget =
      pagination.focusTarget === "detections"
        ? detectionActionRef.current
        : issueActionRef.current;
    const remaining =
      pagination.focusTarget === "detections"
        ? remainingResultCount(pagination.visibleDetections, report.findings.length)
        : remainingResultCount(pagination.visibleIssues, gaps.length);
    if (remaining === 0) {
      statusTarget?.focus({ preventScroll: true });
      statusTarget?.scrollIntoView({ block: "nearest" });
    } else {
      actionTarget?.scrollIntoView({ block: "nearest" });
    }
    setPagination((current) =>
      current.report === report ? { ...current, focusTarget: null } : current,
    );
  }, [gaps, pagination.focusTarget, pagination.report, report]);

  const revealMore = (kind: ResultListKind) => {
    setPagination((current) => {
      const active = current.report === report ? current : createResultPagination(report);
      const total = kind === "detections" ? report.findings.length : gaps.length;
      const visible =
        kind === "detections" ? active.visibleDetections : active.visibleIssues;
      const next = nextVisibleResultCount(visible, total);
      return {
        ...active,
        visibleDetections: kind === "detections" ? next : active.visibleDetections,
        visibleIssues: kind === "issues" ? next : active.visibleIssues,
        focusTarget: next > visible ? kind : null,
      };
    });
  };

  const hasDatabaseIdentity =
    (databaseTrustMode === "development_demo" ||
      databaseTrustMode === "preview" ||
      databaseTrustMode === "stable") &&
    typeof report.databaseVersion === "string" &&
    report.databaseVersion.length > 0 &&
    Number.isSafeInteger(report.databaseReleaseSequence) &&
    (report.databaseReleaseSequence ?? -1) >= 0 &&
    /^[0-9a-f]{64}$/.test(report.databasePackageSha256 ?? "") &&
    Number.isSafeInteger(report.signatureCount) &&
    report.signatureCount > 0;
  const developmentDemoScan =
    developmentFixture && databaseTrustMode === "development_demo" && hasDatabaseIdentity;
  const headline = scanHeadline(report);
  const matchedNames = [...new Set(report.findings.map((finding) => finding.path))].map(fileName);
  const contentEngineReport = report.engines.find((engine) => engine.id === "clamav");
  const signaturesBuiltAt = contentEngineReport?.signaturesBuiltAt ?? null;
  const signaturesUsed = reportSignatures(signaturesBuiltAt, scannedAt);
  const numbers = numbersText(report, language, t);
  const notes = noteTexts(report, language, t);
  const remark = engineRemark(report, t);
  const contentUnverified = report.coverageCounts.coverageUnverified > 0;
  const verdictKey: TranslationKey =
    headline.coverage !== "unverified"
      ? headline.kind === "finding"
        ? "verdictIncomplete"
        : "verdictGapNotClean"
      : contentUnverified
        ? "verdictUnverified"
        : headline.quick
          ? "verdictQuick"
          : // Every file on this computer was dealt with; only those in the cloud are left.
            notes.length > 0
            ? "verdictCloudLeft"
            : "verdictUnverified";
  return (
    <div className="scan-result">
      {developmentDemoScan ? (
        <p
          className="inline-warning"
          data-testid="development-result-boundary"
          role="status"
        >
          {t("developmentResultBoundary")}
        </p>
      ) : (
        <div className="result-verdict" data-headline={headline.kind} data-testid="scan-verdict">
          {headline.kind === "finding" && (
            <p className="notice">
              <ToneIcon tone="error" />
              <span>
                <strong>
                  {matchedNames.slice(0, 3).map((name, index) => (
                    <Fragment key={index}>
                      {index > 0 && ", "}
                      <ShownName>{name}</ShownName>
                    </Fragment>
                  ))}
                  {matchedNames.length > 3 && " …"}
                </strong>
                {t("verdictFinding")}
              </span>
            </p>
          )}
          {headline.kind === "quick_no_files" ? (
            <p className="notice">
              <ToneIcon tone="neutral" />
              <span>
                {numbers && <strong data-testid="scan-numbers">{numbers}</strong>}
                {t("verdictQuick")}
              </span>
            </p>
          ) : headline.kind === "no_files" ? (
            <p className="notice">
              <ToneIcon tone="neutral" />
              <span>{t("verdictNoFiles")}</span>
            </p>
          ) : headline.kind === "only_cloud" ? (
            <p className="notice">
              <ToneIcon tone="warning" />
              <span>{t("verdictOnlyCloud")}</span>
            </p>
          ) : headline.coverage !== "no_known_gap" ? (
            <p className="notice">
              <ToneIcon tone={headline.kind === "quick" ? "neutral" : "warning"} />
              <span>
                {numbers && <strong data-testid="scan-numbers">{numbers}</strong>}
                {t(verdictKey)}
              </span>
            </p>
          ) : (
            <p className="notice">
              <ToneIcon tone="ready" />
              <span>
                {numbers && <strong data-testid="scan-numbers">{numbers}</strong>}
                {headline.kind === "no_known_gap" && t("noKnownMatchDescription")}
              </span>
            </p>
          )}
        </div>
      )}
      {notes.length > 0 && (
        <ul className="scan-notes" data-testid="scan-notes">
          {notes.map((note) => (
            <li key={note}>{note}</li>
          ))}
        </ul>
      )}
      <div className="path-row">
        <span>{t("path")}</span>
        <ShownPlace
          scope={headline.quick ? "quick" : "place"}
          selectedPath={selectedPath ?? report.target}
          t={t}
        />
      </div>
      {signaturesUsed && signaturesBuiltAt !== null && (
        <div className="path-row" data-testid="scan-signature-date">
          <span>{t("sigReportDate")}</span>
          {formatDate(signaturesBuiltAt, language)}
        </div>
      )}
      {signaturesUsed?.warning && (
        <p className="inline-warning">{signatureText(signaturesUsed.warning, language, t)}</p>
      )}
      {report.reportTruncated && <p className="inline-warning" role="status">{t("reportTruncated")}</p>}

      {headline.quick && <PlaceTable language={language} report={report} t={t} />}

      <section aria-labelledby="scan-coverage-title" className="report-part">
        <h3 id="scan-coverage-title">{t("coverageHeading")}</h3>
        <p className="report-part__summary" data-testid="scan-coverage-summary">
          {t("coverageSummary", {
            examined: onlyHashesCompared(summarizeReport(report))
              ? "–"
              : report.coverageCounts.examined.toLocaleString(language),
            total: `${seenFiles(summarizeReport(report)).toLocaleString(language)}${report.fileListComplete === false ? "+" : ""}`,
          })}
        </p>
        {gaps.length > 0 && (
          <div className="result-list">
            <h4 id="scan-result-issues-heading">{t("gapsHeading")}</h4>
            <div
              aria-labelledby="scan-result-issues-heading"
              className="result-list__entries"
              id="scan-result-issues-list"
              role="list"
            >
              {gaps.slice(0, activePagination.visibleIssues).map((gap, index) => (
                <article className="gap" data-result-index={index} key={gap.path} role="listitem">
                  <ToneIcon tone="warning" />
                  <strong><ShownName>{fileName(gap.path)}</ShownName></strong>
                  <div>
                    {gap.reasons.map(({ code, sources }) => (
                      <p key={code}>
                        {scanIssueLabel(code, t)}{" "}
                        <small>
                          {t("noticedBy", {
                            sources: sources
                              .map((source) => t(coverageSourceKeys[source] ?? "unknownValue"))
                              .join(", "),
                          })}
                        </small>
                      </p>
                    ))}
                    {gapAdvice(gap, report).length > 0 && (
                      <p data-testid="gap-advice">
                        {t("adviceLabel")}:{" "}
                        {gapAdvice(gap, report)
                          .map((key) => t(key))
                          .join(" ")}
                      </p>
                    )}
                    <code><ShownName>{gap.path}</ShownName></code>
                  </div>
                </article>
              ))}
            </div>
            <ResultPager
              actionRef={issueActionRef}
              kind="issues"
              listId="scan-result-issues-list"
              onShowMore={() => revealMore("issues")}
              statusRef={issueStatusRef}
              t={t}
              totalCount={gaps.length}
              visibleCount={activePagination.visibleIssues}
            />
          </div>
        )}
        <CoverageTable
          counts={report.coverageCounts}
          hints
          labelledBy="scan-coverage-title"
          language={language}
          t={t}
        />
        {remark && <p className="inline-warning" data-testid="engine-remark">{remark}</p>}
        {report.coverageCounts.coverageUnverified > 0 && (
          <p className="report-part__note">{t("coverageUnlistedNote")}</p>
        )}
      </section>

      <section aria-labelledby="scan-result-detections-heading" className="report-part">
        <h3 id="scan-result-detections-heading">{t("findingsHeading")}</h3>
        {report.findings.length > 0 ? (
          <div className="result-list result-list--danger">
            <div
              aria-labelledby="scan-result-detections-heading"
              className="result-list__entries"
              id="scan-result-detections-list"
              role="list"
            >
              {report.findings
                .slice(0, activePagination.visibleDetections)
                .map((finding, index) => (
                  <article
                    className="finding"
                    data-result-index={index}
                    key={`${finding.path}-${finding.engineId}-${finding.ruleName}`}
                    role="listitem"
                  >
                    <ToneIcon tone={developmentDemoScan ? "neutral" : "error"} />
                    <div>
                      <strong><ShownName>{fileName(finding.path)}</ShownName></strong>
                      <code><ShownName>{finding.path}</ShownName></code>
                      <dl className="fact-list">
                        <div>
                          <dt>{t("findingRule")}</dt>
                          <dd><span><ShownName>{finding.ruleName}</ShownName></span></dd>
                        </div>
                        <div>
                          <dt>{t("findingEngine")}</dt>
                          <dd>{t(engineNameKeys[finding.engineId])}</dd>
                        </div>
                        <div>
                          <dt>SHA-256</dt>
                          <dd><code>{finding.sha256}</code></dd>
                        </div>
                      </dl>
                    </div>
                  </article>
                ))}
            </div>
            <ResultPager
              actionRef={detectionActionRef}
              kind="detections"
              listId="scan-result-detections-list"
              onShowMore={() => revealMore("detections")}
              statusRef={detectionStatusRef}
              t={t}
              totalCount={report.findings.length}
              visibleCount={activePagination.visibleDetections}
            />
          </div>
        ) : (
          <p className="report-part__note">
            {t(
              developmentDemoScan
                ? "developmentDemoNoMatchDescription"
                : "noKnownMatchDescription",
            )}
          </p>
        )}
      </section>

      <section aria-labelledby="scan-action-title" className="report-part">
        <h3 id="scan-action-title">{t("actionHeading")}</h3>
        <div className="notice">
          <ToneIcon tone="neutral" />
          <p data-testid="scan-action-statement">{t("actionReportOnly")}</p>
        </div>
      </section>

      <details
        className="diagnostic-details scan-result-provenance"
        data-testid="scan-result-provenance"
        data-trust-mode={databaseTrustMode ?? undefined}
      >
        <summary>{t("examinedByHeading")}</summary>
        <dl className="diagnostic-grid">
          {report.engines.map((engine) => (
            <div className="diagnostic-grid__wide" data-engine={engine.id} key={engine.id}>
              <dt>{t(engineNameKeys[engine.id])}</dt>
              <dd>
                {t(engineStatusKeys[engine.status] ?? "unknownValue")}
                {engine.programVersion &&
                  ` · ${t("engineVersion", { version: engine.programVersion })}`}
                {engine.id === "nazar-hash" &&
                  report.signatureCount === 0 &&
                  ` · ${t("hashEngineNoRecords")}`}
                <SignatureSourceList sources={engine.signatureSources} t={t} />
              </dd>
            </div>
          ))}
          <div>
            <dt>{t("filesScanned")}</dt>
            <dd>{report.filesScanned.toLocaleString(language)}</dd>
          </div>
          <div>
            <dt>{t("bytesScanned")}</dt>
            <dd>{formatBytes(report.bytesScanned, language)}</dd>
          </div>
          {hasDatabaseIdentity && databaseTrustMode && (
            <>
              <div>
                <dt>{t("databaseTrust")}</dt>
                <dd data-testid="scan-result-trust-mode">
                  {formatDatabaseTrustMode(databaseTrustMode, t)}
                </dd>
              </div>
              <div>
                <dt>{t("databaseVersion")}</dt>
                <dd data-testid="scan-result-database-version">{report.databaseVersion}</dd>
              </div>
              <div>
                <dt>{t("releaseSequence")}</dt>
                <dd data-testid="scan-result-release-sequence">
                  {report.databaseReleaseSequence?.toLocaleString(language)}
                </dd>
              </div>
              <div>
                <dt>{t("activeSignatures")}</dt>
                <dd data-testid="scan-result-signature-count">
                  {report.signatureCount.toLocaleString(language)}
                </dd>
              </div>
              <div className="diagnostic-grid__wide">
                <dt>{t("databasePackageDigest")}</dt>
                <dd>
                  <code data-testid="scan-result-package-sha256">
                    {report.databasePackageSha256}
                  </code>
                </dd>
              </div>
            </>
          )}
        </dl>
      </details>
    </div>
  );
}

function createResultPagination(report: ScanReport): ResultPaginationState {
  return {
    report,
    visibleDetections: initialVisibleResultCount(report.findings.length),
    visibleIssues: initialVisibleResultCount(groupCoverageIssues(report.coverageIssues).length),
    focusTarget: null,
  };
}

function ResultPager({
  actionRef,
  kind,
  listId,
  onShowMore,
  statusRef,
  t,
  totalCount,
  visibleCount,
}: {
  actionRef: RefObject<HTMLButtonElement | null>;
  kind: ResultListKind;
  listId: string;
  onShowMore: () => void;
  statusRef: RefObject<HTMLParagraphElement | null>;
  t: TranslateFn;
  totalCount: number;
  visibleCount: number;
}) {
  if (totalCount <= RESULT_INITIAL_COUNT) return null;

  const remaining = remainingResultCount(visibleCount, totalCount);
  const nextVisibleCount = nextVisibleResultCount(visibleCount, totalCount);
  const nextPageCount = nextVisibleCount - visibleCount;
  const sectionLabel = t(kind === "detections" ? "detections" : "issues");
  const buttonLabel = t("showMoreResults", {
    count: nextPageCount,
    remaining,
  });

  return (
    <div className="result-pagination">
      <p
        aria-atomic="true"
        aria-live="polite"
        className="result-pagination__status"
        data-testid={`scan-${kind}-pagination-status`}
        ref={statusRef}
        role="status"
        tabIndex={remaining === 0 ? -1 : undefined}
      >
        {remaining === 0
          ? t("resultListComplete", { count: totalCount })
          : t("resultListProgress", {
              visible: visibleCount,
              total: totalCount,
              remaining,
            })}
      </p>
      {remaining > 0 && (
        <button
          aria-controls={listId}
          aria-label={`${sectionLabel}: ${buttonLabel}`}
          className="secondary-action result-pagination__action"
          data-testid={`scan-${kind}-show-more`}
          onClick={onShowMore}
          ref={actionRef}
          type="button"
        >
          {buttonLabel}
        </button>
      )}
    </div>
  );
}

export function SignatureSourceList({ sources, t }: { sources: SignatureSource[]; t: TranslateFn }) {
  if (sources.length === 0) return null;
  return (
    <ul className="signature-sources">
      {sources.map(({ name, identity }) => (
        <li key={name}>
          <span>{name}</span>{" "}
          {identity.startsWith("version:") ? (
            t("signatureVersion", { version: identity.slice("version:".length) })
          ) : (
            <code>{identity}</code>
          )}
        </li>
      ))}
    </ul>
  );
}

function scanIssueLabel(code: CoverageIssueCode, t: TranslateFn): string {
  return t(coverageIssueKeys[code] ?? "issueUnknown");
}

export function renderTechnicalError(message: string, t: TranslateFn): ReactNode {
  return (
    <details className="technical-error">
      <summary>{t("technicalDetails")}</summary>
      <code>{message}</code>
    </details>
  );
}

export function formatDatabaseTrustMode(
  mode: DatabaseTrustMode,
  t: TranslateFn,
): string {
  if (mode === "stable") return t("trustStable");
  if (mode === "preview") return t("trustPreview");
  return t("trustDevelopmentDemo");
}
