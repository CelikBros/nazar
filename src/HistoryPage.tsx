import {
  Fragment,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type Ref,
} from "react";
import { invoke } from "@tauri-apps/api/core";
import { AskingWindow } from "./AskingWindow";
import { ExportWindow, type ReportWriter } from "./ExportWindow";
import { formatMoment, formatWhen, visibleText } from "./formatting.js";
import {
  asksForRecord,
  entryEnd,
  entryTime,
  examinedText,
  historyErrorKey,
} from "./historyView.js";
import type { Language, TranslateFn, TranslationKey } from "./i18n";
import { ToneIcon } from "./Icon";
import type { ReportedScan } from "./reportText.js";
import { scanTitle, scanTone } from "./resultText.js";
import { ScanEndNotice, ScanResultView, renderTechnicalError } from "./ScanResultView";
import { ShownPlace } from "./ShownName";
import type { ScanHistoryEntry, ScanRecord } from "./scanHistory";
import { useRepeatedLook, type ScanHistoryHandle } from "./useScanHistory";

type PageProps = {
  language: Language;
  now: number;
  scans: ScanHistoryHandle;
  t: TranslateFn;
  titleRef: Ref<HTMLHeadingElement>;
  writer: ReportWriter;
};

export function HistoryPage(props: PageProps) {
  const { scans, t } = props;
  const { history } = scans;
  const [openId, setOpenId] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [returnTo, setReturnTo] = useState<string | null>(null);
  const listTitleRef = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    scans.clearFeedback();
    void scans.refresh();
  }, []);
  useRepeatedLook(
    history?.entries.some(({ state }) => state === "running") ?? false,
    scans.refresh,
  );

  // Back in the list the keyboard goes on at the row that was open or, if it is gone, at the title.
  useLayoutEffect(() => {
    if (openId !== null || returnTo === null) return;
    const row = document.querySelector<HTMLElement>(`[data-history-id="${CSS.escape(returnTo)}"]`);
    (row ?? listTitleRef.current)?.focus();
    setReturnTo(null);
  }, [openId, returnTo]);

  if (openId !== null) {
    return (
      <HistoryRecord
        {...props}
        id={openId}
        key={openId}
        listed={history?.entries.find(({ id }) => id === openId) ?? null}
        onBack={() => {
          setReturnTo(openId);
          setOpenId(null);
        }}
      />
    );
  }

  return (
    <div className="page page--history">
      <HistoryList
        {...props}
        innerTitleRef={listTitleRef}
        onDeleteAll={() => {
          scans.clearFeedback();
          setDeleting(true);
        }}
        onOpen={(id) => {
          scans.clearFeedback();
          setOpenId(id);
        }}
      />
      {deleting && history && (
        <AskingWindow
          confirmLabel={t("deleteAllConfirm")}
          declineLabel={t("deleteKeep")}
          onConfirm={() =>
            void scans.removeAll().then(() => {
              setDeleting(false);
              setReturnTo("");
            })
          }
          onDecline={() => setDeleting(false)}
          title={t("deleteAllTitle")}
          working={scans.pending !== null}
        >
          <p>{t("deleteAllText", { count: history.entries.length })}</p>
          {history.entries.some(({ state }) => state === "running") && (
            <p>{t("deleteAllRunning")}</p>
          )}
          <p>{t("deleteFilesStay")}</p>
        </AskingWindow>
      )}
    </div>
  );
}

function Feedback({ scans, language, t }: Pick<PageProps, "scans" | "language" | "t">) {
  const { feedback } = scans;
  if (!feedback) return null;
  const numbers = Object.entries(feedback.variables ?? {}).map(([name, value]) => [
    name,
    value.toLocaleString(language),
  ]);
  return (
    <p className={feedback.failed ? "inline-error" : "inline-note"}>
      {t(feedback.key, Object.fromEntries(numbers))}
    </p>
  );
}

function HistoryList({
  innerTitleRef,
  language,
  now,
  onDeleteAll,
  onOpen,
  scans,
  t,
  titleRef,
}: PageProps & {
  innerTitleRef: { current: HTMLHeadingElement | null };
  onDeleteAll: () => void;
  onOpen: (id: string) => void;
}) {
  const { history, error, pending } = scans;
  const switchId = useId();
  const entries = history?.entries ?? [];
  const takeTitle = (element: HTMLHeadingElement | null) => {
    innerTitleRef.current = element;
    if (typeof titleRef === "function") titleRef(element);
    else if (titleRef) titleRef.current = element;
  };

  return (
    <section aria-labelledby="history-title" className="pane">
      <h1 className="pane__title" id="history-title" ref={takeTitle} tabIndex={-1}>
        {t("historyTitle")}
        {history?.available && (
          <span>
            {t(entries.length === 1 ? "historyCountOne" : "historyCount", {
              count: entries.length.toLocaleString(language),
            })}
          </span>
        )}
      </h1>
      <div className="pane__body">
        <div aria-live="polite" className="history-messages">
          <Feedback language={language} scans={scans} t={t} />
        </div>
        {error !== null ? (
          <div className="history-problem">
            <p className="inline-error" role="alert">{t("historyLoadFailed")}</p>
            <button className="secondary-action" onClick={() => void scans.refresh()} type="button">
              {t("historyTryAgain")}
            </button>
            {renderTechnicalError(error, t)}
          </div>
        ) : !history ? (
          <p className="muted" role="status">{t("historyLoading")}</p>
        ) : (
          <>
            <p className="muted">
              {t("historyIntro", {
                days: history.keepDays.toLocaleString(language),
                scans: history.keepScans.toLocaleString(language),
              })}
              {entries.length > 0 && ` ${t("historyHowTo")}`}
            </p>
            {!history.available ? (
              <div className="history-problem">
                <p className="inline-error" role="alert">{t("historyUnavailable")}</p>
                <button
                  className="secondary-action"
                  onClick={() => void scans.refresh()}
                  type="button"
                >
                  {t("historyTryAgain")}
                </button>
              </div>
            ) : entries.length === 0 ? (
              <p className="history-empty">
                {t(history.saving ? "historyEmpty" : "historyEmptyOff")}
              </p>
            ) : (
              <table aria-labelledby="history-title" className="history-table">
                <thead>
                  <tr>
                    <th scope="col">{t("historyColumnResult")}</th>
                    <th scope="col">{t("path")}</th>
                    <th className="history-table__number" scope="col">
                      {t("historyColumnExamined")}
                    </th>
                    <th scope="col">{t("historyColumnWhen")}</th>
                  </tr>
                </thead>
                <tbody>
                  {entries.map((entry) => (
                    <HistoryRow
                      entry={entry}
                      key={entry.id}
                      language={language}
                      now={now}
                      onOpen={onOpen}
                      t={t}
                    />
                  ))}
                </tbody>
              </table>
            )}
          </>
        )}
      </div>
      {history && (
        <div className="pane__footer history-footer">
          <div className="check-line">
            <input
              checked={history.saving}
              id={switchId}
              onChange={(event) => {
                if (pending === null) void scans.setSaving(event.target.checked);
              }}
              type="checkbox"
            />
            <label htmlFor={switchId}>{t("historySaving")}</label>
            {!history.saving && <p className="muted">{t("historySavingOff")}</p>}
          </div>
          {entries.length > 0 && (
            <button className="secondary-action" onClick={onDeleteAll} type="button">
              {t("historyDeleteAll")}
            </button>
          )}
        </div>
      )}
    </section>
  );
}

/** Like `ShownName`, but a long path breaks after a separator before it breaks inside a name. */
function PathText({ path }: { path: string }) {
  return (
    <bdi>
      {visibleText(path).split(/(?<=[\\/])/).map((part, index) => (
        <Fragment key={index}>
          {index > 0 && <wbr />}
          {part}
        </Fragment>
      ))}
    </bdi>
  );
}

function HistoryRow({
  entry,
  language,
  now,
  onOpen,
  t,
}: {
  entry: ScanHistoryEntry;
  language: Language;
  now: number;
  onOpen: (id: string) => void;
  t: TranslateFn;
}) {
  const end = entryEnd(entry);
  const time = entryTime(entry);
  return (
    <tr data-state={entry.state}>
      <th scope="row">
        <ToneIcon tone={scanTone(end)} />
        <button data-history-id={entry.id} onClick={() => onOpen(entry.id)} type="button">
          {scanTitle(end, language, t)}
        </button>
        {entry.developmentFixture && <small>{t("harmlessTestMark")}</small>}
      </th>
      <td>
        {entry.scope === "quick" ? (
          t("quickScan")
        ) : entry.selectedPath === null ? (
          "–"
        ) : (
          <code><PathText path={entry.selectedPath} /></code>
        )}
      </td>
      <td className="history-table__number">{examinedText(entry, language)}</td>
      <td>{time === null ? "–" : formatWhen(time, now, language)}</td>
    </tr>
  );
}

/** One scan of the history: the same view as after the scan, with what an old result needs. */
function HistoryRecord({
  id,
  language,
  listed,
  onBack,
  scans,
  t,
  titleRef,
  writer,
}: PageProps & {
  id: string;
  /** The row that was opened; it stays the title while the record is read. */
  listed: ScanHistoryEntry | null;
  onBack: () => void;
}) {
  const [record, setRecord] = useState<ScanRecord | null>(null);
  const [errorKey, setErrorKey] = useState<TranslationKey | null>(null);
  const [opened, setOpened] = useState<"delete" | "export" | null>(null);
  const [exported, setExported] = useState(false);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const listedState = listed?.state;

  useEffect(() => headingRef.current?.focus({ preventScroll: true }), []);
  // Asked again when a running scan has ended meanwhile.
  useEffect(() => {
    if (!asksForRecord(record, listedState)) return;
    let current = true;
    invoke<ScanRecord>("get_scan_record", { id })
      .then((answer) => {
        if (!current) return;
        setRecord(answer);
        setErrorKey(null);
      })
      .catch((reason) => current && setErrorKey(historyErrorKey("open", reason)));
    return () => {
      current = false;
    };
  }, [id, listedState]);

  const entry = record?.entry ?? listed;
  const unreadable = errorKey !== null && listed?.state === "unreadable";
  // A completed scan without its report has lost its result and is not called completed.
  const lost = record?.entry.state === "completed" && !record.result?.report;
  const end = entry && {
    ...entryEnd(entry),
    ...(lost || errorKey !== null ? { state: "unreadable" as const } : {}),
  };
  const time = entry && entryTime(entry);
  const place = entry && (entry.scope === "quick" || entry.selectedPath !== null) && (
    <ShownPlace scope={entry.scope} selectedPath={entry.selectedPath} t={t} />
  );
  const reported = useMemo<ReportedScan | null>(
    () =>
      record && !lost && !["running", "unreadable"].includes(record.entry.state)
        ? {
            state: record.entry.state,
            result: record.result,
            endedAt: entryTime(record.entry),
            harmlessTest: entryEnd(record.entry).harmlessTest,
            programVersion: record.entry.programVersion,
            scope: record.entry.scope,
            selectedPath: record.entry.selectedPath,
            technicalError: null,
          }
        : null,
    [record, lost],
  );

  return (
    <div className="page page--history">
      <section aria-labelledby="history-record-title" className="pane scan-results">
        <h1 className="pane__title" ref={titleRef} tabIndex={-1}>
          {t("historyResultTitle")}
          {time !== null && <span>{formatMoment(time, language)}</span>}
        </h1>
        <div className="scan-results__header">
          <ToneIcon size={22} tone={end ? scanTone(end) : "warning"} />
          <h2 id="history-record-title" ref={headingRef} tabIndex={-1}>
            {end ? scanTitle(end, language, t) : t("recordUnreadable")}
          </h2>
          {entry?.developmentFixture && <small>{t("harmlessTestMark")}</small>}
        </div>
        <div className="scan-results__body">
          <div aria-live="polite" className="history-messages">
            <Feedback language={language} scans={scans} t={t} />
            {exported && <p className="inline-note">{t("exportSaved")}</p>}
          </div>
          {errorKey !== null && !unreadable ? (
            <p className="inline-error" role="alert">{t(errorKey)}</p>
          ) : unreadable || lost ? (
            <ScanEndNotice errorCode={null} scope="place" state="unreadable" t={t} />
          ) : !record ? (
            <p className="muted" role="status">{t("historyOpening")}</p>
          ) : record.result ? (
            <ScanResultView
              fromHistory
              language={language}
              result={record.result}
              scannedAt={entryTime(record.entry)}
              scope={record.entry.scope}
              t={t}
            />
          ) : (
            <ScanEndNotice errorCode={null} scope={record.entry.scope} state={record.entry.state} t={t} />
          )}
          {place && !(record?.result?.report && !lost) && (
            <div className="path-row">
              <span>{t("path")}</span>
              {place}
            </div>
          )}
        </div>
        <div className="pane__footer history-footer">
          <button className="secondary-action" onClick={onBack} type="button">
            {t("historyBack")}
          </button>
          {reported && (
            <button
              className="secondary-action"
              onClick={() => {
                setExported(false);
                setOpened("export");
              }}
              type="button"
            >
              {t("exportOpen")}
            </button>
          )}
          {entry && entry.state !== "running" && (
            <button
              className="secondary-action history-footer__delete"
              onClick={() => {
                scans.clearFeedback();
                setOpened("delete");
              }}
              type="button"
            >
              {t("historyDeleteOne")}
            </button>
          )}
        </div>
      </section>
      {opened === "export" && reported && (
        <ExportWindow
          language={language}
          onClose={() => setOpened(null)}
          onSaved={() => {
            setOpened(null);
            setExported(true);
          }}
          scan={reported}
          t={t}
          writer={writer}
        />
      )}
      {opened === "delete" && end && (
        <AskingWindow
          confirmLabel={t("deleteOneConfirm")}
          declineLabel={t("deleteKeep")}
          onConfirm={() =>
            void scans.remove(id).then((gone) => {
              setOpened(null);
              if (gone) onBack();
            })
          }
          onDecline={() => setOpened(null)}
          title={t("deleteOneTitle")}
          working={scans.pending !== null}
        >
          <p>
            <strong>{scanTitle(end, language, t)}</strong>
            {time !== null && ` · ${formatMoment(time, language)}`}
          </p>
          {place && <p>{place}</p>}
          <p>{t("deleteOneText")}</p>
          <p>{t("deleteFilesStay")}</p>
        </AskingWindow>
      )}
    </div>
  );
}
