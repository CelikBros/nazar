import { isHarmlessTest } from "./resultText.js";
import { onlyHashesCompared, seenFiles } from "./scanHeadline.js";

/**
 * What the history page and home make of the stored scans. Nothing here asks the program.
 * Geçmiş sayfasının ve ana sayfanın kayıtlı taramalardan çıkardığı şeyler. Burada programa
 * hiçbir şey sorulmaz.
 */

const errorKeys = {
  delete: {
    not_found: "historyErrorGone",
    in_use: "historyErrorInUse",
    not_deleted: "historyErrorNotDeleted",
  },
  delete_all: {},
  saving_off: { settings_not_saved: "historyErrorSettingOff" },
  saving_on: { settings_not_saved: "historyErrorSettingOn" },
  open: { not_found: "historyErrorGone", unreadable: "recordUnreadableDescription" },
  export: { invalid_text: "exportErrorText", not_saved: "exportErrorNotSaved" },
};
const fallbackKeys = {
  delete: "historyErrorDelete",
  delete_all: "historyErrorDeleteAll",
  saving_off: "historyErrorSaving",
  saving_on: "historyErrorSaving",
  open: "historyErrorOpen",
  export: "exportErrorUnknown",
};

/** An answer this page does not know leads to a sentence, too. */
export function historyErrorKey(action, error) {
  const known = errorKeys[action];
  return typeof error === "string" && Object.hasOwn(known, error)
    ? known[error]
    : fallbackKeys[action];
}

/** How a row ended, in the form the full result is judged in. */
export function entryEnd(entry) {
  return { state: entry.state, summary: entry.summary, harmlessTest: isHarmlessTest(entry) };
}

/** When a scan ended or, if that is not known, when it began. */
export function entryTime(entry) {
  return entry.endedAt ?? entry.startedAt;
}

export function examinedText(entry, language) {
  if (entry.state !== "completed" || !entry.summary || onlyHashesCompared(entry.summary)) {
    return "–";
  }
  const { examined, fileListComplete } = entry.summary;
  // There are more files than were listed.
  const more = fileListComplete === false ? "+" : "";
  return `${examined.toLocaleString(language)} / ${seenFiles(entry.summary).toLocaleString(language)}${more}`;
}

/**
 * The scan that home shows after a start: the newest one that has ended. One that cannot be read
 * says nothing about itself, so it cannot stand there; the history page lists it.
 */
export function lastEndedScan(entries) {
  return entries.find(({ state }) => state !== "running" && state !== "unreadable") ?? null;
}

/** Whether a record that cannot be read is newer than the shown scan, which is then not the last. */
export function newerUnreadable(history, id) {
  const place = history?.entries.findIndex((entry) => entry.id === id) ?? -1;
  return place > 0 && history.entries.slice(0, place).some(({ state }) => state === "unreadable");
}

/**
 * Whether an opened record is asked for. Without its row it was deleted here and there is nothing
 * more to ask, except for a running scan: that one may have ended or be gone.
 */
export function asksForRecord(record, listedState) {
  return !record || listedState !== undefined || record.entry.state === "running";
}

/** What the place of the last scan says while there is none. */
export function noLastScanKey(history, failed) {
  if (failed || (history && !history.available)) return "lastScanUnknown";
  // An ended scan in the list is still being opened.
  if (!history || lastEndedScan(history.entries)) return "historyLoading";
  return history.entries.some(({ state }) => state === "unreadable")
    ? "lastScanUnknown"
    : "noScanYet";
}

/**
 * Whether the shown result will still be there later. `id` and `saving` as the scan ended;
 * `listed` once the list was read after that, since an older list cannot tell that it is gone.
 */
export function savingNote({ id, listed, saving }, history) {
  if (saving === "saved") {
    const gone =
      listed && history?.available && !history.entries.some((entry) => entry.id === id);
    return gone
      ? { key: "resultRecordGone", tone: "neutral" }
      : { key: "resultSaved", tone: "neutral" };
  }
  if (saving === "off") return { key: "resultNotKept", tone: "neutral" };
  return saving === "not_saved"
    ? { key: "resultNotSaved", tone: "warning" }
    : { key: "resultSavingUnknown", tone: "warning" };
}
