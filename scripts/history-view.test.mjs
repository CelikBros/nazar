import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { formatWhen } from "../src/formatting.js";
import * as view from "../src/historyView.js";
import { translate } from "../src/i18n.ts";
import {
  endText,
  engineRemark,
  gapAdvice,
  noteTexts,
  numbersText,
  placeRows,
  placeText,
  scanTitle,
  scanTone,
} from "../src/resultText.js";
import { scanHeadline, summarizeReport, summaryHeadline } from "../src/scanHeadline.js";
import { agentErrorKeys, coverageAdviceKeys, coverageIssueKeys } from "../src/scanReport.ts";

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
const words = (language) => (key, variables) => translate(language, key, variables);
const tr = words("tr");
const en = words("en");

const engine = (id, status = "ran") => ({ id, status });
const report = (counts = {}, changes = {}) => {
  const coverageCounts = {
    examined: 0,
    structureVerified: 0,
    coverageUnverified: 0,
    partiallyExamined: 0,
    notExamined: 0,
    ...counts,
  };
  return {
    filesSeen: Object.values(coverageCounts).reduce((sum, count) => sum + count, 0),
    engines: [engine("nazar-hash"), engine("clamav")],
    coverageCounts,
    overallCoverage: "no_known_gap",
    findings: [],
    coverageIssues: [],
    reportTruncated: false,
    ...changes,
  };
};
const issue = (code, path = "a") => ({ path, code, source: "nazar" });
const entry = (changes = {}) => ({
  id: "1",
  state: "completed",
  startedAt: 100,
  endedAt: 200,
  selectedPath: "C:\\deneme",
  developmentFixture: false,
  databaseTrustMode: "development_demo",
  summary: summarizeReport(report({ examined: 3 })),
  ...changes,
});
const title = (changes, language = "tr") =>
  scanTitle(view.entryEnd(entry(changes)), language, words(language));
const states = [
  "completed",
  "cancelled_by_user",
  "timed_out",
  "agent_rejected",
  "failed",
  "interrupted",
  "running",
  "unreadable",
];

test("a list row is judged exactly like the full report", () => {
  const finding = { path: "a", sha256: "", engineId: "clamav", ruleName: "Test" };
  for (const overallCoverage of ["no_known_gap", "unverified", "incomplete", "new_word"]) {
    for (const findings of [[], [finding], [finding, { ...finding, path: "b" }]]) {
      for (const coverageIssues of [[], [issue("engine_error")]]) {
        for (const reportTruncated of [false, true]) {
          const full = report(
            { examined: 2 },
            { overallCoverage, findings, coverageIssues, reportTruncated },
          );
          assert.deepEqual(summaryHeadline(summarizeReport(full)), scanHeadline(full));
        }
      }
    }
  }
});

test("a row with findings but no matched file is still a finding", () => {
  const summary = { ...summarizeReport(report({ examined: 1 })), findingCount: 1, matchedFiles: 0 };
  assert.equal(summaryHeadline(summary).kind, "finding");
});

test("every end has its own words and only a complete examination is green", () => {
  for (const language of ["tr", "en"]) {
    const titles = states.map((state) =>
      title({ state, summary: state === "completed" ? entry().summary : null }, language),
    );
    assert.equal(new Set(titles).size, states.length);
  }
  for (const state of [...states.slice(1), "new_state", "constructor"]) {
    // Also when a summary comes with it by mistake.
    assert.notEqual(scanTone(view.entryEnd(entry({ state }))), "ready", state);
    assert.equal(view.examinedText(entry({ state }), "tr"), "–", state);
  }
  assert.equal(scanTone(view.entryEnd(entry())), "ready");
  assert.equal(title({ state: "new_state" }), tr("recordUnreadable"));
});

test("a completed scan without its report is not called completed", () => {
  assert.equal(title({ summary: null }), tr("recordUnreadable"));
  assert.equal(scanTone(view.entryEnd(entry({ summary: null }))), "warning");
});

test("the harmless test never reads like a real finding, and only the demo database marks one", () => {
  const finding = { path: "a", sha256: "", engineId: "nazar-hash", ruleName: "Test" };
  const summary = summarizeReport(report({ examined: 1 }, { findings: [finding] }));
  const demo = { developmentFixture: true, summary };
  assert.equal(title(demo), tr("developmentScanCompletedDetectionOne"));
  assert.equal(scanTone(view.entryEnd(entry(demo))), "neutral");
  const other = { ...demo, databaseTrustMode: "stable" };
  assert.equal(title(other), tr("headlineFindingOne", { count: 1 }));
  assert.equal(scanTone(view.entryEnd(entry(other))), "error");
});

test("the sentence names every kind of file that was not fully examined", () => {
  const incomplete = { overallCoverage: "incomplete" };
  const say = (counts, changes, language = "tr") =>
    numbersText(report(counts, changes), language, words(language));
  assert.equal(
    say({ examined: 11, partiallyExamined: 1 }, incomplete),
    "12 dosyadan 11 tanesi tam incelendi, 1 dosyaya tam bakılamadı.",
  );
  assert.equal(
    say({ examined: 11, partiallyExamined: 1 }, incomplete, "en"),
    "11 of 12 files were fully examined, 1 file could not be fully examined.",
  );
  assert.equal(say({ examined: 42 }), "42 dosyanın hepsi tam incelendi.");
  assert.equal(
    say({ examined: 1_500, structureVerified: 2, coverageUnverified: 3 }),
    "1.505 dosyadan 1.500 tanesi tam incelendi, 2 arşivin yalnız yapısı denetlendi, 3 dosyanın içeriği doğrulanamadı.",
  );
  assert.equal(say({ coverageUnverified: 1 }), "Dosyanın içeriği doğrulanamadı.");
  assert.equal(say({ structureVerified: 1 }), "Arşivin yalnız yapısı denetlendi.");
  assert.equal(say({ notExamined: 1 }, incomplete), "Dosyaya tam bakılamadı.");
  assert.equal(say({}), null);
});

test("a limit stands before the numbers and what follows from it after them", () => {
  const notes = (...pairs) => pairs.map(([code, count]) => ({ code, count }));
  const say = (counts, changes, language = "tr") => {
    const full = report(counts, { overallCoverage: "incomplete", ...changes });
    const t = words(language);
    return [numbersText(full, language, t), ...noteTexts(full, language, t)];
  };
  const late = { scanNotes: notes(["time_limit", 3_860]) };
  assert.deepEqual(say({ examined: 1_340, notExamined: 3_860 }, late), [
    "Süre doldu: 5.200 dosyadan 1.340 tanesi tam incelendi, 3.860 dosyaya süre yetmedi.",
    "Kalanlar için daha küçük bir klasör seçip yeniden tarayabilirsiniz.",
  ]);
  assert.deepEqual(say({ examined: 1_340, partiallyExamined: 2, notExamined: 3_861 }, late, "en"), [
    "Time ran out: 1,340 of 5,203 files were fully examined, 3 files could not be fully examined, " +
      "there was not enough time for 3,860 files.",
    "For the rest you can select a smaller folder and scan again.",
  ]);
  // The list itself did not get to its end.
  assert.deepEqual(
    say({ examined: 40 }, { scanNotes: notes(["time_limit", 0]), fileListComplete: false }),
    [
      "Süre doldu: listelenen 40 dosyanın hepsi tam incelendi, ancak inceleme yine de eksik.",
      "Burada listelenenden daha fazla dosya var; kaç tane olduğu bilinmiyor.",
      "Kalanlar için daha küçük bir klasör seçip yeniden tarayabilirsiniz.",
    ],
  );
  assert.match(
    say({ examined: 9 }, { scanNotes: notes(["file_limit", 9]), fileListComplete: false })[0],
    /^Dosya sayısı sınırına ulaşıldı: listelenen 9 dosyanın/,
  );
  assert.deepEqual(say({}, { scanNotes: notes(["time_limit", 0]), fileListComplete: false })[0], "Süre doldu.");
  assert.deepEqual(say({ notExamined: 1 }, { scanNotes: notes(["time_limit", 1]) }), [
    "Süre doldu: dosyaya tam bakılamadı.",
  ]);
  const cloud = { overallCoverage: "unverified", scanNotes: notes(["cloud_only_files", 74]) };
  assert.deepEqual(say({ examined: 5 }, cloud), [
    "Bu bilgisayarda duran 5 dosyanın hepsi tam incelendi.",
    "74 dosya yalnız bulutta duruyor; indirilmesin diye bakılmadı.",
  ]);
  for (const language of ["tr", "en"]) {
    for (const code of ["engine_stopped", "signatures_changed", "cloud_only_files", "cloud_only_folders"]) {
      for (const count of [1, 2]) {
        const text = say({ examined: 1 }, { scanNotes: notes([code, count]) }, language)[1];
        assert.ok(text.includes(`${count} `) && !text.includes("{"), text);
      }
    }
    const unknown = say({ examined: 1 }, { scanNotes: notes(["new_code", 1]) }, language)[1];
    assert.equal(unknown, words(language)("noteUnknown"));
  }
});

test("the list says that there were more files than it counts", () => {
  const cut = report({ examined: 9 }, { overallCoverage: "incomplete", fileListComplete: false });
  assert.equal(view.examinedText(entry({ summary: summarizeReport(cut) }), "tr"), "9 / 9+");
  const cloud = report({}, { overallCoverage: "unverified", scanNotes: [{ code: "cloud_only_files", count: 1 }] });
  assert.equal(title({ summary: summarizeReport(cloud) }), tr("headlineOnlyCloud"));
  assert.equal(scanTone(view.entryEnd(entry({ summary: summarizeReport(cloud) }))), "warning");
});

test("unverified content is not counted as fully examined", () => {
  const text = numbersText(report({ coverageUnverified: 4 }), "tr", tr);
  assert.equal(text, "4 dosyanın hiçbiri tam incelenmedi, 4 dosyanın içeriği doğrulanamadı.");
});

test("a shortened report says at least, and a gap beside the files is not passed over", () => {
  const cut = { overallCoverage: "incomplete", reportTruncated: true };
  assert.match(numbersText(report({ examined: 9, notExamined: 3 }, cut), "tr", tr), /en az 3 dosyaya/);
  assert.match(numbersText(report({ examined: 9, notExamined: 3 }, cut), "en", en), /at least 3/);
  assert.match(numbersText(report({ examined: 9 }, cut), "tr", tr), /ancak inceleme yine de eksik\.$/);
  const folder = { overallCoverage: "incomplete", coverageIssues: [issue("entry_unavailable")] };
  assert.match(numbersText(report({ examined: 9 }, folder), "tr", tr), /bazı öğelere hiç girilemedi\.$/);
});

test("without a content engine no file is called fully examined", () => {
  for (const engines of [
    [engine("nazar-hash")],
    [engine("nazar-hash"), engine("clamav", "not_configured")],
    [engine("nazar-hash"), engine("clamav", "unavailable")],
  ]) {
    // The Agent puts such files into the unverified class; older ones stood in the best one.
    for (const read of ["coverageUnverified", "examined"]) {
      const text = numbersText(
        report({ [read]: 5, notExamined: 1 }, { engines, overallCoverage: "incomplete" }),
        "tr",
        tr,
      );
      assert.equal(
        text,
        "5 dosya yalnız bilinen hash kayıtlarıyla karşılaştırıldı, 1 dosyaya tam bakılamadı.",
      );
    }
  }
});

test("sentence, list and remark agree on whether a content engine looked at the files", () => {
  const { contentEngineStatus: _, ...older } = entry().summary;
  assert.equal(view.examinedText(entry({ summary: older }), "tr"), "–");
  for (const [status, counted, remarked] of [
    ["ran", true, false],
    ["failed", true, true],
    ["timed_out", true, true],
    ["unavailable", false, true],
    ["not_configured", false, true],
    [null, false, true],
  ]) {
    const engines = [engine("nazar-hash"), ...(status ? [engine("clamav", status)] : [])];
    const full = report({ examined: 3 }, { engines });
    const summary = summarizeReport(full);
    assert.equal(summary.contentEngineStatus, status);
    assert.equal(view.examinedText(entry({ summary }), "tr"), counted ? "3 / 3" : "–", status);
    assert.equal(/tam incelendi/.test(numbersText(full, "tr", tr)), counted, status);
    assert.equal(engineRemark(full, tr) !== null, remarked, status);
    const notSetUp = status === null || status === "not_configured";
    assert.equal(engineRemark(full, tr) === tr("coverageEngineNotConfigured"), notSetUp, status);
  }
});

const zero = { examined: 0, structureVerified: 0, coverageUnverified: 0, partiallyExamined: 0, notExamined: 0 };
const quickPlace = (place, counts = {}, changes = {}) => ({
  place,
  counts: { ...zero, ...counts },
  notReached: 0,
  tooLarge: 0,
  otherKind: 0,
  cloudOnly: 0,
  complete: true,
  ...changes,
});
const quickReport = (counts, changes = {}) =>
  report(counts, { scope: "quick", places: [], overallCoverage: "unverified", ...changes });

test("a quick scan says how many files it examined and how many it left out by kind", () => {
  const calm = quickReport({ examined: 12 }, { scanNotes: [{ code: "other_kind", count: 340 }] });
  const row = entry({ scope: "quick", selectedPath: null, summary: summarizeReport(calm) });
  assert.equal(scanTitle(view.entryEnd(row), "tr", tr), "Hızlı taramada eşleşme bulunmadı");
  assert.equal(numbersText(calm, "tr", tr), "12 dosya incelendi, 340 dosyaya türü nedeniyle bakılmadı.");
  assert.equal(
    numbersText(calm, "en", en),
    "12 files were examined, 340 files were left out because of their kind.",
  );
  // Not "12 / 12", which would read like a complete examination.
  assert.equal(view.examinedText(row, "tr"), "12 / 352");
  // Neither green nor a warning, and nowhere the word clean.
  assert.equal(scanTone(view.entryEnd(row)), "neutral");
  assert.deepEqual(noteTexts(calm, "tr", tr), []);
  assert.equal(placeText(row, tr), "Hızlı tarama");
  assert.equal(placeText(entry(), tr), "C:\\deneme");
});

test("a quick scan names every gap in its sentence, its title and its notes", () => {
  const gaps = quickReport(
    { examined: 20, partiallyExamined: 1, notExamined: 7 },
    {
      overallCoverage: "incomplete",
      scanNotes: [
        { code: "time_limit", count: 4 },
        { code: "other_kind", count: 1 },
        { code: "too_large", count: 2 },
        { code: "unseen_programs", count: 177 },
      ],
      coverageIssues: [
        issue("startup_entry_without_file", "HKCU\\Run\\a"),
        issue("network_place", "\\\\server\\a"),
      ],
    },
  );
  const end = view.entryEnd(entry({ scope: "quick", summary: summarizeReport(gaps) }));
  assert.equal(
    scanTitle(end, "tr", tr),
    "Hızlı taramada eşleşme bulunmadı; ancak inceleme eksik",
  );
  assert.equal(scanTone(end), "warning");
  assert.equal(
    numbersText(gaps, "tr", tr),
    "Süre doldu: 20 dosya incelendi, 2 dosyaya tam bakılamadı, 4 dosyaya süre yetmedi, " +
      "2 dosya hızlı tarama için çok büyüktü, 1 dosyaya türü nedeniyle bakılmadı, " +
      "bazı kendiliğinden başlatma kayıtlarının dosyasına ulaşılamadı, bazı öğelere hiç girilemedi.",
  );
  assert.deepEqual(noteTexts(gaps, "tr", tr), [
    "Kalan bir yeri “Klasör seç” ile ayrıca tarayabilirsiniz.",
    "Windows, çalışan 177 programın dosyasını göstermedi; onlara bakılamadı.",
  ]);
  const matched = { ...gaps, findings: [{ path: "a" }], overallCoverage: "unverified", scanNotes: [], coverageIssues: [] };
  assert.equal(
    title({ scope: "quick", summary: summarizeReport(matched) }),
    "Bulgu var: 1 dosya bir tehdit kaydıyla eşleşti; yalnız hızlı tarama yapıldı",
  );
});

test("without a content engine a quick scan calls no file examined", () => {
  const hashes = quickReport({ coverageUnverified: 5 }, {
    engines: [engine("nazar-hash"), engine("clamav", "not_configured")],
    places: [quickPlace("downloads", { coverageUnverified: 5 })],
  });
  assert.equal(numbersText(hashes, "tr", tr), "5 dosya yalnız bilinen hash kayıtlarıyla karşılaştırıldı.");
  const [row] = placeRows(hashes, "tr", tr);
  assert.deepEqual([row.seen, row.examined, row.left], ["5", "–", ["5 tam incelenemedi"]]);
});

test("the table of a quick scan accounts for every file of a place", () => {
  const rows = placeRows(
    quickReport({}, {
      scanNotes: [{ code: "unseen_programs", count: 9 }],
      places: [
        quickPlace("downloads", { examined: 12, structureVerified: 1, partiallyExamined: 2, notExamined: 5 }, {
          notReached: 3, tooLarge: 1, otherKind: 340, cloudOnly: 4,
        }),
        quickPlace("startup", { examined: 3 }, { complete: false }),
        quickPlace("desktop"),
        quickPlace("programs", { examined: 1_200 }),
      ],
    }),
    "tr",
    tr,
  );
  assert.deepEqual(rows[0], {
    id: "downloads",
    name: "İndirilenler",
    seen: "364",
    examined: "12",
    left: [
      "340 türü nedeniyle",
      "4 yalnız bulutta",
      "1 çok büyük (100 MB üstü)",
      "3 süre yetmedi",
      "1 arşivin yalnız yapısı denetlendi",
      "3 tam incelenemedi",
    ],
  });
  assert.deepEqual([rows[1].seen, rows[1].left], ["3+", ["listenin tamamı görülemedi"]]);
  assert.deepEqual([rows[2].seen, rows[2].left], ["0", []]);
  assert.deepEqual([rows[3].seen, rows[3].left], ["1.200", ["9 programın dosyasını Windows göstermedi"]]);
});

test("a refused scan gives the reason of the program and blames no limit for another", () => {
  for (const t of [tr, en]) {
    const texts = Object.keys(agentErrorKeys).map((code) => endText("agent_rejected", code, t));
    assert.equal(new Set(texts).size, texts.length);
    assert.ok(endText("agent_rejected", "agent_busy", t).includes(t("errorAgentBusy")));
    assert.doesNotMatch(endText("agent_rejected", "agent_busy", t), /sınır|limit|güvenlik|security/i);
    assert.equal(endText("agent_rejected", null, t), t("scanRejectedDescription"));
    assert.equal(
      endText("agent_rejected", "signature_generation_gone", t),
      t("errorSignatureGenerationGone"),
    );
  }
});

test("a quick scan without a result has words of its own, because nobody chose a place", () => {
  for (const t of [tr, en]) {
    const word = t === tr ? /seçilen|seçtiğiniz/i : /selected|chosen/i;
    for (const state of ["cancelled_by_user", "timed_out", "agent_rejected", "failed", "interrupted", "running", "unreadable"]) {
      assert.doesNotMatch(endText(state, null, t, "quick"), word, state);
    }
    for (const state of ["cancelled_by_user", "agent_rejected"]) {
      assert.notEqual(endText(state, null, t, "quick"), endText(state, null, t, "place"));
      assert.equal(endText(state, null, t), endText(state, null, t, "place"));
    }
    assert.ok(endText("agent_rejected", "agent_busy", t, "quick").includes(t("errorAgentBusy")));
  }
});

test("entries that start nothing are counted at their place and change nothing else", () => {
  const places = (changes) => [quickPlace("startup", { examined: 3 }, changes)];
  const calm = quickReport({ examined: 3 }, { places: places({}) });
  const told = quickReport({ examined: 3 }, {
    places: places({ withoutEffect: 2 }),
    entriesWithoutEffect: ["HKCU\\Run\\a", "HKCU\\Run\\b"],
  });
  assert.deepEqual(summarizeReport(told), summarizeReport(calm));
  assert.equal(numbersText(told, "tr", tr), numbersText(calm, "tr", tr));
  assert.deepEqual(noteTexts(told, "tr", tr), noteTexts(calm, "tr", tr));
  assert.equal(title({ scope: "quick", summary: summarizeReport(told) }), "Hızlı taramada eşleşme bulunmadı");
  const [row] = placeRows(told, "tr", tr);
  assert.deepEqual([row.seen, row.left], ["3", ["2 kayıt var olmayan bir dosyayı gösteriyor veya boş"]]);
});

test("advice is decided for every reason, one sentence each, and not given twice for a file", () => {
  assert.deepEqual(Object.keys(coverageAdviceKeys).sort(), Object.keys(coverageIssueKeys).sort());
  for (const key of new Set(Object.values(coverageAdviceKeys).filter(Boolean))) {
    for (const t of [tr, en]) assert.match(t(key), /^[^.]+\.$/, key);
  }
  const gap = (...codes) => ({ path: "a", reasons: codes.map((code) => ({ code, sources: [] })) });
  const calm = report();
  assert.deepEqual(gapAdvice(gap("zip64_entry", "unsupported_compression"), calm), ["adviceExtract"]);
  assert.deepEqual(gapAdvice(gap("additional_streams"), calm), []);
  assert.deepEqual(gapAdvice(gap("a_new_code"), calm), []);
  assert.deepEqual(gapAdvice(gap("limit_exceeded"), calm), []);
});

test("nobody is told to open, extract, fetch or run a file that matched", () => {
  const all = { path: "a", reasons: Object.keys(coverageAdviceKeys).map((code) => ({ code, sources: [] })) };
  const say = (changes) => gapAdvice(all, report({}, changes)).map((key) => en(key)).join(" ");
  const opening = /extract|\brun\b|get the archive/i;
  const found = { path: "a", sha256: "", engineId: "clamav", ruleName: "Test" };
  assert.match(say({}), opening);
  assert.match(say({ findings: [{ ...found, path: "b" }] }), opening);
  assert.doesNotMatch(say({ findings: [found] }), opening);
  // The finding of this file may be among those that were left out.
  assert.doesNotMatch(say({ findings: [{ ...found, path: "b" }], reportTruncated: true }), opening);
  assert.match(say({ findings: [found] }), /scan again/i);
});

test("home takes the newest scan that has ended and can be read", () => {
  const list = [
    entry({ id: "4", state: "running", summary: null }),
    entry({ id: "3", state: "unreadable", summary: null }),
    entry({ id: "2", state: "interrupted", summary: null }),
    entry({ id: "1" }),
  ];
  assert.equal(view.lastEndedScan(list).id, "2");
  assert.equal(view.lastEndedScan([]), null);
});

test("a newer record that cannot be read is not passed over", () => {
  const history = (...states) => ({
    entries: states.map((state, index) => entry({ id: String(index), state })),
  });
  assert.equal(view.newerUnreadable(history("unreadable", "completed"), "1"), true);
  assert.equal(view.newerUnreadable(history("unreadable", "running", "completed"), "2"), true);
  assert.equal(view.newerUnreadable(history("completed", "unreadable"), "0"), false);
  assert.equal(view.newerUnreadable(history("running", "completed"), "1"), false);
  assert.equal(view.newerUnreadable(history("unreadable"), null), false);
  assert.equal(view.newerUnreadable(null, "1"), false);
});

test("an opened running record is asked for again when its row is gone", () => {
  const record = (state) => ({ entry: entry({ state }), result: null });
  assert.equal(view.asksForRecord(null, undefined), true);
  assert.equal(view.asksForRecord(record("running"), undefined), true);
  assert.equal(view.asksForRecord(record("running"), "completed"), true);
  assert.equal(view.asksForRecord(record("completed"), undefined), false);
});

test("a setting that cannot be saved is told apart for on and off", () => {
  const key = (action) => view.historyErrorKey(action, "settings_not_saved");
  assert.notEqual(key("saving_on"), key("saving_off"));
  // Only switching off counts at once, and only it is undone by a restart.
  for (const [t, restart] of [[tr, /yeniden açılınca/], [en, /restarted/]]) {
    assert.match(t(key("saving_off")), restart);
    assert.doesNotMatch(t(key("saving_on")), restart);
  }
});

test("no scan is claimed only when the history could tell", () => {
  const history = (changes) => ({ available: true, entries: [], ...changes });
  assert.equal(view.noLastScanKey(history(), false), "noScanYet");
  assert.equal(view.noLastScanKey(null, false), "historyLoading");
  assert.equal(view.noLastScanKey(null, true), "lastScanUnknown");
  assert.equal(view.noLastScanKey(history({ available: false }), false), "lastScanUnknown");
  const unreadable = [entry({ state: "unreadable", summary: null })];
  assert.equal(view.noLastScanKey(history({ entries: unreadable }), false), "lastScanUnknown");
});

test("the note under a result never claims more than is known", () => {
  const history = { available: true, entries: [entry()] };
  const key = (scan) => view.savingNote({ id: "1", listed: true, saving: "saved", ...scan }, history).key;
  assert.equal(key({}), "resultSaved");
  assert.equal(key({ id: "9" }), "resultRecordGone");
  assert.equal(key({ id: "9", listed: false }), "resultSaved");
  assert.equal(key({ saving: "not_saved" }), "resultNotSaved");
  assert.equal(key({ saving: "off" }), "resultNotKept");
  assert.equal(key({ saving: null }), "resultSavingUnknown");
});

test("every error of the contract and any other answer has a sentence", () => {
  const known = {
    delete: ["not_found", "in_use", "not_deleted"],
    delete_all: [],
    saving_off: ["settings_not_saved"],
    saving_on: ["settings_not_saved"],
    open: ["not_found", "unreadable"],
    export: ["invalid_text", "not_saved"],
  };
  for (const [action, errors] of Object.entries(known)) {
    const other = view.historyErrorKey(action, "Command not found");
    assert.equal(view.historyErrorKey(action, new Error("x")), other);
    assert.equal(view.historyErrorKey(action, "constructor"), other);
    const keys = [other, ...errors.map((error) => view.historyErrorKey(action, error))];
    assert.equal(new Set(keys).size, errors.length + 1, action);
    for (const key of keys) for (const t of [tr, en]) assert.ok(t(key)?.length > 10, key);
  }
});

test("a row shows the time of today and the date of other days in the chosen language", () => {
  const at = (...parts) => Math.floor(new Date(...parts).getTime() / 1_000);
  const now = at(2026, 11, 31, 18, 0);
  assert.equal(formatWhen(at(2026, 11, 31, 9, 5), now, "tr"), "09:05");
  assert.equal(formatWhen(at(2026, 11, 30, 17, 41), now, "tr"), "30 Aralık 17:41");
  assert.match(formatWhen(at(2026, 11, 30, 17, 41), now, "en"), /^Dec 30\b.*05:41.PM$/);
  assert.match(formatWhen(at(2025, 11, 30, 17, 41), now, "tr"), /^30 Aralık 2025 17:41$/);
});

test("a sentence begins with the right Turkish capital letter", () => {
  const t = (key, variables) => (key === "numbersAll" ? "içerik" : tr(key, variables));
  assert.equal(numbersText(report({ examined: 2 }), "tr", t), "İçerik.");
});

test("text and condition colours stand out from every ground in both themes", () => {
  const css = read("src/App.css");
  const colours = (selector) =>
    Object.fromEntries(
      Array.from(
        css.slice(css.indexOf(`${selector} {`)).split("}")[0].matchAll(/--([\w-]+): (#[0-9a-f]{6});/g),
        ([, name, value]) => [name, value],
      ),
    );
  const light = colours(":root");
  const luminance = (colour) =>
    [1, 3, 5]
      .map((start) => parseInt(colour.slice(start, start + 2), 16) / 255)
      .map((part) => (part <= 0.04045 ? part / 12.92 : ((part + 0.055) / 1.055) ** 2.4))
      .reduce((sum, part, index) => sum + part * [0.2126, 0.7152, 0.0722][index], 0);
  const contrast = (one, other) => {
    const [high, low] = [luminance(one), luminance(other)].sort((a, b) => b - a);
    return (high + 0.05) / (low + 0.05);
  };
  for (const theme of [light, { ...light, ...colours(':root[data-theme="dark"]') }]) {
    for (const ground of ["background", "background-bar", "fill-hover"]) {
      for (const text of ["text", "text-muted"]) {
        assert.ok(contrast(theme[text], theme[ground]) >= 4.5, `${text} on ${ground}`);
      }
      for (const sign of ["ready", "warning", "danger", "neutral"]) {
        assert.ok(contrast(theme[sign], theme[ground]) >= 3, `${sign} on ${ground}`);
      }
    }
    assert.ok(contrast(theme["on-accent"], theme.accent) >= 4.5, "text of the main button");
  }
});
