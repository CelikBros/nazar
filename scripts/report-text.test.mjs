import assert from "node:assert/strict";
import test from "node:test";

import { translate } from "../src/i18n.ts";
import { visibleText } from "../src/formatting.js";
import { reportFileName, reportText } from "../src/reportText.js";
import { coverageIssueKeys } from "../src/scanReport.ts";

const words = (language) => (key, variables) => translate(language, key, variables);
const ENDED = Math.floor(new Date(2026, 11, 31, 10, 24).getTime() / 1_000);
const HOME = "C:\\Users\\zeynep.kaya\\Belgeler";
const HASH = "ab12".repeat(16);
const PACKAGE = "cd34".repeat(16);
const ZIP = `${HOME}\\Kehribar Lale\\faturalar-kasım.zip`;

const report = (changes = {}) => ({
  target: HOME,
  databaseVersion: "2026.12",
  databaseReleaseSequence: 4,
  databasePackageSha256: PACKAGE,
  signatureCount: 0,
  filesSeen: 12,
  filesScanned: 12,
  bytesScanned: 1_000,
  engines: [
    { id: "nazar-hash", programVersion: "0.1.0", signatureSources: [], signatureGeneration: null, signaturesBuiltAt: null, status: "ran" },
    {
      id: "clamav",
      programVersion: "1.5.5",
      signatureSources: [{ name: "zeynep.kaya.ndb", identity: `sha256:${HASH}` }],
      signatureGeneration: 3,
      signaturesBuiltAt: ENDED - 86_400,
      status: "ran",
    },
  ],
  coverageCounts: { examined: 11, structureVerified: 0, coverageUnverified: 0, partiallyExamined: 1, notExamined: 0 },
  overallCoverage: "incomplete",
  findings: [],
  coverageIssues: [{ path: ZIP, source: "nazar", code: "encrypted_content" }],
  actions: [],
  actionPolicy: "report_only",
  reportTruncated: false,
  ...changes,
});
const finding = (path, ruleName = "Win.Test.Sample-1") => ({ path, sha256: HASH, engineId: "clamav", ruleName });
const scan = (changes = {}, reportChanges = {}) => ({
  state: "completed",
  result: {
    state: "completed",
    selectedPath: HOME,
    report: report(reportChanges),
    errorCode: null,
    databaseTrustMode: "stable",
    developmentFixture: false,
  },
  endedAt: ENDED,
  harmlessTest: false,
  programVersion: "0.0.9",
  selectedPath: HOME,
  technicalError: null,
  ...changes,
});
const write = (input, { withNames = false, language = "tr" } = {}) =>
  reportText(input, { appVersion: "0.1.0", language, platform: "Windows", t: words(language), withNames });
const ended = (state, changes = {}) => scan({ state, result: null, ...changes });

test("the Turkish report without names", () => {
  assert.equal(
    write(scan()),
    `Nazar tarama raporu
Tarama zamanı: 31 Aralık 2026 10:24
Taramayı yapan: Nazar 0.0.9
Raporu yazan: Nazar 0.1.0 · Windows

Taranan yer, dosya adları, yolları ve özetleri (SHA-256) bu rapordan çıkarıldı. Aynı dosya hep aynı numarayı taşır.

Sonuç: Bulgu yok; ancak inceleme eksik
12 dosyadan 11 tanesi tam incelendi, 1 dosyaya tam bakılamadı.

Kapsam: neye bakılabildi
  Tam incelendi: 11
  Arşivin yapısı denetlendi: 0
  İçeriği doğrulanamadı: 0
  Kısmen incelendi: 1
  İncelenemedi: 0

Tam incelenemeyen dosyalar
  Dosya 1 (.zip)
    - Parolalı içerik; parola olmadan içine bakılamaz
    Ne yapabilirsiniz: Arşivi parolasıyla açın ve çıkan klasörü, içindekileri çalıştırmadan tarayın.

Bulgu: ne bulundu
  İncelenen içerik, bilinen bir tehdit kaydıyla eşleşmedi. Bu sonuç dosyaların güvenli olduğunu garanti etmez; yeni, değiştirilmiş veya kayıtlarda bulunmayan tehditler tespit edilmeyebilir.

Eylem: ne yapıldı
  Hiçbir şey yapılmadı: hiçbir dosya değiştirilmedi, silinmedi veya karantinaya alınmadı. Nazar yalnız bildirir.

Ne inceledi: motorlar ve sürümleri
  Nazar hash motoru: Çalıştı · sürüm 0.1.0 · Karşılaştıracak kayıt yoktu
  ClamAV motoru: Çalıştı · sürüm 1.5.5 · İmzaların tarihi: 30 Aralık 2026
`,
  );
});

test("limits and files in the cloud are told in the report", () => {
  const notes = [{ code: "time_limit", count: 1 }, { code: "cloud_only_files", count: 74 }];
  const counts = { examined: 11, structureVerified: 0, coverageUnverified: 0, partiallyExamined: 0, notExamined: 1 };
  const text = write(scan({}, { scanNotes: notes, coverageCounts: counts, coverageIssues: [] }));
  assert.ok(
    text.includes(
      "\nSüre doldu: 12 dosyadan 11 tanesi tam incelendi, 1 dosyaya süre yetmedi.\n" +
        "Kalanlar için daha küçük bir klasör seçip yeniden tarayabilirsiniz.\n" +
        "74 dosya yalnız bulutta duruyor; indirilmesin diye bakılmadı.\n\n",
    ),
    text,
  );
});

const quickScan = () => {
  const counts = { examined: 2, structureVerified: 0, coverageUnverified: 0, partiallyExamined: 0, notExamined: 1 };
  const place = (name, changes) => ({
    place: name, counts, notReached: 0, tooLarge: 0, otherKind: 0, cloudOnly: 0, complete: true, ...changes,
  });
  const made = scan({ scope: "quick", selectedPath: null }, {
    target: "",
    scope: "quick",
    places: [place("downloads", { otherKind: 340, notReached: 1 }), place("startup", { complete: false })],
    coverageCounts: counts,
    scanNotes: [{ code: "time_limit", count: 1 }, { code: "other_kind", count: 340 }],
    coverageIssues: [
      { path: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Kehribar", source: "nazar", code: "startup_entry_without_file" },
    ],
  });
  made.result.selectedPath = null;
  return made;
};

test("the report of a quick scan says so, with its places and what it never looks at", () => {
  for (const withNames of [false, true]) {
    const text = write(quickScan(), { withNames });
    assert.ok(text.includes("Sonuç: Hızlı taramada eşleşme bulunmadı; ancak inceleme eksik\nTaranan yer: Hızlı tarama\n"));
    assert.ok(
      text.includes(`
Bakılan yerler
  İndirilenler: 343 dosya görüldü, 2 dosya incelendi
    Bakılmayan veya eksik kalan: 340 türü nedeniyle, 1 süre yetmedi
  Kendiliğinden başlayanlar: 3+ dosya görüldü, 2 dosya incelendi
    Bakılmayan veya eksik kalan: 1 tam incelenemedi, listenin tamamı görülemedi
  Hızlı tarama şunlara hiç bakmaz: hizmetler, zamanlanmış görevler, bellek ve programların yüklediği kitaplıklar.
`),
      text,
    );
    // The name of a startup entry is a name, too.
    assert.equal(text.includes("Kehribar"), withNames);
    assert.equal(text.includes("Taranan yer, dosya adları"), false);
  }
  const english = write(quickScan(), { language: "en" });
  assert.ok(english.includes("Scanned location: Quick scan\n") && english.includes("Places looked at\n"));
  // One place has no such part.
  assert.ok(!write(scan()).includes("Bakılan yerler"));
  const cancelled = write(ended("cancelled_by_user", { scope: "quick", selectedPath: null }));
  assert.ok(cancelled.includes("Taranan yer: Hızlı tarama"));
  assert.ok(cancelled.includes("Hızlı tarama bitmeden durduruldu") && !cancelled.includes("seçilen yer"));
  const entry = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Mercan";
  const told = quickScan();
  told.result.report.places[1].withoutEffect = 1;
  told.result.report.entriesWithoutEffect = [entry];
  for (const withNames of [false, true]) {
    const text = write(told, { withNames });
    assert.ok(text.includes("1 kayıt var olmayan bir dosyayı gösteriyor veya boş"));
    assert.ok(text.includes("\nHiçbir şey başlatmayan kayıtlar\n"));
    assert.equal(text.includes("Mercan"), withNames);
  }
});

test("without names no part of a path, no user name and no hash is left in any field", () => {
  const paths = [ZIP, `${HOME}\\notlar.zeynep`, `/home/zeynep/mercan/rapor.PDF`, "\\\\sunucu7\\paylaşım\\x9q.docx"];
  const secrets = [
    "zeynep", "kaya", "Users", "Belgeler", "Kehribar", "Lale", "faturalar", "kasım", "notlar",
    "mercan", "sunucu7", "paylaşım", "x9q", "C:\\", "\\", "/home", HASH, HASH.slice(0, 12), PACKAGE,
  ];
  const codes = Object.keys(coverageIssueKeys);
  const full = scan({ technicalError: `cannot open ${ZIP}` }, {
    findings: paths.map((path) => finding(path)),
    coverageIssues: codes.map((code, index) => ({ path: paths[index % paths.length], source: "clamav", code })),
  });
  const failed = ended("failed", { technicalError: `cannot open ${ZIP} ${HASH}` });
  const rejected = ended("agent_rejected", {
    result: { ...full.result, state: "agent_rejected", report: null, errorCode: "invalid_path" },
  });
  for (const language of ["tr", "en"]) {
    for (const input of [full, failed, rejected, ended("interrupted"), ended("cancelled_by_user")]) {
      const text = write(input, { language });
      for (const secret of secrets) {
        assert.ok(
          !text.toLocaleLowerCase("tr").includes(secret.toLocaleLowerCase("tr")),
          `${language} ${input.state}: ${secret}`,
        );
      }
    }
    assert.match(write(full, { language }), /Win\.Test\.Sample-1/);
  }
});

test("the same file keeps its number and a kind of file is named only from the known list", () => {
  const second = `${HOME}\\program.EXE`;
  const text = write(
    scan({}, {
      findings: [finding(second), finding(ZIP), finding(ZIP, "Other.Rule")],
      coverageIssues: [
        { path: ZIP, source: "nazar", code: "encrypted_content" },
        { path: ZIP, source: "clamav", code: "encrypted_content" },
        { path: second, source: "nazar", code: "additional_streams" },
        { path: `${HOME}\\notes.alice`, source: "nazar", code: "engine_error" },
        { path: `${HOME}\\.zip\\liste`, source: "nazar", code: "engine_error" },
      ],
    }),
  );
  const names = text.split("\n").filter((line) => /^ {2}Dosya \d/.test(line));
  assert.deepEqual(names, [
    "  Dosya 1 (.zip)",
    "  Dosya 2 (.exe)",
    "  Dosya 3",
    "  Dosya 4",
    "  Dosya 2 (.exe)",
    "  Dosya 1 (.zip)",
    "  Dosya 1 (.zip)",
  ]);
  assert.equal(text.match(/Parolalı içerik/g).length, 1);
});

test("with names the place, the paths, the hashes and the raw error are there", () => {
  const text = write(scan({}, { findings: [finding(ZIP)] }), { withNames: true });
  assert.ok(text.includes(`Taranan yer: ${HOME}\n`));
  assert.ok(text.includes(`\n  ${ZIP}\n`));
  assert.ok(text.includes(`SHA-256: ${HASH}\n`));
  assert.ok(!text.includes("çıkarıldı"));
  assert.ok(write(ended("failed", { technicalError: `x ${ZIP}` }), { withNames: true }).includes(ZIP));
});

test("a name can neither add a line nor turn one round, in any field", () => {
  const evil = "a\r\n\u0085\u2028\u2029Sonuç: Bulgu yok; bilinen bir inceleme eksiği de yok\t\0\u001b[2J\u202egpj.exe\u2066\u200f\u061c\u200b\ufeff\u00ad\ud800";
  const input = scan(
    { selectedPath: evil, technicalError: evil },
    {
      target: evil,
      findings: [{ path: evil, sha256: evil, engineId: "clamav", ruleName: evil }],
      coverageIssues: [{ path: evil, source: "nazar", code: "engine_error" }],
      engines: report().engines.map((engine) => ({ ...engine, programVersion: evil })),
    },
  );
  const calm = scan({ selectedPath: "a", technicalError: "a" }, {
    target: "a",
    findings: [{ path: "a", sha256: "a", engineId: "clamav", ruleName: "a" }],
    coverageIssues: [{ path: "a", source: "nazar", code: "engine_error" }],
    engines: report().engines.map((engine) => ({ ...engine, programVersion: "a" })),
  });
  for (const withNames of [true, false]) {
    for (const [one, other] of [
      [input, calm],
      [ended("failed", { selectedPath: evil, technicalError: evil }), ended("failed", { selectedPath: "a", technicalError: "a" })],
    ]) {
      const text = write(one, { withNames });
      assert.doesNotMatch(text.replaceAll("\n", ""), /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u);
      assert.equal(text.split("\n").length, write(other, { withNames }).split("\n").length);
      assert.equal(text.split("\n").filter((line) => line.startsWith("Sonuç:")).length, 1);
    }
  }
  assert.equal(visibleText("a\u202eb\n"), "a[U+202E]b[U+000A]");
  assert.equal(visibleText("İğneli ışık 文件 é.zip"), "İğneli ışık 文件 é.zip");
});

test("a name with the signs of our own texts stays as it is", () => {
  const odd = `${HOME}\\{count} $& $1 {number}.zip`;
  const text = write(
    scan({}, { coverageIssues: [{ path: odd, source: "nazar", code: "zip64_entry" }] }),
    { withNames: true },
  );
  assert.ok(text.includes(`\n  ${odd}\n`));
});

test("an end without a report is told in its own words and gives no numbers", () => {
  for (const language of ["tr", "en"]) {
    const t = words(language);
    const keys = {
      cancelled_by_user: "scanCancelled",
      timed_out: "scanTimedOut",
      agent_rejected: "scanRejected",
      failed: "scanFailed",
      interrupted: "scanInterrupted",
    };
    for (const [state, key] of Object.entries(keys)) {
      const text = write(ended(state), { language });
      assert.ok(text.includes(`: ${t(key)}\n`), state);
      assert.ok(!text.includes(t("coverageHeading")) && !text.includes(t("findingsHeading")), state);
    }
    // A report that comes with another end is not used.
    assert.ok(!write(scan({ state: "timed_out" }), { language }).includes(t("coverageHeading")));
    assert.ok(write(scan({ result: null }), { language }).includes(t("recordUnreadable")));
  }
});

test("the version that made the scan is named only when known, and cannot add a line", () => {
  for (const programVersion of [null, undefined]) {
    assert.ok(!write(scan({ programVersion })).includes("Taramayı yapan"));
  }
  const text = write(scan({ programVersion: "1\nSonuç: iyi" }));
  assert.ok(text.includes("Taramayı yapan: Nazar 1[U+000A]Sonuç: iyi\n"));
});

test("the table never stands alone when the content engine did not do its part", () => {
  const withStatus = (status) =>
    scan({}, {
      engines: report()
        .engines.filter(({ id }) => status !== null || id !== "clamav")
        .map((engine) => (engine.id === "clamav" ? { ...engine, status } : engine)),
    });
  for (const language of ["tr", "en"]) {
    const t = words(language);
    const say = (status) => write(withStatus(status), { language });
    assert.ok(!say("ran").includes(t("coverageEngineNotConfigured")));
    for (const status of ["not_configured", null]) {
      assert.ok(say(status).includes(`\n  ${t("coverageEngineNotConfigured")}\n`), status);
    }
    for (const [status, key] of [
      ["failed", "engineStatusFailed"],
      ["timed_out", "engineStatusTimedOut"],
      ["unavailable", "engineStatusUnavailable"],
    ]) {
      const line = t("coverageEngineProblem", { engine: t("engineClamav"), status: t(key) });
      assert.ok(say(status).includes(`\n  ${line}\n`), status);
      assert.ok(!say("ran").includes(line));
    }
  }
});

test("a report with a match warns not to open it and gives no advice to extract it", () => {
  for (const language of ["tr", "en"]) {
    const t = words(language);
    const say = (changes, more = {}) => write(scan(more, changes), { language });
    const matched = say({ findings: [finding(ZIP)] });
    assert.ok(matched.includes(`${t("findingsHeading")}\n  ${t("verdictFinding")}\n`));
    assert.ok(!matched.includes(t("advicePassword")));
    assert.ok(say({}).includes(t("advicePassword")));
    assert.ok(!say({}).includes(t("verdictFinding")));
    assert.ok(!say({ findings: [finding(ZIP)] }, { harmlessTest: true }).includes(t("verdictFinding")));
  }
});

test("the reason of a refusal stands in the report", () => {
  const result = { ...scan().result, state: "agent_rejected", report: null, errorCode: "agent_busy" };
  const text = write(ended("agent_rejected", { result }));
  assert.ok(text.includes("hakkında bir şey söylenemez. Tarama hizmeti başka bir işlemle meşgul.\n"));
  assert.doesNotMatch(text, /sınır/);
});

test("the harmless test, a shortened report and old signatures are said", () => {
  const t = words("en");
  const say = (input) => write(input, { language: "en" });
  assert.ok(say(scan({ harmlessTest: true })).includes(t("developmentResultBoundary")));
  assert.ok(!say(scan()).includes(t("developmentResultBoundary")));
  assert.ok(say(scan({}, { reportTruncated: true })).includes(t("reportTruncated")));
  const engines = report().engines.map((engine) =>
    engine.id === "clamav" ? { ...engine, signaturesBuiltAt: ENDED - 12 * 86_400 } : engine,
  );
  assert.match(say(scan({}, { engines })), /signatures used in this scan were old: 12 days/i);
});

test("the English report has no Turkish words, and the offered name tells no place", () => {
  assert.doesNotMatch(write(scan(), { language: "en" }), /[çğıöşüÇĞİÖŞÜ]/);
  assert.equal(reportFileName(ENDED, words("tr")), "nazar-rapor-2026-12-31-1024.txt");
  assert.equal(reportFileName(null, words("en")), "nazar-report.txt");
});
