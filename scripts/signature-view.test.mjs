import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import * as view from "../src/signatureView.js";

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
const HOUR = 3_600;
const DAY = 24 * HOUR;
const NOW = 1_800_000_000;

const health = (changes = {}) => ({
  updates: "available",
  activity: "idle",
  generation: 1,
  databases: [
    { name: "main", version: 63, builtAt: NOW - 400 * DAY },
    { name: "daily", version: 28_226, builtAt: NOW - DAY },
  ],
  lastProvenCheck: null,
  lastSuccess: null,
  lastFailure: null,
  waitUntil: null,
  clockProblem: null,
  notices: [],
  lastResult: null,
  wentBack: null,
  ...changes,
});
const built = (age) => [{ name: "daily", version: 1, builtAt: NOW - age }];
const status = (changes = {}, signatures = {}) => ({
  consent: "given",
  consentTextVersion: view.CONSENT_TEXT_VERSION,
  automaticChecks: true,
  signatures: health(signatures),
  ...changes,
});
const home = (changes = {}) =>
  view.homeNotice({
    engineState: "ready",
    engineBuiltAt: null,
    lastScan: null,
    scanReady: true,
    status: status(),
    error: null,
    now: NOW,
    ...changes,
  });
const place = (changes = {}) =>
  view.signatureState({
    status: status(),
    error: null,
    engineState: "ready",
    engineBuiltAt: null,
    now: NOW,
    ...changes,
  });
const keys = (messages) => messages.map((message) => message.key);

test("the age changes its level after exactly 3 and 7 days and comes from the newest build", () => {
  const level = (age) => view.signatureAge(NOW - age, NOW).level;
  assert.equal(level(0), "fresh");
  assert.equal(level(3 * DAY), "fresh");
  assert.equal(level(3 * DAY + 1), "aging");
  assert.equal(level(7 * DAY), "aging");
  assert.equal(level(7 * DAY + 1), "old");
  assert.equal(view.signatureAge(null, NOW), null);
  assert.equal(view.signatureFacts(health(), null, NOW).age.days, 1);
  assert.equal(view.signatureFacts(null, NOW - 5 * DAY, NOW).age.days, 5);
});

test("a wrong clock is stated instead of an age", () => {
  for (const clockProblem of ["before_build_date", "ran_backwards"]) {
    const signatures = health({ clockProblem, databases: built(30 * DAY) });
    assert.equal(view.signatureFacts(signatures, null, NOW).age, null);
    assert.equal(home({ status: status({}, signatures) }).kind, "clock");
    assert.equal(place({ status: status({}, signatures) }).text.key, view.clockKeys[clockProblem]);
  }
  assert.equal(view.signatureFacts(null, NOW + 1, NOW).clock, "before_build_date");
});

test("home: finding, gaps, consent, clock and age come in this order", () => {
  const bad = status(
    { consent: "not_given" },
    { databases: built(30 * DAY), clockProblem: "ran_backwards" },
  );
  assert.equal(home({ status: bad, lastScan: "finding" }).kind, "finding");
  assert.equal(home({ status: bad, lastScan: "incomplete" }).kind, "incomplete");
  assert.equal(home({ status: bad, lastScan: "no_result" }).kind, "no_result");
  assert.equal(home({ status: bad }).kind, "not_kept_current");
  assert.equal(home({ status: { ...bad, consent: "given" } }).kind, "clock");
  const old = status({}, { databases: built(12 * DAY) });
  assert.deepEqual([home({ status: old }).kind, home({ status: old }).tone], ["old", "warning"]);
  assert.equal(home({ status: status({}, { databases: built(5 * DAY) }) }), null);
  assert.equal(home({ status: null }), null);
  assert.equal(home({ scanReady: false, status: bad }), null);
});

test("old signatures: update them, unless a proof of today says that nothing newer exists", () => {
  const old = (changes) => home({ status: status({}, { databases: built(12 * DAY), ...changes }) });
  assert.equal(old({}).action, "update");
  assert.equal(old({}).title.days, 12);
  assert.ok(keys(old({}).text).includes("sigUpdateAdvice"));

  const proved = old({ lastProvenCheck: NOW - 2 * HOUR });
  assert.equal(proved.title.days, 12);
  assert.equal(proved.action, "open_scan");
  assert.deepEqual(keys(proved.text), ["sigOldRisk", "sigOldButNewest"]);
  assert.equal(old({ lastProvenCheck: NOW - 25 * HOUR }).action, "update");

  // The proof spoke of signatures that were given up afterwards.
  const left = {
    lastProvenCheck: NOW - 2 * HOUR,
    lastFailure: { code: "refused_generation", at: NOW - HOUR },
  };
  assert.equal(view.provedCurrent(health(left), NOW), false);
  assert.equal(view.provedCurrent(health({ ...left, lastFailure: null }), NOW), true);

  assert.equal(old({ waitUntil: NOW + HOUR }).action, "open_scan");
  assert.ok(keys(old({ waitUntil: NOW + HOUR }).text).includes("sigMustWait"));
  const missing = old({ updates: "updater_missing" });
  assert.equal(missing.action, "open_scan");
  assert.ok(keys(missing.text).includes("sigUpdatesUpdaterMissing"));
});

test("without signatures home leads to the consent, the update or the reason", () => {
  const none = (consent, changes = {}, more = {}) =>
    home({
      engineState: "no_signatures",
      scanReady: false,
      status: { ...status({ consent }, { databases: [], generation: null, ...changes }), ...more },
    });
  assert.equal(none("not_given").action, "consent");
  assert.ok(keys(none("outdated").text).includes("sigConsentOutdated"));
  assert.equal(none("not_given", {}, { consentTextVersion: 99 }).action, "open_updates");
  assert.equal(none("given").action, "update");
  assert.equal(none("given", { activity: "downloading" }).kind, "no_signatures_updating");
  assert.deepEqual(keys(none("not_given", { updates: "updater_missing" }).text), [
    "sigUpdatesUpdaterMissing",
  ]);
  const failed = none("given", { lastFailure: { code: "offline", at: NOW - 60 } });
  assert.deepEqual(keys(failed.text), ["sigFailureOffline", "sigRetryAuto"]);
  assert.equal(home({ engineState: "no_signatures", status: null }).text[0].key, "sigStateLoading");
});

test("consent is asked for only where it works and only to the text that is shown", () => {
  assert.equal(view.consentOffer(status({ consent: "not_given" })), "offer");
  assert.equal(view.consentOffer(status({ consent: "outdated" })), "offer");
  assert.equal(view.consentOffer(status()), "none");
  assert.equal(view.consentOffer(status({ consent: "not_given", consentTextVersion: 2 })), "mismatch");
  assert.equal(view.consentOffer(status({ consent: "not_given" }, { updates: "developer_folder" })), "none");
  assert.equal(view.consentOffer(null), "none");
  const rust = read("src-tauri/src/signature_updates.rs").match(/CONSENT_TEXT_VERSION: u32 = (\d+)/);
  assert.equal(view.CONSENT_TEXT_VERSION, Number(rust[1]));
});

test("the button is blocked for the reasons of the desktop and names the end of a wait", () => {
  const block = (changes) => view.updateBlock(health(changes), NOW);
  assert.equal(block({}), null);
  assert.deepEqual(block({ waitUntil: NOW + 60 }), { key: "sigMustWait", time: NOW + 60 });
  assert.equal(block({ waitUntil: NOW }), null);
  assert.deepEqual(block({ lastProvenCheck: NOW - 60 }), {
    key: "sigCheckedRecently",
    time: NOW - 60 + HOUR,
  });
  assert.equal(block({ lastProvenCheck: NOW - HOUR }), null);
  // The clock was set back.
  assert.equal(block({ lastProvenCheck: NOW + 60 }), null);
  assert.equal(block({ lastFailure: { code: "offline", at: NOW } }), null);
  assert.equal(block({ activity: "verifying" }).key, "sigStepVerifying");
});

test("only an attempt that nothing later has settled is told", () => {
  const failure = { code: "offline", at: NOW - HOUR };
  const attempt = (changes) => view.lastAttempt(health(changes));
  assert.equal(attempt({}), null);
  assert.equal(attempt({ lastFailure: failure }).failure, "offline");
  assert.equal(attempt({ lastFailure: failure, lastProvenCheck: NOW }), null);
  assert.equal(attempt({ lastFailure: failure, lastSuccess: NOW }), null);
  const cancelled = { run: 1, outcome: "failed", failure: "cancelled", at: NOW };
  assert.equal(attempt({ lastFailure: failure, lastResult: cancelled }).failure, "cancelled");
  assert.equal(
    attempt({ lastResult: { ...cancelled, outcome: "already_current", failure: null } }).outcome,
    "already_current",
  );
  // The way back has its own sentence.
  const refused = { code: "refused_generation", at: NOW };
  assert.equal(attempt({ lastFailure: refused, wentBack: { outcome: "previous", at: NOW } }), null);
  assert.deepEqual(
    keys(view.attemptMessages(status({ automaticChecks: false }, { lastFailure: failure }), NOW)),
    ["sigFailureOffline", "sigRetryManual"],
  );
});

test("the place says up to date only with a proof", () => {
  assert.equal(place().text.key, "sigAgeSentence");
  assert.equal(place({ status: status({}, { lastProvenCheck: NOW - 60 }) }).text.key, "sigStateNewest");
  assert.equal(place({ error: "not_available", status: null }).text.key, "sigNotAvailable");
  assert.equal(place({ status: status({ signatures: null }) }).text.key, "sigErrorAgentUnavailable");
  assert.equal(place({ status: status({ consent: "not_given" }) }).text.key, "sigStateNotKept");
});

test("the line keeps the age beside a failure and shows a running update", () => {
  const line = (changes) =>
    view.signatureLine({
      status: status({}, changes),
      error: null,
      engineState: "ready",
      engineBuiltAt: null,
      now: NOW,
    });
  assert.equal(line({}).tone, "ready");
  assert.equal(line({ databases: built(5 * DAY) }).tone, "neutral");
  assert.equal(line({ databases: built(8 * DAY) }).tone, "warning");
  assert.equal(line({ lastFailure: { code: "offline", at: NOW } }).failed, true);
  assert.equal(line({ activity: "verifying" }).detail.key, "sigStepVerifying");
});

test("a report warns only about signatures that were old at the scan", () => {
  assert.equal(view.reportSignatures(null, NOW), null);
  assert.equal(view.reportSignatures(NOW - 7 * DAY, NOW).warning, null);
  assert.deepEqual(view.reportSignatures(NOW - 12 * DAY, NOW).warning, {
    key: "sigReportOld",
    days: 12,
  });
  assert.equal(view.reportSignatures(NOW + 1, NOW).warning.key, "sigReportClock");
});

test("a late answer does not replace a newer one", () => {
  const order = view.answerOrder();
  const [first, second] = [order.ask(), order.ask()];
  assert.equal(order.take(second), true);
  assert.equal(order.take(first), false);
  const before = order.ask();
  order.discard();
  assert.equal(order.take(before), false);
  assert.equal(order.take(order.ask()), true);
});

test("looks are frequent only while something is going on", () => {
  const idle = view.nextLook(status());
  assert.ok(idle >= 20_000 && view.nextLook(null) === idle);
  assert.ok(view.nextLook(status({}, { activity: "downloading" })) <= 2_000);
  assert.ok(view.nextLook(status({}, { updates: "checking" })) <= 2_000);
});

test("every code of the program has its own words in both languages", () => {
  const rust = read("crates/nazar-protocol/src/lib.rs") + read("src-tauri/src/signature_updates.rs");
  const codes = (name) =>
    Array.from(
      rust.match(new RegExp(`pub enum ${name} \\{([\\s\\S]*?)\\n\\}`))[1].matchAll(/^ {4}(\w+),$/gm),
      ([, code]) => code.replace(/(?<!^)([A-Z])/g, "_$1").toLowerCase(),
    ).sort();
  const maps = {
    SignatureUpdates: view.updatesKeys,
    SignatureActivity: view.activityKeys,
    SignatureUpdateOutcome: view.outcomeKeys,
    SignatureFailureCode: view.failureKeys,
    SignatureClockProblem: view.clockKeys,
    SignatureStoreNotice: view.noticeKeys,
    SignatureWayBackOutcome: view.wentBackKeys,
    SignatureCheckAnswer: view.answerKeys,
    SignatureUpdateError: view.errorKeys,
  };
  const [turkish, english] = read("src/i18n.ts").split("\nconst en:");
  const used = new Set(read("src/signatureView.js").match(/"(?:sig|home)[A-Z]\w*"/g));
  for (const [name, map] of Object.entries(maps)) {
    assert.deepEqual(Object.keys(map).sort(), codes(name), name);
    assert.equal(new Set(Object.values(map)).size, Object.keys(map).length, name);
  }
  for (const key of used) {
    for (const texts of [turkish, english]) {
      assert.match(texts, new RegExp(`^ {2}${key.slice(1, -1)}:`, "m"), key);
    }
  }
  assert.equal(view.actionErrorKey("withdraw", "settings_not_saved"), "sigErrorWithdrawalNotSaved");
  assert.equal(view.actionErrorKey("check", "something else"), "sigErrorUnknown");
});
