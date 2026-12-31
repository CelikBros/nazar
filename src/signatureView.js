/**
 * What the screens say about signature updates: age, state, attempts and buttons. Nothing here
 * asks the program or reads a clock; `now` is handed in, in seconds since 1970.
 * Ekranların imza güncellemeleri hakkında söyledikleri. Burada hiçbir şey programa sorulmaz ve
 * saat okunmaz; `now` dışarıdan, 1970'ten beri geçen saniye olarak gelir.
 */

const HOUR = 60 * 60;
const DAY = 24 * HOUR;

/**
 * The version of the consent text in i18n.ts. It is raised together with CONSENT_TEXT_VERSION in
 * src-tauri/src/signature_updates.rs whenever the text changes in meaning.
 * i18n.ts içindeki onay metninin sürümü; metnin anlamı değişince iki yerde birlikte artırılır.
 */
export const CONSENT_TEXT_VERSION = 1;

export const updatesKeys = {
  available: "sigUpdatesAvailable",
  checking: "sigUpdatesChecking",
  engine_not_configured: "sigUpdatesEngineNotConfigured",
  engine_unavailable: "sigUpdatesEngineUnavailable",
  developer_folder: "sigUpdatesDeveloperFolder",
  updater_missing: "sigUpdatesUpdaterMissing",
  store_unavailable: "sigUpdatesStoreUnavailable",
};

export const activityKeys = {
  idle: "sigStepIdle",
  checking: "sigStepChecking",
  downloading: "sigStepDownloading",
  waiting_for_scan: "sigStepWaitingForScan",
  verifying: "sigStepVerifying",
  activating: "sigStepActivating",
  going_back: "sigStepGoingBack",
};

export const outcomeKeys = {
  updated: "sigOutcomeUpdated",
  updated_not_newest: "sigOutcomeUpdatedNotNewest",
  already_current: "sigOutcomeAlreadyCurrent",
  waiting: "sigOutcomeWaiting",
  failed: "sigOutcomeFailed",
};

export const failureKeys = {
  offline: "sigFailureOffline",
  connection_failed: "sigFailureConnectionFailed",
  server_refused: "sigFailureServerRefused",
  server_error: "sigFailureServerError",
  patch_unavailable: "sigFailurePatchUnavailable",
  damaged_data: "sigFailureDamagedData",
  lower_version: "sigFailureLowerVersion",
  refused_generation: "sigFailureRefusedGeneration",
  not_enough_space: "sigFailureNotEnoughSpace",
  cancelled: "sigFailureCancelled",
  timed_out: "sigFailureTimedOut",
  updater_not_trusted: "sigFailureUpdaterNotTrusted",
  scanner_failed: "sigFailureScannerFailed",
  busy: "sigFailureBusy",
  store_failed: "sigFailureStoreFailed",
  unknown: "sigFailureUnknown",
};

export const clockKeys = {
  before_build_date: "sigClockBeforeBuildDate",
  ran_backwards: "sigClockRanBackwards",
};

export const noticeKeys = {
  fell_back: "sigNoticeFellBack",
  state_lost: "sigNoticeStateLost",
  state_not_saved: "sigNoticeStateNotSaved",
  leftovers_remain: "sigNoticeLeftoversRemain",
};

export const wentBackKeys = {
  previous: "sigWentBackPrevious",
  none_left: "sigWentBackNoneLeft",
  kept: "sigWentBackKept",
  failed: "sigWentBackFailed",
};

export const answerKeys = {
  started: "sigAnswerStarted",
  already_running: "sigAnswerAlreadyRunning",
  not_agreed: "sigAnswerNotAgreed",
  checked_recently: "sigCheckedRecently",
  must_wait: "sigMustWait",
  updates_unavailable: "sigAnswerUpdatesUnavailable",
  agent_busy: "sigAnswerAgentBusy",
};

export const errorKeys = {
  not_available: "sigNotAvailable",
  settings_unavailable: "sigErrorSettingsUnavailable",
  settings_not_saved: "sigErrorSettingsNotSaved",
  consent_text_outdated: "sigConsentMismatch",
  agent_unavailable: "sigErrorAgentUnavailable",
};

/** The same code means something else after another action. */
const actionErrorKeys = {
  consent: { settings_not_saved: "sigErrorConsentNotSaved" },
  withdraw: {
    settings_not_saved: "sigErrorWithdrawalNotSaved",
    agent_unavailable: "sigErrorWithdrawalNotConfirmed",
  },
  automatic_off: { settings_not_saved: "sigErrorAutomaticOffNotSaved" },
  check: { agent_unavailable: "sigErrorCheckNotConfirmed" },
  cancel: { agent_unavailable: "sigErrorCancelNotConfirmed" },
};

export function actionErrorKey(action, error) {
  return actionErrorKeys[action]?.[error] ?? errorKeys[error] ?? "sigErrorUnknown";
}

/** Up to 3 days `fresh`, up to 7 days `aging`, then `old`. `null`: no age can be told. */
export function signatureAge(builtAt, now) {
  if (builtAt === null || builtAt > now) return null;
  const seconds = now - builtAt;
  return {
    days: Math.floor(seconds / DAY),
    level: seconds <= 3 * DAY ? "fresh" : seconds <= 7 * DAY ? "aging" : "old",
  };
}

/** `engineBuiltAt`: what the engine itself says, for signatures that are not from the store. */
export function signatureFacts(signatures, engineBuiltAt, now) {
  const databases = signatures?.databases ?? [];
  const builtAt = databases.length
    ? Math.max(...databases.map((database) => database.builtAt))
    : (engineBuiltAt ?? null);
  const clock =
    signatures?.clockProblem ?? (builtAt !== null && builtAt > now ? "before_build_date" : null);
  return { builtAt, clock, age: clock ? null : signatureAge(builtAt, now) };
}

function within(time, length, now) {
  return time !== null && time <= now && now - time < length;
}

/** A proof of the last day that nothing newer existed, and that still speaks of these signatures. */
export function provedCurrent(signatures, now) {
  const { lastProvenCheck, lastFailure, clockProblem, notices } = signatures;
  const leftSince =
    notices.includes("fell_back") ||
    (lastFailure?.code === "refused_generation" && lastFailure.at >= (lastProvenCheck ?? 0));
  return !clockProblem && !leftSince && within(lastProvenCheck, DAY, now);
}

/**
 * Why "update now" would be refused, as the desktop decides it (manual_check_refusal in
 * signature_updates.rs). The program decides again; this only spares the person a dead click.
 */
export function updateBlock(signatures, now) {
  if (signatures.updates !== "available") return { key: updatesKeys[signatures.updates] };
  if (signatures.activity !== "idle") return { key: activityKeys[signatures.activity] };
  if (signatures.waitUntil !== null && signatures.waitUntil > now) {
    return { key: "sigMustWait", time: signatures.waitUntil };
  }
  if (within(signatures.lastProvenCheck, HOUR, now)) {
    return { key: "sigCheckedRecently", time: signatures.lastProvenCheck + HOUR };
  }
  return null;
}

/** Consent is asked for only where it would have an effect and only to the text shown here. */
export function consentOffer(status) {
  if (status?.signatures?.updates !== "available" || status.consent === "given") return "none";
  return status.consentTextVersion === CONSENT_TEXT_VERSION ? "offer" : "mismatch";
}

/** The last attempt that still matters; what a later proof or update has settled does not. */
export function lastAttempt(signatures) {
  const { lastResult, lastFailure, lastProvenCheck, lastSuccess, wentBack } = signatures;
  if (lastResult && lastResult.at >= (lastFailure?.at ?? 0)) {
    return lastResult.outcome === "failed"
      ? { failure: lastResult.failure ?? "unknown", at: lastResult.at }
      : { outcome: lastResult.outcome, at: lastResult.at };
  }
  if (!lastFailure || lastFailure.at < Math.max(lastProvenCheck ?? 0, lastSuccess ?? 0)) return null;
  // The way back is told in its own words.
  if (lastFailure.code === "refused_generation" && wentBack) return null;
  return { failure: lastFailure.code, at: lastFailure.at };
}

/** The sentences about a failed or cancelled attempt: what happened, then what comes next. */
export function attemptMessages(status, now) {
  const attempt = lastAttempt(status.signatures);
  if (!attempt?.failure) return [];
  const messages = [{ key: failureKeys[attempt.failure] ?? failureKeys.unknown }];
  const block = updateBlock(status.signatures, now);
  if (status.consent !== "given") return messages;
  if (block?.time) messages.push(block);
  else if (!block) {
    messages.push({
      key: status.automaticChecks && attempt.failure !== "cancelled" ? "sigRetryAuto" : "sigRetryManual",
    });
  }
  return messages;
}

function withoutSignatures(status, error, now) {
  const title = { key: "sigHomeNoneTitle" };
  const signatures = status?.signatures;
  if (!signatures) {
    const key = error
      ? actionErrorKey("status", error)
      : status
        ? "sigErrorAgentUnavailable"
        : "sigStateLoading";
    return { kind: "no_signatures", tone: "warning", title, text: [{ key }], action: "open_updates" };
  }
  if (signatures.activity !== "idle") {
    return {
      kind: "no_signatures_updating",
      tone: "neutral",
      title: { key: "sigHomePreparingTitle" },
      text: [{ key: activityKeys[signatures.activity] }, { key: "sigOpensByItself" }],
      action: "open_updates",
    };
  }
  const lost = signatures.wentBack?.outcome === "none_left" ? [{ key: "sigWentBackNoneLeft" }] : [];
  const offer = consentOffer(status);
  if (offer !== "none") {
    return {
      kind: "no_signatures",
      tone: "warning",
      title: { key: "sigHomeNeededTitle" },
      text:
        offer === "mismatch"
          ? [{ key: "sigConsentMismatch" }]
          : [
              ...lost,
              { key: "sigWhat" },
              { key: status.consent === "outdated" ? "sigConsentOutdated" : "sigNothingWithoutConsent" },
            ],
      action: offer === "mismatch" ? "open_updates" : "consent",
    };
  }
  const block = updateBlock(signatures, now);
  const attempt = attemptMessages(status, now);
  return {
    kind: "no_signatures",
    tone: "warning",
    title,
    text: [
      ...lost,
      ...(attempt.length ? attempt : [block ?? { key: "sigMayDownload" }]),
    ],
    action: block ? "open_updates" : "update",
  };
}

/**
 * What home says instead of "you can scan", or `null`. In this order: a finding, an examination
 * with gaps or without a result, missing consent, a wrong clock, old signatures.
 */
export function homeNotice({ engineState, engineBuiltAt, lastScan, scanReady, status, error, now }) {
  if (engineState === "no_signatures") return withoutSignatures(status, error, now);
  if (!scanReady) return null;
  if (lastScan === "finding") return { kind: "finding", tone: "error", title: null, text: [{ key: "verdictFinding" }], action: "open_scan" };
  if (lastScan === "incomplete" || lastScan === "no_result") {
    return {
      kind: lastScan,
      tone: "warning",
      title: null,
      text: [{ key: lastScan === "incomplete" ? "homeScanIncomplete" : "scanOperationFailed" }],
      action: "open_scan",
    };
  }
  const { clock, age } = signatureFacts(status?.signatures, engineBuiltAt, now);
  const old = age?.level === "old";
  const running = status?.signatures && status.signatures.activity !== "idle";
  const offer = consentOffer(status);
  if (offer !== "none" && !running) {
    const state = clock ? [{ key: clockKeys[clock] }] : age ? [{ key: "sigAgeSentence", days: age.days }] : [];
    return {
      kind: "not_kept_current",
      tone: old || clock || offer === "mismatch" ? "warning" : "neutral",
      title: { key: "sigHomeNotKeptTitle" },
      text: [
        ...state,
        ...(offer === "mismatch"
          ? [{ key: "sigConsentMismatch" }]
          : [
              { key: status.consent === "outdated" ? "sigConsentOutdated" : "sigNothingWithoutConsent" },
              { key: "sigScanStillPossible" },
            ]),
      ],
      action: offer === "mismatch" ? "open_updates" : "consent",
    };
  }
  if (clock) {
    return {
      kind: "clock",
      tone: "warning",
      title: { key: "sigHomeClockTitle" },
      text: [{ key: clockKeys[clock] }, { key: "sigScanStillPossible" }],
      action: "open_scan",
    };
  }
  if (!old) return null;
  const home = { kind: "old", tone: "warning", title: { key: "sigHomeOldTitle", days: age.days } };
  const signatures = status?.signatures;
  const missed = { key: "sigOldRisk" };
  if (!signatures) return { ...home, text: [missed, { key: "sigErrorAgentUnavailable" }], action: "open_updates" };
  if (running) return { ...home, text: [{ key: activityKeys[signatures.activity] }, { key: "sigScanStillPossible" }], action: "open_updates" };
  if (provedCurrent(signatures, now)) {
    return { ...home, text: [missed, { key: "sigOldButNewest" }], action: "open_scan" };
  }
  const attempt = attemptMessages(status, now);
  const block = updateBlock(signatures, now);
  return {
    ...home,
    text: [missed, ...(attempt.length ? attempt : [block ?? { key: "sigUpdateAdvice" }])],
    action: block ? "open_scan" : "update",
  };
}

/** The one sentence on top of the place for signatures. `error`: the answer of the last look. */
export function signatureState({ status, error, engineState, engineBuiltAt, now }) {
  if (error) return { tone: error === "not_available" ? "neutral" : "warning", text: { key: actionErrorKey("status", error) } };
  if (!status) return { tone: "neutral", text: { key: "sigStateLoading" } };
  const { signatures } = status;
  if (!signatures) return { tone: "warning", text: { key: "sigErrorAgentUnavailable" } };
  const { clock, age } = signatureFacts(signatures, engineBuiltAt, now);
  if (signatures.activity !== "idle") return { tone: "neutral", text: { key: activityKeys[signatures.activity] } };
  if (signatures.updates !== "available") {
    const quiet = ["checking", "developer_folder"].includes(signatures.updates);
    return { tone: quiet ? "neutral" : "warning", text: { key: updatesKeys[signatures.updates] } };
  }
  if (signatures.databases.length === 0 && engineState !== "ready") return { tone: "warning", text: { key: "sigStateNone" } };
  if (clock) return { tone: "warning", text: { key: clockKeys[clock] } };
  const days = age?.days;
  if (consentOffer(status) !== "none") {
    return { tone: age?.level === "old" ? "warning" : "neutral", text: { key: "sigStateNotKept", days } };
  }
  if (!age) return { tone: "neutral", text: { key: "sigStateNoDate" } };
  const newest = provedCurrent(signatures, now);
  if (age.level === "old") return { tone: "warning", text: { key: newest ? "sigStateOldNewest" : "sigStateOld", days } };
  return newest
    ? { tone: "ready", text: { key: "sigStateNewest", days } }
    : { tone: age.level === "fresh" ? "ready" : "neutral", text: { key: "sigAgeSentence", days } };
}

/** The line on home and on the scan page. */
export function signatureLine({ status, error, engineState, engineBuiltAt, now }) {
  const signatures = status?.signatures ?? null;
  const { builtAt, clock, age } = signatureFacts(signatures, engineBuiltAt, now);
  const dated = builtAt === null ? null : { key: "sigDated", date: builtAt };
  if (signatures && signatures.activity !== "idle") {
    return { tone: "neutral", value: { key: "sigLineUpdating" }, detail: { key: activityKeys[signatures.activity] } };
  }
  if (engineState === "no_signatures") return { tone: "warning", value: { key: "sigLineNone" }, detail: { key: "sigStateNone" } };
  if (clock) return { tone: "warning", value: { key: "sigLineAgeUnknown" }, detail: { key: "sigHomeClockTitle" } };
  if (age) {
    const failed = signatures && lastAttempt(signatures)?.failure;
    return {
      tone: age.level === "old" ? "warning" : age.level === "fresh" ? "ready" : "neutral",
      value: { key: "sigAge", days: age.days },
      detail: dated,
      failed: Boolean(failed) && failed !== "cancelled",
    };
  }
  if (error) return { tone: "neutral", value: { key: "unknownValue" }, detail: { key: actionErrorKey("status", error) } };
  if (!status) return { tone: "neutral", value: { key: "componentChecking" }, detail: null };
  if (!signatures) return { tone: "neutral", value: { key: "unknownValue" }, detail: { key: "sigErrorAgentUnavailable" } };
  return { tone: "neutral", value: { key: "sigLineAgeUnknown" }, detail: { key: updatesKeys[signatures.updates] } };
}

/** What a report says about the age of its signatures at the time of the scan. */
export function reportSignatures(builtAt, scannedAt) {
  if (builtAt === null) return null;
  if (scannedAt === null) return { warning: null };
  if (builtAt > scannedAt) return { warning: { key: "sigReportClock" } };
  const age = signatureAge(builtAt, scannedAt);
  return { warning: age.level === "old" ? { key: "sigReportOld", days: age.days } : null };
}

/** Milliseconds until the next look: often only while something is going on. */
export function nextLook(status) {
  const signatures = status?.signatures;
  const busy = signatures && (signatures.activity !== "idle" || signatures.updates === "checking");
  return busy ? 1_500 : 30_000;
}

/** Keeps late answers from replacing newer ones; `discard` drops everything asked so far. */
export function answerOrder() {
  let asked = 0;
  let taken = 0;
  return {
    ask: () => ++asked,
    take(number) {
      if (number <= taken) return false;
      taken = number;
      return true;
    },
    discard() {
      taken = asked;
    },
  };
}
