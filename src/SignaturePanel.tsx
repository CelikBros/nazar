import { useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode, type Ref } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { Language, TranslationKey } from "./i18n";
import type { ContentEngineState } from "./scanReport";
import type { SignatureCheckResult, SignatureUpdateStatus } from "./signatureUpdates";
import {
  CONSENT_TEXT_VERSION,
  actionErrorKey,
  answerKeys,
  answerOrder,
  attemptMessages,
  consentOffer,
  errorKeys,
  lastAttempt,
  nextLook,
  noticeKeys,
  outcomeKeys,
  signatureFacts,
  signatureLine,
  signatureState,
  updateBlock,
  wentBackKeys,
  type SignatureAction,
  type SignatureError,
  type SignatureMessage,
  type SignatureTone,
} from "./signatureView.js";

type TranslateFn = (key: TranslationKey, variables?: Record<string, string | number>) => string;
type Feedback = SignatureMessage & { failed: boolean };

export type SignatureUpdatesHandle = {
  status: SignatureUpdateStatus | null;
  error: SignatureError | null;
  /** What the last action came to, where the state itself does not show it. */
  feedback: Feedback | null;
  /** The action the program has not answered yet. */
  pending: SignatureAction | null;
  /** `true` when the consent counts now. */
  agree(): Promise<boolean>;
  withdraw(): Promise<void>;
  setAutomatic(enabled: boolean): Promise<void>;
  /** `true` when an update is running now. */
  checkNow(): Promise<boolean>;
  cancel(): Promise<void>;
  clearFeedback(): void;
};

function errorCode(error: unknown): SignatureError {
  return typeof error === "string" && error in errorKeys
    ? (error as SignatureError)
    : "unknown";
}

/**
 * `onChanged` is called when an update has ended or other signatures are in use, `onSettled` when
 * the screen shows what an action came to.
 */
export function useSignatureUpdates(
  onChanged: () => void,
  onSettled: () => void,
): SignatureUpdatesHandle {
  const [status, setStatus] = useState<SignatureUpdateStatus | null>(null);
  const [error, setError] = useState<SignatureError | null>(null);
  const [feedback, setFeedback] = useState<Feedback | null>(null);
  const [pending, setPending] = useState<SignatureAction | null>(null);
  const [look, setLook] = useState(0);
  const order = useRef(answerOrder());
  const acting = useRef(false);
  const settled = useRef(false);

  const refresh = async () => {
    const number = order.current.ask();
    let next: SignatureUpdateStatus | null = null;
    let failure: SignatureError | null = null;
    try {
      next = await invoke<SignatureUpdateStatus>("get_signature_update_status");
    } catch (reason) {
      failure = errorCode(reason);
    }
    if (!order.current.take(number)) return;
    setStatus(next);
    setError(failure);
    setLook(number);
  };

  useEffect(() => {
    void refresh();
  }, []);

  // One look after the other: the next one is planned only when an answer has arrived.
  useEffect(() => {
    if (look === 0) return;
    const timeout = window.setTimeout(() => void refresh(), nextLook(status));
    return () => window.clearTimeout(timeout);
  }, [look]);

  const health = status?.signatures;
  const inUse = health && `${health.updates} ${health.activity === "idle"} ${health.generation}`;
  const previousInUse = useRef(inUse);
  useEffect(() => {
    if (previousInUse.current !== undefined && inUse !== previousInUse.current) onChanged();
    previousInUse.current = inUse;
  }, [inUse]);

  useEffect(() => {
    if (pending !== null || !settled.current) return;
    settled.current = false;
    onSettled();
  }, [pending]);

  /** Whatever was asked before the action ended may tell of the time before it. */
  const act = async <Answer,>(
    action: SignatureAction,
    work: () => Promise<Answer>,
  ): Promise<Answer | undefined> => {
    if (acting.current) return undefined;
    acting.current = true;
    setPending(action);
    setFeedback(null);
    try {
      return await work();
    } catch (reason) {
      setFeedback({ key: actionErrorKey(action, errorCode(reason)), failed: true });
      return undefined;
    } finally {
      order.current.discard();
      await refresh();
      acting.current = false;
      settled.current = true;
      setPending(null);
    }
  };

  const checkNow = async () => {
    const result = await act("check", () => invoke<SignatureCheckResult>("check_signatures_now"));
    if (!result) return false;
    const { answer, until } = result;
    // The running update shows itself.
    if (answer === "started" || answer === "already_running") return true;
    setFeedback(
      until === null && (answer === "must_wait" || answer === "checked_recently")
        ? { key: "sigOutcomeWaiting", failed: false }
        : {
            key: answerKeys[answer] ?? "sigErrorUnknown",
            time: until ?? undefined,
            failed: answer === "updates_unavailable" || answer === "not_agreed",
          },
    );
    return false;
  };

  return {
    status,
    error,
    feedback,
    pending,
    checkNow,
    clearFeedback: () => setFeedback(null),
    agree: async () => {
      const agreed = await act("consent", async () => {
        await invoke("set_signature_update_consent", {
          agreed: true,
          textVersion: CONSENT_TEXT_VERSION,
        });
        return true;
      });
      return agreed === true;
    },
    withdraw: async () => {
      const done = await act("withdraw", async () => {
        await invoke("set_signature_update_consent", {
          agreed: false,
          textVersion: CONSENT_TEXT_VERSION,
        });
        return true;
      });
      if (done) setFeedback({ key: "sigWithdrawn", failed: false });
    },
    setAutomatic: async (enabled) => {
      await act(enabled ? "automatic_on" : "automatic_off", () =>
        invoke("set_automatic_signature_checks", { enabled }),
      );
    },
    cancel: async () => {
      await act("cancel", () => invoke("cancel_signature_update"));
    },
  };
}

/** Fills age, time and date into a sentence. */
export function signatureText(message: SignatureMessage, language: Language, t: TranslateFn): string {
  const variables: Record<string, string> = {};
  if (message.days !== undefined) {
    variables.age =
      message.days === 0
        ? t("sigAgeToday")
        : t(message.days === 1 ? "sigAgeOne" : "sigAgeMany", {
            count: message.days.toLocaleString(language),
          });
  }
  if (message.time !== undefined) variables.time = formatTime(message.time, language);
  if (message.date !== undefined) variables.date = formatDate(message.date, language);
  return t(message.key, variables);
}

export function formatDate(seconds: number, language: Language): string {
  return new Intl.DateTimeFormat(language, { dateStyle: "long" }).format(seconds * 1_000);
}

function formatTime(seconds: number, language: Language): string {
  return new Intl.DateTimeFormat(language, {
    day: "numeric",
    month: "long",
    hour: "2-digit",
    minute: "2-digit",
  }).format(seconds * 1_000);
}

type ViewProps = {
  updates: SignatureUpdatesHandle;
  engineState: ContentEngineState | null;
  engineBuiltAt: number | null;
  language: Language;
  now: number;
  t: TranslateFn;
};

/** Age and date of the signatures for the line on home and on the scan page. */
export function signatureLineText({ updates, engineState, engineBuiltAt, language, now, t }: ViewProps) {
  const { status, error } = updates;
  const line = signatureLine({ status, error, engineState, engineBuiltAt, now });
  const detail = [
    line.detail && signatureText(line.detail, language, t),
    line.failed && t("sigLineFailed"),
  ].filter(Boolean);
  return {
    tone: line.tone,
    value: signatureText(line.value, language, t),
    detail: detail.join(" · "),
  };
}

export function SignaturePanel({
  engineBuiltAt,
  engineState,
  language,
  now,
  onAsk,
  onWithdraw,
  renderTone,
  t,
  titleRef,
  updates,
}: ViewProps & {
  onAsk: () => void;
  onWithdraw: () => void;
  renderTone: (tone: SignatureTone, size?: number) => ReactNode;
  titleRef: Ref<HTMLHeadingElement>;
}) {
  const { status, error, feedback, pending } = updates;
  const signatures = status?.signatures ?? null;
  const switchId = useId();
  const say = (message: SignatureMessage) => signatureText(message, language, t);
  const state = signatureState({ status, error, engineState, engineBuiltAt, now });
  const { builtAt, age } = signatureFacts(signatures, engineBuiltAt, now);
  const running = signatures !== null && signatures.activity !== "idle";
  const present = (signatures?.databases.length ?? 0) > 0 || engineState === "ready";
  const updatable = signatures?.updates === "available";
  const agreed = status?.consent === "given";
  const offer = consentOffer(status);
  const block = signatures && updateBlock(signatures, now);
  const attempt = signatures && lastAttempt(signatures);
  const attemptText =
    status && signatures && !running ? attemptMessages({ ...status, signatures }, now) : [];
  // The reason for a wait stands beside the button; it is not said twice.
  const attemptSentences = attemptText.filter((message) => message.time === undefined);
  const notices: Array<{ key: TranslationKey; tone: SignatureTone }> = signatures
    ? [
        ...(signatures.wentBack
          ? [{ key: wentBackKeys[signatures.wentBack.outcome], tone: "warning" as const }]
          : []),
        ...signatures.notices.map((notice) => ({
          key: noticeKeys[notice],
          tone: "neutral" as const,
        })),
      ]
    : [];
  const codes = signatures && [
    `updates=${signatures.updates}`,
    `activity=${signatures.activity}`,
    signatures.lastFailure && `lastFailure=${signatures.lastFailure.code}`,
    signatures.lastResult &&
      `lastResult=${signatures.lastResult.failure ?? signatures.lastResult.outcome}`,
    signatures.wentBack && `wentBack=${signatures.wentBack.outcome}`,
    signatures.clockProblem && `clockProblem=${signatures.clockProblem}`,
    signatures.notices.length > 0 && `notices=${signatures.notices.join(",")}`,
  ].filter(Boolean);
  const databaseNames = {
    main: "sigDatabaseMain",
    daily: "sigDatabaseDaily",
    bytecode: "sigDatabaseBytecode",
  } as const;

  return (
    <section aria-labelledby="signatures-title" className="pane signatures">
      <h2 className="pane__title" id="signatures-title" ref={titleRef} tabIndex={-1}>
        {t("sigTitle")}
      </h2>
      <div className="pane__body">
        <div aria-live="polite" className="signatures__state">
          {renderTone(state.tone, 18)}
          <strong>{say(state.text)}</strong>
        </div>
        {error !== "not_available" && <p className="muted">{t("sigWhat")}</p>}

        {running && (
          <div className="signatures__progress">
            <div>
              <div aria-hidden="true" className="progress-line"><span /></div>
              <p className="muted">
                {t(
                  signatures.activity === "going_back"
                    ? "sigNothingToDo"
                    : present
                      ? "sigMayWork"
                      : "sigMayWorkNoScan",
                )}
              </p>
            </div>
            {signatures.activity !== "going_back" && (
              <button
                className="secondary-action"
                disabled={pending === "cancel"}
                onClick={() => void updates.cancel()}
                type="button"
              >
                {t(pending === "cancel" ? "sigCancelling" : "sigCancel")}
              </button>
            )}
          </div>
        )}

        <div aria-live="polite" className="signatures__messages">
          {offer === "mismatch" && <p className="inline-warning">{t("sigConsentMismatch")}</p>}
          {attempt?.failure && !running && (
            <p className={attempt.failure === "cancelled" ? "inline-note" : "inline-warning"}>
              {attemptSentences.map(say).join(" ")}
              {present && attempt.failure !== "cancelled" && ` ${t("sigKept")}`}
            </p>
          )}
          {notices.map(({ key, tone }) => (
            <p className={tone === "warning" ? "inline-warning" : "inline-note"} key={key}>
              {t(key)}
            </p>
          ))}
          {feedback && feedback.key !== block?.key && (
            <p className={feedback.failed ? "inline-error" : "inline-note"}>{say(feedback)}</p>
          )}
        </div>

        {signatures && (builtAt !== null || signatures.lastProvenCheck !== null || updatable) && (
          <dl className="signatures__facts">
            <div>
              <dt>{t("sigFactDate")}</dt>
              <dd>
                {builtAt === null
                  ? t(present ? "unknownValue" : "sigLineNone")
                  : [formatDate(builtAt, language), age && say({ key: "sigAge", days: age.days })]
                      .filter(Boolean)
                      .join(" · ")}
              </dd>
            </div>
            {signatures.databases.length > 0 && (
              <div>
                <dt>{t("sigFactVersions")}</dt>
                <dd>
                  {signatures.databases
                    .map(({ name, version }) =>
                      t("sigDatabaseVersion", { name: t(databaseNames[name]), version }),
                    )
                    .join(" · ")}
                </dd>
              </div>
            )}
            <div>
              <dt>{t("sigFactCheck")}</dt>
              <dd>
                {signatures.lastProvenCheck === null
                  ? t("sigCheckNever")
                  : say({ key: "sigCheckedNothingNewer", time: signatures.lastProvenCheck })}
              </dd>
            </div>
            {attempt && !running && (
              <div>
                <dt>{t("sigFactAttempt")}</dt>
                <dd>
                  {formatTime(attempt.at, language)} ·{" "}
                  {t(
                    attempt.outcome
                      ? outcomeKeys[attempt.outcome]
                      : attempt.failure === "cancelled"
                        ? "sigFailureCancelled"
                        : "sigOutcomeFailed",
                  )}
                </dd>
              </div>
            )}
          </dl>
        )}

        {agreed && updatable && (
          <div className="signatures__switch">
            <input
              checked={status.automaticChecks}
              id={switchId}
              onChange={(event) => void updates.setAutomatic(event.target.checked)}
              type="checkbox"
            />
            <label htmlFor={switchId}>{t("sigAutomatic")}</label>
            {!status.automaticChecks && <p className="muted">{t("sigAutomaticOff")}</p>}
          </div>
        )}

        {codes && (
          <details className="diagnostic-details">
            <summary>{t("technicalDetails")}</summary>
            <dl className="diagnostic-grid">
              <div><dt>{t("sigFactGeneration")}</dt><dd>{signatures.generation ?? "–"}</dd></div>
              <div>
                <dt>{t("sigFactSuccess")}</dt>
                <dd>
                  {signatures.lastSuccess === null
                    ? "–"
                    : formatTime(signatures.lastSuccess, language)}
                </dd>
              </div>
              <div className="diagnostic-grid__wide">
                <dt>{t("sigFactCodes")}</dt>
                <dd><code>{codes.join(" ")}</code></dd>
              </div>
            </dl>
          </details>
        )}
      </div>
      {(offer === "offer" || agreed) && (
        <div className="pane__footer signatures__actions">
          {offer === "offer" && (
            <>
              <button className="primary-action" onClick={onAsk} type="button">
                {t(present ? "sigAskUpdates" : "sigAskDownload")}
              </button>
              <p className="muted">
                {t(status?.consent === "outdated" ? "sigConsentOutdated" : "sigNothingWithoutConsent")}
              </p>
            </>
          )}
          {agreed && updatable && !running && (
            <>
              <button
                className="primary-action"
                disabled={block !== null}
                onClick={() => void updates.checkNow()}
                type="button"
              >
                {t("sigUpdateNow")}
              </button>
              {block && <p className="muted">{say(block)}</p>}
            </>
          )}
          {agreed && (
            <button
              className="secondary-action signatures__withdraw"
              onClick={onWithdraw}
              type="button"
            >
              {t("sigWithdraw")}
            </button>
          )}
        </div>
      )}
    </section>
  );
}

/** Our own window over the page: keyboard stays inside, Escape answers with "no change". */
function AskingWindow({
  children,
  confirmLabel,
  declineLabel,
  onConfirm,
  onDecline,
  title,
  working,
}: {
  children: ReactNode;
  confirmLabel: string;
  declineLabel: string;
  onConfirm: () => void;
  onDecline: () => void;
  title: string;
  working: boolean;
}) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const declineRef = useRef<HTMLButtonElement>(null);
  const titleId = useId();
  // Not `disabled` while the program works: the focus would be lost.
  const confirm = () => {
    if (!working) onConfirm();
  };
  const decline = () => {
    if (!working) onDecline();
  };

  useLayoutEffect(() => {
    const dialog = dialogRef.current;
    dialog?.showModal();
    declineRef.current?.focus();
    return () => dialog?.close();
  }, []);

  return (
    <dialog
      aria-labelledby={titleId}
      className="pane asking-window"
      onCancel={(event) => {
        event.preventDefault();
        decline();
      }}
      onKeyDown={(event) => {
        if (event.key !== "Tab") return;
        const buttons = Array.from(
          event.currentTarget.querySelectorAll<HTMLButtonElement>("button"),
        );
        const edge = event.shiftKey ? buttons[0] : buttons[buttons.length - 1];
        if (document.activeElement !== edge) return;
        event.preventDefault();
        (event.shiftKey ? buttons[buttons.length - 1] : buttons[0])?.focus();
      }}
      ref={dialogRef}
    >
      <h2 className="pane__title" id={titleId}>{title}</h2>
      <div className="pane__body">{children}</div>
      <div className="pane__footer">
        <button aria-disabled={working} className="primary-action" onClick={confirm} type="button">
          {confirmLabel}
        </button>
        <button
          aria-disabled={working}
          className="secondary-action"
          onClick={decline}
          ref={declineRef}
          type="button"
        >
          {declineLabel}
        </button>
      </div>
    </dialog>
  );
}

export function ConsentWindow({
  onAgreed,
  onClose,
  t,
  updates,
}: {
  onAgreed: () => void;
  onClose: () => void;
  t: TranslateFn;
  updates: SignatureUpdatesHandle;
}) {
  const { status, feedback, pending } = updates;
  const parts: Array<[TranslationKey, TranslationKey]> = [
    ["consentWhat", "consentWhatText"],
    ["consentLearns", "consentLearnsText"],
    ["consentNotSent", "consentNotSentText"],
    ["consentWhen", status?.automaticChecks === false ? "consentWhenManual" : "consentWhenAutomatic"],
  ];
  return (
    <AskingWindow
      confirmLabel={t("consentAgree")}
      declineLabel={t("consentDecline")}
      onConfirm={() =>
        void updates.agree().then((agreed) => {
          if (!agreed) return;
          onClose();
          onAgreed();
        })
      }
      onDecline={onClose}
      title={t("consentTitle")}
      working={pending !== null}
    >
      {status?.consent === "outdated" && <p className="inline-note">{t("consentChanged")}</p>}
      <dl className="asking-window__facts">
        {parts.map(([label, text]) => (
          <div key={label}>
            <dt>{t(label)}</dt>
            <dd>{t(text)}</dd>
          </div>
        ))}
      </dl>
      <p>{t("consentStop")}</p>
      {feedback?.failed && <p className="inline-error" role="alert">{t(feedback.key)}</p>}
    </AskingWindow>
  );
}

export function WithdrawWindow({
  onClose,
  t,
  updates,
}: {
  onClose: () => void;
  t: TranslateFn;
  updates: SignatureUpdatesHandle;
}) {
  return (
    <AskingWindow
      confirmLabel={t("withdrawConfirm")}
      declineLabel={t("withdrawKeep")}
      onConfirm={() => void updates.withdraw().then(onClose)}
      onDecline={onClose}
      title={t("withdrawTitle")}
      working={updates.pending !== null}
    >
      <p>{t("withdrawStops")}</p>
      <p>{t("withdrawStays")}</p>
    </AskingWindow>
  );
}
