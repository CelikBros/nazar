import type { TranslationKey } from "./i18n";
import type { ContentEngineState } from "./scanReport";
import type {
  SignatureCheckResult,
  SignatureFailureCode,
  SignatureHealth,
  SignatureUpdateError,
  SignatureUpdateStatus,
} from "./signatureUpdates";

/** `days` fills {age}, `time` fills {time} and `date` fills {date}. */
export type SignatureMessage = {
  key: TranslationKey;
  days?: number;
  time?: number;
  date?: number;
};
export type SignatureTone = "ready" | "warning" | "error" | "neutral";
export type SignatureAge = { days: number; level: "fresh" | "aging" | "old" };
export type SignatureAction = "status" | "consent" | "withdraw" | "automatic_on" | "automatic_off" | "check" | "cancel";
export type LastScan = "finding" | "incomplete" | "no_result" | null;
export type HomeNotice = {
  kind:
    | "no_signatures"
    | "no_signatures_updating"
    | "not_kept_current"
    | "clock"
    | "old"
    | Exclude<LastScan, null>;
  tone: SignatureTone;
  /** Absent when the title of the last scan is to stand there. */
  title: SignatureMessage | null;
  text: SignatureMessage[];
  action: "consent" | "update" | "open_updates" | "open_scan";
};
/** A code this page does not know counts as an error, too. */
export type SignatureError = SignatureUpdateError | "unknown";
export type SignatureInput = {
  status: SignatureUpdateStatus | null;
  error: SignatureError | null;
  engineState: ContentEngineState | null;
  engineBuiltAt: number | null;
  now: number;
};

export const CONSENT_TEXT_VERSION: number;
export const updatesKeys: Record<SignatureHealth["updates"], TranslationKey>;
export const activityKeys: Record<SignatureHealth["activity"], TranslationKey>;
export const outcomeKeys: Record<
  NonNullable<SignatureHealth["lastResult"]>["outcome"],
  TranslationKey
>;
export const failureKeys: Record<SignatureFailureCode, TranslationKey>;
export const clockKeys: Record<NonNullable<SignatureHealth["clockProblem"]>, TranslationKey>;
export const noticeKeys: Record<SignatureHealth["notices"][number], TranslationKey>;
export const wentBackKeys: Record<
  NonNullable<SignatureHealth["wentBack"]>["outcome"],
  TranslationKey
>;
export const answerKeys: Record<SignatureCheckResult["answer"], TranslationKey>;
export const errorKeys: Record<SignatureUpdateError, TranslationKey>;

export function actionErrorKey(action: SignatureAction, error: SignatureError): TranslationKey;
export function signatureAge(builtAt: number | null, now: number): SignatureAge | null;
export function signatureFacts(
  signatures: SignatureHealth | null | undefined,
  engineBuiltAt: number | null,
  now: number,
): {
  builtAt: number | null;
  clock: NonNullable<SignatureHealth["clockProblem"]> | null;
  age: SignatureAge | null;
};
export function provedCurrent(signatures: SignatureHealth, now: number): boolean;
export function updateBlock(signatures: SignatureHealth, now: number): SignatureMessage | null;
export function consentOffer(status: SignatureUpdateStatus | null): "none" | "offer" | "mismatch";
export function lastAttempt(
  signatures: SignatureHealth,
):
  | { failure: SignatureFailureCode; outcome?: undefined; at: number }
  | {
      outcome: Exclude<NonNullable<SignatureHealth["lastResult"]>["outcome"], "failed">;
      failure?: undefined;
      at: number;
    }
  | null;
export function attemptMessages(
  status: SignatureUpdateStatus & { signatures: SignatureHealth },
  now: number,
): SignatureMessage[];
export function homeNotice(input: {
  engineState: ContentEngineState | null;
  engineBuiltAt: number | null;
  lastScan: LastScan;
  scanReady: boolean;
  status: SignatureUpdateStatus | null;
  error: SignatureError | null;
  now: number;
}): HomeNotice | null;
export function signatureState(input: SignatureInput): {
  tone: SignatureTone;
  text: SignatureMessage;
};
export function signatureLine(input: SignatureInput): {
  tone: SignatureTone;
  value: SignatureMessage;
  detail: SignatureMessage | null;
  /** The last attempt to update failed. */
  failed?: boolean;
};
export function reportSignatures(
  builtAt: number | null,
  scannedAt: number | null,
): { warning: SignatureMessage | null } | null;
export function nextLook(status: SignatureUpdateStatus | null): number;
export function answerOrder(): {
  ask(): number;
  take(number: number): boolean;
  discard(): void;
};
