/**
 * What the desktop answers about signature updates. All times are seconds since 1970; everything
 * arrives as a code, never as a text to show.
 *
 * İmza güncellemeleri hakkında masaüstünün verdiği yanıtlar. Bütün zamanlar 1970'ten beri geçen
 * saniyedir; her şey kod olarak gelir, gösterilecek metin olarak değil.
 *
 *   get_signature_update_status                                  -> SignatureUpdateStatus
 *   set_signature_update_consent { agreed, textVersion }         -> null
 *   set_automatic_signature_checks { enabled }                   -> null
 *   check_signatures_now                                         -> SignatureCheckResult
 *   cancel_signature_update                                      -> null
 *
 * Each of them rejects with a SignatureUpdateError.
 * Her biri hata olarak SignatureUpdateError verir.
 */

export type SignatureUpdateError =
  /** This release channel has no signature updates. */
  | "not_available"
  | "settings_unavailable"
  /** After a withdrawal: it counts now, but the next start may find the old consent. */
  | "settings_not_saved"
  /** The person was shown another text than `consentTextVersion`. */
  | "consent_text_outdated"
  | "agent_unavailable";

export type SignatureUpdateStatus = {
  /** `outdated`: given to an earlier text, so it does not count. */
  consent: "not_given" | "given" | "outdated";
  /** To be handed back with the consent. */
  consentTextVersion: number;
  automaticChecks: boolean;
  /** Absent while no Agent answers. */
  signatures: SignatureHealth | null;
};

export type SignatureCheckResult = {
  answer:
    | "started"
    | "already_running"
    | "not_agreed"
    | "checked_recently"
    | "must_wait"
    /** The reason is in `SignatureHealth.updates`. */
    | "updates_unavailable"
    | "agent_busy";
  /** With `checked_recently` and `must_wait`. */
  until: number | null;
  /** Compare with `SignatureHealth.lastResult.run`. */
  run: number | null;
};

export type SignatureHealth = {
  updates:
    | "available"
    | "checking"
    | "engine_not_configured"
    | "engine_unavailable"
    | "developer_folder"
    | "updater_missing"
    | "store_unavailable";
  activity:
    | "idle"
    | "checking"
    | "downloading"
    | "waiting_for_scan"
    | "verifying"
    | "activating"
    | "going_back";
  generation: number | null;
  databases: Array<{ name: "main" | "daily" | "bytecode"; version: number; builtAt: number }>;
  lastProvenCheck: number | null;
  lastSuccess: number | null;
  lastFailure: { code: SignatureFailureCode; at: number } | null;
  waitUntil: number | null;
  clockProblem: "before_build_date" | "ran_backwards" | null;
  notices: Array<"fell_back" | "state_lost" | "state_not_saved" | "leftovers_remain">;
  /** Of an update since the Agent started. */
  lastResult: {
    run: number;
    outcome: "updated" | "updated_not_newest" | "already_current" | "waiting" | "failed";
    failure: SignatureFailureCode | null;
    at: number;
  } | null;
  /** The engine could not load the signatures and the Agent took the earlier ones. */
  wentBack: { outcome: "previous" | "none_left" | "kept" | "failed"; at: number } | null;
};

export type SignatureFailureCode =
  | "offline"
  | "connection_failed"
  | "server_refused"
  | "server_error"
  | "patch_unavailable"
  | "damaged_data"
  | "lower_version"
  | "refused_generation"
  | "not_enough_space"
  | "cancelled"
  | "timed_out"
  | "updater_not_trusted"
  | "scanner_failed"
  | "busy"
  | "store_failed"
  | "unknown";
