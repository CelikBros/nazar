import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { TranslationKey } from "./i18n";
import { historyErrorKey, type HistoryAction } from "./historyView.js";
import type { ScanHistory, ScanHistoryDeletion } from "./scanHistory";
import { answerOrder } from "./signatureView.js";

export type HistoryFeedback = {
  key: TranslationKey;
  variables?: Record<string, number>;
  failed: boolean;
};

export type ScanHistoryHandle = {
  /** The last list that was read; it is not kept when a later look fails. */
  history: ScanHistory | null;
  /** The raw answer of a failed look, for the technical details. */
  error: string | null;
  feedback: HistoryFeedback | null;
  pending: HistoryAction | null;
  /** The list as it is after everything that happened before this call. */
  refresh(): Promise<ScanHistory | null>;
  setSaving(saving: boolean): Promise<void>;
  /** `true` when the record is gone, also when it was gone before. */
  remove(id: string): Promise<boolean>;
  removeAll(): Promise<void>;
  clearFeedback(): void;
};

/** `onDeleted`: records were deleted here, the one with this id or, with `null`, all of them. */
export function useScanHistory(
  onDeleted: (id: string | null, history: ScanHistory | null) => void,
): ScanHistoryHandle {
  const [history, setHistory] = useState<ScanHistory | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<HistoryFeedback | null>(null);
  const [pending, setPending] = useState<HistoryAction | null>(null);
  const order = useRef(answerOrder());
  const acting = useRef(false);

  const refresh = async () => {
    const number = order.current.ask();
    let next: ScanHistory | null = null;
    let failure: string | null = null;
    try {
      next = await invoke<ScanHistory>("get_scan_history");
    } catch (reason) {
      failure = reason instanceof Error ? reason.message : String(reason);
    }
    if (order.current.take(number)) {
      setHistory(next);
      setError(failure);
    }
    return next;
  };

  /** Whatever was asked before the action ended may tell of the time before it. */
  const act = async (
    action: HistoryAction,
    work: () => Promise<HistoryFeedback | null>,
  ): Promise<ScanHistory | null> => {
    if (acting.current) return null;
    acting.current = true;
    setPending(action);
    setFeedback(null);
    let outcome: HistoryFeedback | null;
    try {
      outcome = await work();
    } catch (reason) {
      outcome = { key: historyErrorKey(action, reason), failed: true };
    }
    order.current.discard();
    const next = await refresh();
    setFeedback(outcome);
    setPending(null);
    acting.current = false;
    return next;
  };

  return {
    history,
    error,
    feedback,
    pending,
    refresh,
    clearFeedback: () => setFeedback(null),
    setSaving: async (saving) => {
      await act(saving ? "saving_on" : "saving_off", async () => {
        await invoke("set_scan_history_saving", { saving });
        return null;
      });
    },
    remove: async (id) => {
      let gone = false;
      const next = await act("delete", async () => {
        try {
          await invoke("delete_scan_record", { id });
        } catch (reason) {
          gone = reason === "not_found";
          throw reason;
        }
        gone = true;
        return { key: "historyDeleted", failed: false };
      });
      if (gone) onDeleted(id, next);
      return gone;
    },
    removeAll: async () => {
      let answered = false;
      const next = await act("delete_all", async (): Promise<HistoryFeedback> => {
        const { deleted, remaining } =
          await invoke<ScanHistoryDeletion>("delete_scan_history");
        answered = true;
        return remaining > 0
          ? {
              key: "historyDeletedSome",
              variables: { count: deleted, remaining },
              failed: false,
            }
          : { key: "historyDeletedAll", variables: { count: deleted }, failed: false };
      });
      if (answered) onDeleted(null, next);
    },
  };
}

/** Looks again while `active`: another window or a running scan may change the list. */
export function useRepeatedLook(active: boolean, look: () => unknown) {
  const latest = useRef(look);
  latest.current = look;
  useEffect(() => {
    if (!active) return;
    const interval = window.setInterval(() => void latest.current(), 3_000);
    return () => window.clearInterval(interval);
  }, [active]);
}
