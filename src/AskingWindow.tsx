import { useId, useLayoutEffect, useRef, type ReactNode } from "react";

/**
 * Our own window over the page: keyboard stays inside, Escape answers with "no change". Without
 * something to confirm it only shows and can be closed.
 */
export function AskingWindow({
  children,
  className = "",
  confirmLabel,
  declineLabel,
  onConfirm,
  onDecline,
  title,
  working,
}: {
  children: ReactNode;
  className?: string;
  confirmLabel?: string;
  declineLabel: string;
  onConfirm?: () => void;
  onDecline: () => void;
  title: string;
  working: boolean;
}) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const declineRef = useRef<HTMLButtonElement>(null);
  const titleId = useId();
  // Not `disabled` while the program works: the focus would be lost.
  const confirm = () => {
    if (!working) onConfirm?.();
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
      className={`pane asking-window ${className}`}
      onCancel={(event) => {
        event.preventDefault();
        decline();
      }}
      onClose={() => {
        // The system can close it without asking first, for example at a second Escape.
        const dialog = dialogRef.current;
        if (!dialog || dialog.open) return;
        if (!working) {
          onDecline();
          return;
        }
        dialog.showModal();
        declineRef.current?.focus();
      }}
      onKeyDown={(event) => {
        if (event.key !== "Tab") return;
        const stops = Array.from(
          event.currentTarget.querySelectorAll<HTMLElement>('button, input, [tabindex="0"]'),
        );
        const edge = event.shiftKey ? stops[0] : stops[stops.length - 1];
        if (document.activeElement !== edge) return;
        event.preventDefault();
        (event.shiftKey ? stops[stops.length - 1] : stops[0])?.focus();
      }}
      ref={dialogRef}
    >
      <h2 className="pane__title" id={titleId}>{title}</h2>
      <div className="pane__body">{children}</div>
      <div className="pane__footer">
        {confirmLabel && (
          <button
            aria-disabled={working}
            className="primary-action"
            onClick={confirm}
            type="button"
          >
            {confirmLabel}
          </button>
        )}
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
