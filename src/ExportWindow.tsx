import { useId, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { AskingWindow } from "./AskingWindow";
import { historyErrorKey } from "./historyView.js";
import type { Language, TranslateFn, TranslationKey } from "./i18n";
import { reportFileName, reportText, type ReportedScan } from "./reportText.js";

/** What every report says about the program that writes it. */
export type ReportWriter = { appVersion: string; platform: string };

export function ExportWindow({
  language,
  onClose,
  onSaved,
  scan,
  t,
  writer,
}: {
  language: Language;
  onClose: () => void;
  onSaved: () => void;
  scan: ReportedScan;
  t: TranslateFn;
  writer: ReportWriter;
}) {
  const [withNames, setWithNames] = useState(false);
  const [working, setWorking] = useState(false);
  const [errorKey, setErrorKey] = useState<TranslationKey | null>(null);
  const switchId = useId();
  const previewId = useId();
  // One string: shown here and handed over unchanged.
  const text = useMemo(
    () => reportText(scan, { ...writer, language, t, withNames }),
    [scan, writer.appVersion, writer.platform, language, withNames],
  );

  const save = async () => {
    setWorking(true);
    setErrorKey(null);
    try {
      const answer = await invoke<"saved" | "cancelled">("save_report_text", {
        text,
        suggestedName: reportFileName(scan.endedAt, t),
      });
      // Closing the system's window is no answer to ours; it stays open.
      if (answer === "saved") {
        onSaved();
        return;
      }
    } catch (reason) {
      setErrorKey(historyErrorKey("export", reason));
    }
    setWorking(false);
  };

  return (
    <AskingWindow
      className="export-window"
      confirmLabel={t("exportConfirm")}
      declineLabel={t("exportCancel")}
      onConfirm={() => void save()}
      onDecline={onClose}
      title={t("exportTitle")}
      working={working}
    >
      <p>{t("exportIntro")}</p>
      <div className="check-line">
        <input
          checked={!withNames}
          id={switchId}
          onChange={(event) => {
            if (!working) setWithNames(!event.target.checked);
          }}
          type="checkbox"
        />
        <label htmlFor={switchId}>{t("exportRemoveNames")}</label>
        {withNames && <p className="inline-warning">{t("exportNamesStay")}</p>}
      </div>
      <p className="muted" id={previewId}>{t("exportPreview")}</p>
      <pre aria-labelledby={previewId} data-testid="report-preview" role="region" tabIndex={0}>
        {text}
      </pre>
      {errorKey && <p className="inline-error" role="alert">{t(errorKey)}</p>}
    </AskingWindow>
  );
}
