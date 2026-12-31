import { useEffect, useId, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { AskingWindow } from "./AskingWindow";
import type { TranslateFn } from "./i18n";

/** The licences of everything that came with the installation, exactly as the build wrote them. */
export function NoticesWindow({ onClose, t }: { onClose: () => void; t: TranslateFn }) {
  const [text, setText] = useState<string | null>(null);
  const [failed, setFailed] = useState(false);
  const introId = useId();

  useEffect(() => {
    invoke<string>("get_third_party_notices").then(setText, () => setFailed(true));
  }, []);

  return (
    <AskingWindow
      className="export-window"
      declineLabel={t("noticesClose")}
      onDecline={onClose}
      title={t("noticesTitle")}
      working={false}
    >
      <p id={introId}>{t("noticesIntro")}</p>
      {failed ? (
        <p className="inline-error" role="alert">{t("noticesMissing")}</p>
      ) : (
        <pre aria-labelledby={introId} data-testid="third-party-notices" role="region" tabIndex={0}>
          {text ?? t("noticesLoading")}
        </pre>
      )}
    </AskingWindow>
  );
}
