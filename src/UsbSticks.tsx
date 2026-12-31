import { invoke } from "@tauri-apps/api/core";
import { useEffect, useState } from "react";
import { formatBytes, visibleText } from "./formatting.js";
import type { Language, TranslateFn } from "./i18n";
import { ShownName } from "./ShownName";
import { useRepeatedLook } from "./useScanHistory";

/** A stick or memory card that is plugged in. */
export type UsbStick = {
  /** Given back unchanged when it is scanned. */
  id: string;
  /** Such as `E:`. */
  drive: string;
  name: string | null;
  sizeBytes: number | null;
};

/** The sticks while `active`; asked for at once and then again and again. */
export function useUsbSticks(active: boolean): UsbStick[] {
  const [sticks, setSticks] = useState<UsbStick[]>([]);
  const look = () => {
    // Nobody sees the list of a window that is hidden.
    if (document.hidden) return;
    invoke<UsbStick[]>("list_usb_sticks")
      .catch((): UsbStick[] => [])
      .then((found) =>
        setSticks((known) => (JSON.stringify(known) === JSON.stringify(found) ? known : found)),
      );
  };
  useEffect(() => {
    if (active) look();
  }, [active]);
  useRepeatedLook(active, look);
  return sticks;
}

/** Nothing at all while there is no stick. */
export function UsbSticks({
  disabled,
  language,
  onScan,
  sticks,
  t,
}: {
  disabled: boolean;
  language: Language;
  onScan: (stick: UsbStick) => void;
  sticks: UsbStick[];
  t: TranslateFn;
}) {
  if (sticks.length === 0) return null;
  return (
    <section aria-labelledby="usb-sticks-title" className="usb-sticks scan-controls__part">
      <h2 id="usb-sticks-title">{t("usbTitle")}</h2>
      <ul>
        {sticks.map((stick) => {
          const name = stick.name ?? t("usbNoName");
          return (
            <li key={stick.id}>
              <span>
                <strong><ShownName>{name}</ShownName></strong>
                <small>
                  {stick.drive}
                  {stick.sizeBytes !== null && ` · ${formatBytes(stick.sizeBytes, language)}`}
                </small>
              </span>
              <button
                aria-label={t("usbScanLabel", { name: visibleText(name), drive: stick.drive })}
                className="secondary-action"
                disabled={disabled}
                onClick={() => onScan(stick)}
                type="button"
              >
                {t("usbScan")}
              </button>
            </li>
          );
        })}
      </ul>
      <p>{t("usbNote")}</p>
    </section>
  );
}
