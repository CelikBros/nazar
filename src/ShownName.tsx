import type { TranslateFn } from "./i18n";
import { visibleText } from "./formatting.js";
import type { ScanScope } from "./scanReport";

/**
 * A name or path that comes from the scanned files. Its hidden signs are shown as codes and its
 * direction ends with it, so it can change neither the words beside it nor its own ending.
 */
export function ShownName({ children }: { children: string }) {
  return <bdi>{visibleText(children)}</bdi>;
}

/** What a scan looked at: a path in the letters of a path, or the name of the quick scan. */
export function ShownPlace({
  scope,
  selectedPath,
  t,
}: {
  scope: ScanScope;
  selectedPath: string | null;
  t: TranslateFn;
}) {
  if (scope === "quick") return t("quickScan");
  return selectedPath === null ? "–" : <code><ShownName>{selectedPath}</ShownName></code>;
}
