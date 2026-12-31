import { visibleText } from "./formatting.js";

/**
 * A name or path that comes from the scanned files. Its hidden signs are shown as codes and its
 * direction ends with it, so it can change neither the words beside it nor its own ending.
 */
export function ShownName({ children }: { children: string }) {
  return <bdi>{visibleText(children)}</bdi>;
}
