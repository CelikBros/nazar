/**
 * Keeps large scan-result lists bounded without hiding the remaining entries.
 * Büyük tarama-sonucu listelerini kalan kayıtları gizlemeden sınırlı tutar.
 */
export const RESULT_INITIAL_COUNT = 8;
export const RESULT_MAX_REVEAL_COUNT = 512;

export function initialVisibleResultCount(totalCount) {
  return Math.min(normalizeCount(totalCount), RESULT_INITIAL_COUNT);
}

export function nextVisibleResultCount(visibleCount, totalCount) {
  const total = normalizeCount(totalCount);
  const visible = Math.min(normalizeCount(visibleCount), total);
  const revealCount = Math.min(
    Math.max(visible, RESULT_INITIAL_COUNT),
    RESULT_MAX_REVEAL_COUNT,
  );
  return Math.min(total, visible + revealCount);
}

export function remainingResultCount(visibleCount, totalCount) {
  const total = normalizeCount(totalCount);
  return Math.max(total - Math.min(normalizeCount(visibleCount), total), 0);
}

function normalizeCount(value) {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new TypeError("result counts must be non-negative safe integers");
  }
  return value;
}
