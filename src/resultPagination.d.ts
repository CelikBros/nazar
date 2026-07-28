/** Shared scan-result pagination contract. / Ortak tarama-sonucu sayfalama sözleşmesi. */
export const RESULT_INITIAL_COUNT: 8;
export const RESULT_MAX_REVEAL_COUNT: 512;
export function initialVisibleResultCount(totalCount: number): number;
export function nextVisibleResultCount(visibleCount: number, totalCount: number): number;
export function remainingResultCount(visibleCount: number, totalCount: number): number;
