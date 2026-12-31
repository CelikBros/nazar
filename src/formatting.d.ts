import type { Language, TranslateFn } from "./i18n";
import type { SignatureMessage } from "./signatureView";

export function formatDate(seconds: number, language: Language): string;
export function formatTime(seconds: number, language: Language): string;
export function formatMoment(seconds: number, language: Language): string;
export function formatWhen(seconds: number, now: number, language: Language): string;
export function formatBytes(bytes: number, language: Language): string;
export function fileName(path: string): string;
export function signatureText(message: SignatureMessage, language: Language, t: TranslateFn): string;
export function visibleText(text: string): string;
