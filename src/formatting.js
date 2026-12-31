/**
 * Dates, sizes and names as the screens and the exported report write them. Times are seconds
 * since 1970 and are shown in the time zone of this computer.
 * Tarih, boyut ve adların ekranda ve dışa aktarılan raporda yazılışı. Zamanlar 1970'ten beri geçen
 * saniyedir ve bu bilgisayarın saat dilimine göre gösterilir.
 */

export function formatDate(seconds, language) {
  return new Intl.DateTimeFormat(language, { dateStyle: "long" }).format(seconds * 1_000);
}

export function formatTime(seconds, language) {
  return new Intl.DateTimeFormat(language, {
    day: "numeric",
    month: "long",
    hour: "2-digit",
    minute: "2-digit",
  }).format(seconds * 1_000);
}

/** Date with year and time: for what is still read much later. */
export function formatMoment(seconds, language) {
  return new Intl.DateTimeFormat(language, {
    day: "numeric",
    month: "long",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  }).format(seconds * 1_000);
}

/** Only the time for today, no year for this year. */
export function formatWhen(seconds, now, language) {
  const moment = new Date(seconds * 1_000);
  const today = new Date(now * 1_000);
  const time = { hour: "2-digit", minute: "2-digit" };
  if (moment.toDateString() === today.toDateString()) {
    return new Intl.DateTimeFormat(language, time).format(moment);
  }
  return new Intl.DateTimeFormat(language, {
    day: "numeric",
    // English months are long words; the column has room for the short form only.
    month: language === "tr" ? "long" : "short",
    ...(moment.getFullYear() === today.getFullYear() ? {} : { year: "numeric" }),
    ...time,
  }).format(moment);
}

export function formatBytes(bytes, language) {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  const safeBytes = Number.isFinite(bytes) && bytes > 0 ? bytes : 0;
  const unitIndex = Math.min(
    safeBytes === 0 ? 0 : Math.floor(Math.log(safeBytes) / Math.log(1024)),
    units.length - 1,
  );
  const value = safeBytes / 1024 ** unitIndex;
  const formatted = new Intl.NumberFormat(language, {
    maximumFractionDigits: unitIndex === 0 ? 0 : 1,
  }).format(value);
  return `${formatted} ${units[unitIndex]}`;
}

export function fileName(path) {
  return path.split(/[\\/]/).filter(Boolean).pop() ?? path;
}

/**
 * Control, direction and other invisible characters as their code, so that a name can neither
 * begin a line of its own nor turn the order of a line round.
 */
export function visibleText(text) {
  return text.replace(
    /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/gu,
    (character) =>
      `[U+${character.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}]`,
  );
}

/** Fills age, time and date into a sentence. */
export function signatureText(message, language, t) {
  const variables = {};
  if (message.days !== undefined) {
    variables.age =
      message.days === 0
        ? t("sigAgeToday")
        : t(message.days === 1 ? "sigAgeOne" : "sigAgeMany", {
            count: message.days.toLocaleString(language),
          });
  }
  if (message.time !== undefined) variables.time = formatTime(message.time, language);
  if (message.date !== undefined) variables.date = formatDate(message.date, language);
  return t(message.key, variables);
}
