const DEFAULT_TIME_ZONE = "America/Denver";

export function formatRouteWindow(start, end, {
  locale = "en-US",
  timeZone = DEFAULT_TIME_ZONE
} = {}) {
  const startsAt = toDate(start);
  const endsAt = toDate(end);
  if (!startsAt || !endsAt || endsAt <= startsAt) return "";

  const dateFormatter = new Intl.DateTimeFormat(locale, {
    timeZone,
    weekday: "long",
    month: "long",
    day: "numeric"
  });
  const dateKeyFormatter = new Intl.DateTimeFormat("en-CA", {
    timeZone,
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  });
  const timeFormatter = new Intl.DateTimeFormat(locale, {
    timeZone,
    hour: "numeric",
    minute: "2-digit",
    timeZoneName: "short"
  });

  const startDate = dateFormatter.format(startsAt);
  const startTime = timeFormatter.format(startsAt);
  const endTime = timeFormatter.format(endsAt);
  if (dateKeyFormatter.format(startsAt) === dateKeyFormatter.format(endsAt)) {
    return `${startDate} \u00b7 ${startTime}\u2013${endTime}`;
  }
  return `${startDate} at ${startTime}\u2013${dateFormatter.format(endsAt)} at ${endTime}`;
}

function toDate(value) {
  const numeric = Number(value);
  if (!Number.isFinite(numeric)) return null;
  const date = new Date(numeric);
  return Number.isNaN(date.getTime()) ? null : date;
}
