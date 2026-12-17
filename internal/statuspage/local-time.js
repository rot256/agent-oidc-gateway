// Keep the server's UTC value available without scripts and on hover.
const today = new Date();
const hours = {hour: "2-digit", minute: "2-digit", hourCycle: "h23"};
const clock = new Intl.DateTimeFormat("en-GB", hours);
const calendar = new Intl.DateTimeFormat("sv-SE", {year: "numeric", month: "2-digit", day: "2-digit"});
const zonedClock = new Intl.DateTimeFormat("en-GB", {...hours, timeZoneName: "short"});
function localTime(date) {
  if (date.toDateString() === today.toDateString()) return clock.format(date);
  return calendar.format(date) + " " + zonedClock.format(date).replace(/GMT\+0$/, "GMT");
}
for (const field of document.querySelectorAll([
  "time[datetime]", "td[data-label='Last Used']", "td[data-label='Last Connection']",
  "td[data-label='Latest Enrollment']", ".identity-details dd", ".term", ".row-meta",
  ".log-attributes dd > bdi:not([title])"
].join(","))) {
  const utc = field.textContent;
  for (const text of field.childNodes) {
    if (text.nodeType !== Node.TEXT_NODE) continue;
    text.data = text.data.replace(/(\d{4}-\d\d-\d\d) (\d\d:\d\d) UTC/g, (value, date, time) => {
      const ms = Date.parse(date + "T" + time + "Z");
      if (!Number.isFinite(ms)) return value;
      field.title = utc;
      return localTime(new Date(ms));
    });
  }
}
