// SPDX-License-Identifier: Apache-2.0
/**
 * `@workfort/ui/time`: times in the host's time zone and hour format. Scope
 * publishes both on `window`, because the time zone rules of a web view can be
 * older than those of the system. The contract is that of Chat's `lib/date.ts`.
 */

export type HourCycle = 'h23' | 'h12';

/** From `fromUtcMs` on, local time is UTC plus `offsetMinutes` (-360 is UTC-6): the opposite sign to `Date.getTimezoneOffset()`. */
export interface TimeZoneOffset {
  fromUtcMs: number;
  offsetMinutes: number;
}

/** A moment: a `Date`, milliseconds since 1970, or text with a date, a time and an explicit zone (RFC 3339). */
export type TimeInput = string | number | Date;

interface Host {
  __WORKFORT_HOUR_CYCLE__?: unknown;
  __WORKFORT_TIME_ZONE__?: unknown;
  __WORKFORT_TIME_ZONE_OFFSETS__?: unknown;
  WorkFortAndroid?: { is24HourFormat?: () => unknown };
}

const host = (): Host => (typeof window === 'undefined' ? {} : (window as unknown as Host));
const hint = (name: 'hourCycle' | 'timeZone') => (typeof document === 'undefined' ? undefined : document.documentElement?.dataset[name]);

// ── What the host says ──

const validHourCycle = (value: unknown): HourCycle | undefined => (value === 'h23' || value === 'h12' ? value : undefined);
const fromIs24Hour = (value: unknown): HourCycle | undefined => (typeof value === 'boolean' ? (value ? 'h23' : 'h12') : undefined);

function readHourCycle(): HourCycle | undefined {
  return validHourCycle(host().__WORKFORT_HOUR_CYCLE__) ?? validHourCycle(hint('hourCycle')) ?? fromIs24Hour(host().WorkFortAndroid?.is24HourFormat?.());
}

const supported = new Map<string, boolean>();
function isSupported(timeZone: string): boolean {
  let ok = supported.get(timeZone);
  if (ok === undefined) {
    try {
      new Intl.DateTimeFormat('en-US', { timeZone });
      ok = true;
    } catch {
      ok = false;
    }
    supported.set(timeZone, ok);
  }
  return ok;
}

/** A name (`America/Edmonton`, `Etc/GMT+6`) or an offset (`+05:30`) that this engine knows. */
function validTimeZone(value: unknown): string | undefined {
  const timeZone = typeof value === 'string' ? value.trim() : '';
  return timeZone && isSupported(timeZone) ? timeZone : undefined;
}

const readTimeZone = (): string | undefined => validTimeZone(host().__WORKFORT_TIME_ZONE__) ?? validTimeZone(hint('timeZone'));

const MAX_OFFSET_MINUTES = 1080;

/** A copy of the list, or undefined when it is empty or anything in it is wrong. */
function validOffsets(value: unknown): TimeZoneOffset[] | undefined {
  if (!Array.isArray(value) || !value.length) return undefined;
  const offsets: TimeZoneOffset[] = [];
  let previous = -Infinity;
  for (const entry of value) {
    const { fromUtcMs, offsetMinutes } = (entry ?? {}) as Partial<TimeZoneOffset>;
    if (typeof fromUtcMs !== 'number' || !Number.isFinite(fromUtcMs) || fromUtcMs < previous) return undefined;
    if (typeof offsetMinutes !== 'number' || !(Math.abs(offsetMinutes) <= MAX_OFFSET_MINUTES)) return undefined;
    offsets.push({ fromUtcMs, offsetMinutes });
    previous = fromUtcMs;
  }
  return offsets;
}

const readOffsets = () => validOffsets(host().__WORKFORT_TIME_ZONE_OFFSETS__);

let hourCycle = readHourCycle();
let timeZone = readTimeZone();
let offsets = readOffsets();

const subscribers = new Set<() => void>();
function tell(): void {
  for (const subscriber of [...subscribers]) {
    try {
      subscriber();
    } catch (error) {
      // One app's mistake must not keep the others on the old time.
      queueMicrotask(() => { throw error; });
    }
  }
}

if (typeof window !== 'undefined') {
  window.addEventListener('workfort:hour-cycle', (event) => {
    const detail = (event as CustomEvent<{ hourCycle?: unknown; is24Hour?: unknown } | null>).detail;
    hourCycle = validHourCycle(detail?.hourCycle) ?? fromIs24Hour(detail?.is24Hour) ?? readHourCycle();
    tell();
  });
  window.addEventListener('workfort:time-zone', (event) => {
    const detail = (event as CustomEvent<{ timeZone?: unknown; offsets?: unknown } | null>).detail;
    timeZone = validTimeZone(detail?.timeZone) ?? readTimeZone();
    // A list that is wrong means "use the single zone", not "use an older list".
    offsets = detail?.offsets === undefined ? readOffsets() : validOffsets(detail.offsets);
    tell();
  });
}

/** Calls `cb` after the time zone or the hour format changed. Returns a function that stops it. */
export function subscribeTimeSettings(cb: () => void): () => void {
  const subscriber = () => cb(); // Its own, so that subscribing twice needs stopping twice.
  subscribers.add(subscriber);
  return () => { subscribers.delete(subscriber); };
}

/** The host's hour format. Undefined: that of the language. */
export const getEffectiveHourCycle = (): HourCycle | undefined => hourCycle;

/** The host's offsets over time, which win over its single time zone. */
export const getEffectiveTimeZoneOffsets = (): TimeZoneOffset[] | undefined => offsets?.map((o) => ({ ...o }));

/**
 * The time zone that is right now, for `Intl`: with offsets, the present one
 * (`-06:00`), which can be wrong for other moments. Undefined: the browser's own.
 */
export function getEffectiveTimeZone(): string | undefined {
  return (offsets && offsetZone(offsetAt(offsets, Date.now()))) ?? timeZone;
}

// ── Formatting ──

/** The offset in force at a moment. The first entry also covers all earlier times. */
function offsetAt(list: TimeZoneOffset[], ms: number): number {
  let current = list[0]!;
  for (const entry of list) {
    if (entry.fromUtcMs > ms) break;
    current = entry;
  }
  return current.offsetMinutes;
}

/** An offset as a zone such as `+05:30`, or undefined when this engine can't format in it. */
function offsetZone(offsetMinutes: number): string | undefined {
  if (!Number.isInteger(offsetMinutes)) return undefined;
  const total = Math.abs(offsetMinutes);
  const two = (n: number) => String(n).padStart(2, '0');
  return validTimeZone(`${offsetMinutes < 0 ? '-' : '+'}${two(Math.floor(total / 60))}:${two(total % 60)}`);
}

/** A formatter without a time zone keeps the system's zone and language from when it was made, so none is kept for long. */
const FORMATTER_MAX_AGE_MS = 60_000;
const formatters = new Map<string, Intl.DateTimeFormat>();
let formattersSince = -Infinity;

function formatterFor(locale: string | string[] | undefined, options: Intl.DateTimeFormatOptions): Intl.DateTimeFormat {
  const now = performance.now();
  if (now - formattersSince > FORMATTER_MAX_AGE_MS) {
    formatters.clear();
    formattersSince = now;
  }
  const key = JSON.stringify([locale, options]);
  let formatter = formatters.get(key);
  if (!formatter) formatters.set(key, (formatter = new Intl.DateTimeFormat(locale, options)));
  return formatter;
}

/** Runs `use` with a formatter in the host's zone and the moment to give it. */
function inHostZone<T>(
  date: Date,
  locale: string | string[] | undefined,
  options: Intl.DateTimeFormatOptions,
  use: (formatter: Intl.DateTimeFormat, date: Date) => T,
): T {
  try {
    if (offsets) {
      const offsetMinutes = offsetAt(offsets, date.getTime());
      const zone = offsetZone(offsetMinutes);
      if (zone) return use(formatterFor(locale, { ...options, timeZone: zone }), date);
      // Older engines have no offset zones: move the moment, so that its UTC fields read as local time.
      return use(formatterFor(locale, { ...options, timeZone: 'UTC' }), new Date(date.getTime() + offsetMinutes * 60_000));
    }
    if (timeZone) return use(formatterFor(locale, { ...options, timeZone }), date);
  } catch (error) {
    if (!(error instanceof RangeError)) throw error;
  }
  return use(formatterFor(locale, options), date);
}

const FIELDS: Intl.DateTimeFormatOptions = {
  year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: 'numeric', second: 'numeric', hourCycle: 'h23',
};

/** The date and time that a clock in the host's zone shows at a moment. */
function localFields(date: Date) {
  const parts = inHostZone(date, 'en-US-u-ca-gregory-nu-latn', FIELDS, (formatter, d) => formatter.formatToParts(d));
  const get = (type: Intl.DateTimeFormatPartTypes) => Number(parts.find((p) => p.type === type)?.value);
  return { year: get('year'), month: get('month'), day: get('day'), hour: get('hour'), minute: get('minute'), second: get('second') };
}

/** Local time minus UTC at a moment, in minutes, in the host's zone: -360 for UTC-6. NaN when `utcMs` is no time. */
export function resolveOffsetMinutes(utcMs: number): number {
  const date = new Date(utcMs);
  if (Number.isNaN(date.getTime())) return NaN;
  if (offsets) return offsetAt(offsets, utcMs);
  const f = localFields(date);
  const local = Date.UTC(f.year, f.month - 1, f.day, f.hour, f.minute, f.second);
  return (local - Math.floor(utcMs / 1000) * 1000) / 60_000;
}

const TIMESTAMP = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d+))?)?(Z|([+-])(\d{2}):?(\d{2}))$/;

/** Text without a zone is ambiguous, and `Date` turns February 31 into March 3: neither is taken for a time. */
function parse(input: TimeInput): Date | null {
  if (typeof input !== 'string') {
    const date = new Date(input);
    return Number.isNaN(date.getTime()) ? null : date;
  }
  const m = TIMESTAMP.exec(input.trim());
  if (!m) return null;
  const [, y, mo, d, h, mi, s = '00', fraction = '', zone, sign, zh, zm] = m;
  const lastDay = new Date(Date.UTC(2000, Number(mo), 0));
  lastDay.setUTCFullYear(Number(y), Number(mo), 0);
  if (Number(mo) < 1 || Number(mo) > 12 || Number(d) < 1 || Number(d) > lastDay.getUTCDate()) return null;
  if (Number(h) > 23 || Number(mi) > 59 || Number(s) > 59) return null;
  if (zone !== 'Z' && (Number(zh) > 23 || Number(zm) > 59)) return null;
  const date = new Date(`${y}-${mo}-${d}T${h}:${mi}:${s}.${fraction.padEnd(3, '0').slice(0, 3)}${zone === 'Z' ? 'Z' : `${sign}${zh}:${zm}`}`);
  return Number.isNaN(date.getTime()) ? null : date;
}

const plainMeridiem = (text: string) => text.replace(/\b([ap])\.?m\.?(?=\s|$)/gi, (_, letter: string) => `${letter.toUpperCase()}M`);

function format(date: Date, locale: string | string[] | undefined, options: Intl.DateTimeFormatOptions): string {
  const all = hourCycle ? { ...options, hourCycle } : options;
  return plainMeridiem(inHostZone(date, locale, all, (formatter, d) => formatter.format(d)));
}

/**
 * The short form: the time, with the day when that isn't today, and the year
 * when it isn't this one. Empty when `input` is no time. `locale` is for tests
 * and previews: without it, it is the browser's.
 */
export function formatLocalizedTimestamp(input: TimeInput, now: TimeInput = new Date(), locale?: string | string[]): string {
  const date = parse(input);
  if (!date) return '';
  const day = localFields(date);
  const today = localFields(parse(now) ?? new Date());
  const options: Intl.DateTimeFormatOptions = { hour: 'numeric', minute: '2-digit' };
  if (day.year !== today.year || day.month !== today.month || day.day !== today.day) Object.assign(options, { month: 'short', day: 'numeric' });
  if (day.year !== today.year) options.year = 'numeric';
  return format(date, locale, options);
}

/** The long form with seconds, for the `title` of a `<time>`. Empty when `input` is no time. */
export function formatFullTimestamp(input: TimeInput, locale?: string | string[]): string {
  const date = parse(input);
  return date ? format(date, locale, { dateStyle: 'medium', timeStyle: 'medium' }) : '';
}
