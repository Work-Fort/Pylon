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

/** `UTC-6` or `UTC+5:30`. */
function offsetLabel(offsetMinutes: number): string {
  const total = Math.floor(Math.abs(offsetMinutes));
  const minutes = total % 60;
  return `UTC${offsetMinutes < 0 ? '-' : '+'}${Math.floor(total / 60)}${minutes ? `:${String(minutes).padStart(2, '0')}` : ''}`;
}

/** The parts of a date and time in the host's zone. */
function partsInHostZone(date: Date, locale: string | string[] | undefined, options: Intl.DateTimeFormatOptions): Intl.DateTimeFormatPart[] {
  try {
    if (offsets) {
      const offsetMinutes = offsetAt(offsets, date.getTime());
      const zone = offsetZone(offsetMinutes);
      if (zone) return formatterFor(locale, { ...options, timeZone: zone }).formatToParts(date);
      // Older engines have no offset zones: move the moment, so that its UTC fields read as local time. It isn't UTC, so it must not say so.
      return formatterFor(locale, { ...options, timeZone: 'UTC' }).formatToParts(new Date(date.getTime() + offsetMinutes * 60_000))
        .map((part) => (part.type === 'timeZoneName' ? { ...part, value: offsetLabel(offsetMinutes) } : part));
    }
    if (timeZone) return formatterFor(locale, { ...options, timeZone }).formatToParts(date);
  } catch (error) {
    if (!(error instanceof RangeError)) throw error;
  }
  return formatterFor(locale, options).formatToParts(date);
}

const FIELDS: Intl.DateTimeFormatOptions = {
  year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: 'numeric', second: 'numeric', hourCycle: 'h23',
};

/** The date and time that a clock in the host's zone shows at a moment. */
function localFields(date: Date) {
  const parts = partsInHostZone(date, 'en-US-u-ca-gregory-nu-latn', FIELDS);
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

/** The fields as if they were UTC, in milliseconds. Null when no calendar or clock has them, such as February 31. */
function fieldsToUtc(year: number, month: number, day: number, hour: number, minute: number, second: number): number | null {
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day); // `Date.UTC` takes the year 26 for 1926.
  date.setUTCHours(hour, minute, second);
  const same = date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day
    && date.getUTCHours() === hour && date.getUTCMinutes() === minute && date.getUTCSeconds() === second;
  return same ? date.getTime() : null;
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
  if (fieldsToUtc(Number(y), Number(mo), Number(d), Number(h), Number(mi), Number(s)) === null) return null;
  if (zone !== 'Z' && (Number(zh) > 23 || Number(zm) > 59)) return null;
  const date = new Date(`${y}-${mo}-${d}T${h}:${mi}:${s}.${fraction.padEnd(3, '0').slice(0, 3)}${zone === 'Z' ? 'Z' : `${sign}${zh}:${zm}`}`);
  return Number.isNaN(date.getTime()) ? null : date;
}

const plainMeridiem = (text: string) => text.replace(/\b([ap])\.?m\.?(?=\s|$)/gi, (_, letter: string) => `${letter.toUpperCase()}M`);

function format(date: Date, locale: string | string[] | undefined, options: Intl.DateTimeFormatOptions): string {
  const all = hourCycle ? { hourCycle, ...options } : options;
  return plainMeridiem(partsInHostZone(date, locale, all).map((part) => part.value).join(''));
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

/** As for `Intl.DateTimeFormat`, without the time zone, which is the host's. */
export type HostDateOptions = Omit<Intl.DateTimeFormatOptions, 'timeZone'>;

const SHOWS_SOMETHING = [
  'weekday', 'year', 'month', 'day', 'dayPeriod', 'hour', 'minute', 'second', 'fractionalSecondDigits', 'dateStyle', 'timeStyle',
] as const;

/**
 * Any other form, for what the two above don't cover: `date.toLocaleString(locale, options)` in the host's zone, and
 * in its hour format unless `options` has one. Empty when `input` is no time.
 */
export function formatHostDate(input: TimeInput, options: HostDateOptions = {}, locale?: string | string[]): string {
  const date = parse(input);
  if (!date) return '';
  // `toLocaleString` shows the date and the time when it isn't told what to show, and `Intl` only the date.
  const all: HostDateOptions = SHOWS_SOMETHING.some((name) => options[name] !== undefined)
    ? options
    : { year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: 'numeric', second: 'numeric', ...options };
  return format(date, locale, all);
}

// ── The host's calendar ──

/** What a calendar and a clock in the host's zone show. */
export interface HostDateParts {
  year: number;
  /** 1 is January, unlike in `Date`. */
  month: number;
  day: number;
  hours: number;
  minutes: number;
  seconds: number;
  /** 0 is Sunday, as in `Date`. */
  weekday: number;
}

/** The date and time in the host's zone. Null when `input` is no time. */
export function hostDateParts(input: TimeInput): HostDateParts | null {
  const date = parse(input);
  if (!date) return null;
  const { year, month, day, hour, minute, second } = localFields(date);
  const weekday = new Date(fieldsToUtc(year, month, day, 0, 0, 0) ?? NaN).getUTCDay();
  return { year, month, day, hours: hour, minutes: minute, seconds: second, weekday };
}

/** The day in the host's zone as `YYYY-MM-DD`, to group and sort by. Empty when `input` is no time. */
export function hostDayKey(input: TimeInput): string {
  const parts = hostDateParts(input);
  if (!parts) return '';
  const pad = (n: number, length: number) => String(n).padStart(length, '0');
  return `${pad(parts.year, 4)}-${pad(parts.month, 2)}-${pad(parts.day, 2)}`;
}

/** Whether both are on one day in the host's zone. False when either is no time. */
export function isSameHostDay(a: TimeInput, b: TimeInput): boolean {
  const day = hostDayKey(a);
  return day !== '' && day === hostDayKey(b);
}

const DAY_MS = 86_400_000;

/**
 * The moment when a clock in the host's zone shows this, with `month` from 1. Null when there is no such date or time.
 * Where the clock goes back and shows it twice, it is the first time. Where the clock goes forward and skips it, it is
 * as much later as the clock moved: 2:30 becomes 3:30. `Date` does the same.
 */
export function hostLocalToUtc(year: number, month: number, day: number, hour: number, minute: number, second = 0): Date | null {
  const local = fieldsToUtc(year, month, day, hour, minute, second);
  if (local === null) return null;
  // No offset reaches a day, so these are the ones before and after any change near it.
  const before = resolveOffsetMinutes(local - DAY_MS);
  const after = resolveOffsetMinutes(local + DAY_MS);
  const at = (offsetMinutes: number) => Math.round(local - offsetMinutes * 60_000);
  for (const offset of [before, after]) if (resolveOffsetMinutes(at(offset)) === offset) return new Date(at(offset));
  return new Date(at(before));
}

const LOCAL = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2}))?$/;

/**
 * The moment of `YYYY-MM-DDTHH:MM`, with or without seconds, on a clock in the host's zone: the value of an
 * `<input type="datetime-local">`. Null for anything else, also for text with a zone.
 */
export function parseHostLocalDateTime(text: string): Date | null {
  const m = LOCAL.exec(text.trim());
  if (!m) return null;
  const [year, month, day, hour, minute, second] = m.slice(1).map((field) => Number(field ?? 0)) as [number, number, number, number, number, number];
  return hostLocalToUtc(year, month, day, hour, minute, second);
}
