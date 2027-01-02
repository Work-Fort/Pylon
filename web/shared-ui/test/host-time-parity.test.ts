// SPDX-License-Identifier: Apache-2.0
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const host = window as unknown as Record<string, unknown>;
const send = (name: string, detail: unknown = null) => window.dispatchEvent(new CustomEvent(name, { detail }));
const zone = (detail?: unknown) => send('workfort:time-zone', detail);
const cycle = (detail?: unknown) => send('workfort:hour-cycle', detail);
/** Newer ICU versions put a narrow space before AM. */
const plain = (text: string) => text.replace(/[\u202f\u00a0]/g, ' ');
const iso = (date: Date | null) => date?.toISOString() ?? null;

const Real = Intl.DateTimeFormat;
/** An engine whose zone rules are `names`, and that may not know zones such as `+05:30`. */
function engine({ names = {}, offsetZones = true }: { names?: Record<string, string>; offsetZones?: boolean }) {
  vi.spyOn(Intl, 'DateTimeFormat').mockImplementation(function (locale?: Intl.LocalesArgument, options?: Intl.DateTimeFormatOptions) {
    const timeZone = options?.timeZone;
    if (!offsetZones && timeZone && /^[+-]/.test(timeZone)) throw new RangeError(`Invalid time zone specified: ${timeZone}`);
    return new Real(locale, { ...options, timeZone: timeZone && (names[timeZone] ?? timeZone) });
  } as typeof Intl.DateTimeFormat);
}
/** The module as a page loads it: it remembers what the engine knows and what the host said. */
const load = () => { vi.resetModules(); return import('../src/time'); };

const clear = () => {
  for (const name of ['__WORKFORT_TIME_ZONE__', '__WORKFORT_TIME_ZONE_OFFSETS__', '__WORKFORT_HOUR_CYCLE__']) delete host[name];
};
beforeEach(clear);
afterEach(() => { clear(); vi.restoreAllMocks(); vi.unstubAllEnvs(); });

/** Alberta: UTC-7 in winter until March 2026, and always UTC-6 after that. */
const ALBERTA = [
  { fromUtcMs: Date.UTC(2025, 2, 9, 9), offsetMinutes: -360 },
  { fromUtcMs: Date.UTC(2025, 10, 2, 8), offsetMinutes: -420 },
  { fromUtcMs: Date.UTC(2026, 2, 8, 9), offsetMinutes: -360 },
];
const INDIA = [{ fromUtcMs: 0, offsetMinutes: 330 }];

describe('TestHostTimeParity', () => {
  it('uses the host’s UTC-6 where the engine still has Alberta on UTC-7', async () => {
    // Phoenix is always UTC-7: what an old engine says of Edmonton in winter, whatever this one has.
    engine({ names: { 'America/Edmonton': 'America/Phoenix' } });
    host.__WORKFORT_TIME_ZONE__ = 'America/Edmonton';
    const stale = await load();
    expect(plain(stale.formatHostDate('2026-12-15T05:30:00Z', { timeStyle: 'short' }, 'en-US'))).toBe('10:30 PM');

    host.__WORKFORT_TIME_ZONE_OFFSETS__ = ALBERTA;
    const time = await load();
    const at = '2026-12-15T05:30:00Z';
    expect(plain(time.formatHostDate(at, { timeStyle: 'short' }, 'en-US'))).toBe('11:30 PM');
    expect(plain(time.formatLocalizedTimestamp(at, at, 'en-US'))).toBe('11:30 PM');
    expect(time.hostDateParts(at)).toEqual({ year: 2026, month: 12, day: 14, hours: 23, minutes: 30, seconds: 0, weekday: 1 });
    expect(iso(time.hostLocalToUtc(2026, 12, 14, 23, 30))).toBe('2026-12-15T05:30:00.000Z');
  });

  it('shows the right time in +05:30 on an engine without such zones, and never calls it UTC', async () => {
    engine({ offsetZones: false });
    host.__WORKFORT_TIME_ZONE__ = '+05:30';
    host.__WORKFORT_TIME_ZONE_OFFSETS__ = INDIA;
    const time = await load();
    expect(time.getEffectiveTimeZone()).toBeUndefined();
    const at = '2026-12-14T20:00:00Z';
    const show = (options: Intl.DateTimeFormatOptions) => plain(time.formatHostDate(at, options, 'en-US'));
    expect(show({ hour: 'numeric', minute: '2-digit' })).toBe('1:30 AM');
    expect(show({ hour: 'numeric', minute: '2-digit', timeZoneName: 'short' })).toBe('1:30 AM UTC+5:30');
    expect(show({ dateStyle: 'medium', timeStyle: 'long' })).toBe('Dec 15, 2026, 1:30:00 AM UTC+5:30');
    for (const timeZoneName of ['short', 'long', 'shortOffset', 'longOffset', 'shortGeneric', 'longGeneric'] as const) {
      expect(show({ hour: 'numeric', timeZoneName })).toBe('1 AM UTC+5:30');
    }
    expect(time.hostDayKey(at)).toBe('2026-12-15');
    expect(iso(time.hostLocalToUtc(2026, 12, 15, 1, 30))).toBe('2026-12-14T20:00:00.000Z');
    for (const [offsetMinutes, label] of [[-360, 'UTC-6'], [-210, 'UTC-3:30'], [0, 'UTC+0'], [-30, 'UTC-0:30']] as const) {
      zone({ offsets: [{ fromUtcMs: 0, offsetMinutes }] });
      expect(show({ hour: 'numeric', timeZoneName: 'short' })).toMatch(new RegExp(` ${label.replace('+', '\\+')}$`));
    }
  });

  it('names the offset on an engine that has such zones', async () => {
    host.__WORKFORT_TIME_ZONE_OFFSETS__ = INDIA;
    const { formatHostDate } = await load();
    expect(plain(formatHostDate('2026-12-14T20:00:00Z', { hour: 'numeric', minute: '2-digit', timeZoneName: 'short' }, 'en-US'))).toBe('1:30 AM GMT+5:30');
  });

  it.each([true, false])('changes the day and the year at the host’s midnight (engine with offset zones: %s)', async (offsetZones) => {
    engine({ offsetZones });
    host.__WORKFORT_TIME_ZONE_OFFSETS__ = ALBERTA;
    const time = await load();
    const last = '2027-01-01T05:59:59Z';
    const first = '2027-01-01T06:00:00Z';
    expect(time.hostDateParts(last)).toEqual({ year: 2026, month: 12, day: 31, hours: 23, minutes: 59, seconds: 59, weekday: 4 });
    expect(time.hostDateParts(first)).toEqual({ year: 2027, month: 1, day: 1, hours: 0, minutes: 0, seconds: 0, weekday: 5 });
    expect([time.hostDayKey(last), time.hostDayKey(first)]).toEqual(['2026-12-31', '2027-01-01']);
    expect(time.isSameHostDay(last, first)).toBe(false);
    expect(time.isSameHostDay('2026-12-31T06:00:00Z', last)).toBe(true);
    expect(plain(time.formatLocalizedTimestamp(last, first, 'en-US'))).toBe('Dec 31, 2026, 11:59 PM');
  });

  it.each([['-06:00', ALBERTA], ['+05:30', INDIA]])('saves and reopens the end of the day in %s', async (_, offsets) => {
    for (const offsetZones of [true, false]) {
      engine({ offsetZones });
      host.__WORKFORT_TIME_ZONE_OFFSETS__ = offsets;
      const time = await load();
      // With the days on which Alberta's clock changed, and one on which an old engine would change it.
      for (const day of ['2025-03-09', '2025-07-01', '2025-11-02', '2026-03-08', '2026-11-01', '2026-12-31', '2028-02-29']) {
        const [year, month, date] = day.split('-').map(Number) as [number, number, number];
        const saved = time.hostLocalToUtc(year, month, date, 23, 59)!;
        expect(time.hostDateParts(saved.toISOString())).toMatchObject({ year, month, day: date, hours: 23, minutes: 59 });
        expect(time.hostDayKey(saved)).toBe(day);
        expect(iso(time.parseHostLocalDateTime(`${day}T23:59`))).toBe(iso(saved));
      }
      vi.restoreAllMocks();
    }
  });

  // The engine's own rules for a named zone must give the same as the host's list.
  it.each([
    ['offsets', { offsets: ALBERTA.slice(0, 2) }],
    ['a named zone', { timeZone: 'America/Denver' }],
  ])('uses the offset of the time in question, from %s', async (_, detail) => {
    const time = await load();
    zone(detail);
    const shown = (at: string) => plain(time.formatHostDate(at, { dateStyle: 'short', timeStyle: 'short' }, 'en-US'));
    expect(shown('2025-07-01T18:00:00Z')).toBe('7/1/25, 12:00 PM');
    expect(shown('2025-12-01T18:00:00Z')).toBe('12/1/25, 11:00 AM');
    expect(iso(time.hostLocalToUtc(2025, 7, 1, 12, 0))).toBe('2025-07-01T18:00:00.000Z');
    expect(iso(time.hostLocalToUtc(2025, 12, 1, 11, 0))).toBe('2025-12-01T18:00:00.000Z');
    // 1:30 comes twice: the first. Before and after it there is no doubt.
    expect(iso(time.hostLocalToUtc(2025, 11, 2, 0, 59))).toBe('2025-11-02T06:59:00.000Z');
    expect(iso(time.hostLocalToUtc(2025, 11, 2, 1, 30))).toBe('2025-11-02T07:30:00.000Z');
    expect(iso(time.hostLocalToUtc(2025, 11, 2, 2, 0))).toBe('2025-11-02T09:00:00.000Z');
  });

  it.each([
    ['offsets', { offsets: [{ fromUtcMs: 0, offsetMinutes: -420 }, ALBERTA[0]] }],
    ['a named zone', { timeZone: 'America/Denver' }],
  ])('moves a time that the clock skips, from %s', async (_, detail) => {
    const time = await load();
    zone(detail);
    expect(iso(time.hostLocalToUtc(2025, 3, 9, 1, 59))).toBe('2025-03-09T08:59:00.000Z');
    expect(time.hostDateParts(time.hostLocalToUtc(2025, 3, 9, 2, 30)!)).toMatchObject({ hours: 3, minutes: 30 });
    expect(iso(time.hostLocalToUtc(2025, 3, 9, 3, 0))).toBe('2025-03-09T09:00:00.000Z');
  });

  it('follows the host while the page is open, and forgets what it takes back', async () => {
    vi.stubEnv('TZ', 'Asia/Tokyo');
    const time = await load();
    const at = '2026-12-14T21:30:00Z';
    const seen: string[] = [];
    const stop = time.subscribeTimeSettings(() => seen.push(`${time.hostDayKey(at)} ${plain(time.formatHostDate(at, { timeStyle: 'short' }, 'en-US'))}`));
    zone({ timeZone: 'America/Edmonton', offsets: ALBERTA });
    cycle({ hourCycle: 'h23' });
    zone({ offsets: INDIA });
    cycle();
    zone();
    stop();
    expect(seen).toEqual(['2026-12-14 3:30 PM', '2026-12-14 15:30', '2026-12-15 03:00', '2026-12-15 3:00 AM', '2026-12-15 6:30 AM']);
  });

  it('is the browser’s own time without a host', async () => {
    vi.stubEnv('TZ', 'America/New_York');
    const time = await load();
    const at = new Date('2026-07-15T03:30:00Z');
    expect(time.formatHostDate(at)).toBe(at.toLocaleString());
    expect(plain(time.formatHostDate(at, { timeStyle: 'short' }, 'en-US'))).toBe('11:30 PM');
    expect(time.hostDateParts(at)).toEqual({ year: 2026, month: 7, day: 14, hours: 23, minutes: 30, seconds: 0, weekday: 2 });
    for (const [month, day, hour, minute] of [[7, 14, 23, 59], [1, 1, 0, 0], [11, 1, 1, 30], [3, 8, 2, 30]] as const) {
      expect(iso(time.hostLocalToUtc(2026, month, day, hour, minute))).toBe(new Date(2026, month - 1, day, hour, minute).toISOString());
    }
  });
});

describe('the other forms', () => {
  it('show what was asked for, and the date and time when nothing was', async () => {
    const time = await load();
    zone({ offsets: ALBERTA });
    const at = '2026-12-14T15:30:00Z';
    expect(plain(time.formatHostDate(at, undefined, 'en-US'))).toBe('12/14/2026, 9:30:00 AM');
    expect(time.formatHostDate(at, { weekday: 'long' }, 'en-US')).toBe('Monday');
    cycle({ hourCycle: 'h23' });
    expect(time.formatHostDate(at, { dateStyle: 'medium', timeStyle: 'short' }, 'en-US')).toBe('Dec 14, 2026, 09:30');
    expect(plain(time.formatHostDate(at, { timeStyle: 'short', hourCycle: 'h12' }, 'en-US'))).toBe('9:30 AM');
  });

  it('are nothing for what is no time', async () => {
    const time = await load();
    for (const input of ['', 'soon', '2026-12-14', NaN, new Date(NaN)]) {
      expect(time.formatHostDate(input)).toBe('');
      expect(time.hostDateParts(input)).toBeNull();
      expect(time.hostDayKey(input)).toBe('');
      expect(time.isSameHostDay(input, input)).toBe(false);
    }
    const noSuch: Parameters<typeof time.hostLocalToUtc>[] = [[2026, 2, 29, 0, 0], [2026, 13, 1, 0, 0], [2026, 0, 1, 0, 0], [2026, 1, 1, 24, 0], [2026, 1, 1, 0, 60], [2026, 1, 1.5, 0, 0], [NaN, 1, 1, 0, 0]];
    for (const fields of noSuch) {
      expect(time.hostLocalToUtc(...fields)).toBeNull();
    }
    for (const text of ['', '2026-12-14', '2026-12-14T23:59Z', '2026-12-14T23:59-06:00', '2026-02-29T12:00', '23:59']) {
      expect(time.parseHostLocalDateTime(text)).toBeNull();
    }
    zone({ offsets: ALBERTA });
    expect(iso(time.parseHostLocalDateTime(' 2026-12-14 23:59:30 '))).toBe('2026-12-15T05:59:30.000Z');
  });
});
