// SPDX-License-Identifier: Apache-2.0
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  formatFullTimestamp, formatLocalizedTimestamp, getEffectiveHourCycle, getEffectiveTimeZone, getEffectiveTimeZoneOffsets,
  resolveOffsetMinutes, subscribeTimeSettings,
} from '../src/time';

const host = window as unknown as Record<string, unknown>;
const root = document.documentElement;
const zone = (detail: unknown = null) => window.dispatchEvent(new CustomEvent('workfort:time-zone', { detail }));
const cycle = (detail: unknown = null) => window.dispatchEvent(new CustomEvent('workfort:hour-cycle', { detail }));
/** Newer ICU versions put a narrow space before AM. */
const plain = (text: string) => text.replace(/[\u202f\u00a0]/g, ' ');
const short = (input: string, now: string, locale = 'en-US') => plain(formatLocalizedTimestamp(input, now, locale));
const full = (input: string, locale = 'en-US') => plain(formatFullTimestamp(input, locale));

/** Alberta: UTC-7 and UTC-6 until March 2026, and always UTC-6 after that. */
const ALBERTA = [
  { fromUtcMs: Date.UTC(2025, 2, 9, 9), offsetMinutes: -360 },
  { fromUtcMs: Date.UTC(2025, 10, 2, 8), offsetMinutes: -420 },
  { fromUtcMs: Date.UTC(2026, 2, 8, 9), offsetMinutes: -360 },
];

const reset = () => {
  for (const name of ['__WORKFORT_TIME_ZONE__', '__WORKFORT_TIME_ZONE_OFFSETS__', '__WORKFORT_HOUR_CYCLE__', 'WorkFortAndroid']) delete host[name];
  delete root.dataset.timeZone;
  delete root.dataset.hourCycle;
  zone();
  cycle();
};
beforeEach(reset);
afterEach(() => { reset(); vi.useRealTimers(); });

describe('the time zone', () => {
  it('is the host’s, then that of the page, and never one that doesn’t exist', () => {
    expect(getEffectiveTimeZone()).toBeUndefined();
    root.dataset.timeZone = 'Asia/Tokyo';
    zone();
    expect(getEffectiveTimeZone()).toBe('Asia/Tokyo');
    host.__WORKFORT_TIME_ZONE__ = 'Etc/GMT+6';
    zone();
    expect(getEffectiveTimeZone()).toBe('Etc/GMT+6');
    host.__WORKFORT_TIME_ZONE__ = 'Mars/Olympus';
    zone();
    expect(getEffectiveTimeZone()).toBe('Asia/Tokyo');
    zone({ timeZone: 'Europe/Paris' });
    expect(getEffectiveTimeZone()).toBe('Europe/Paris');
  });

  it('is -06:00 all year with Alberta’s offsets, on both sides of the old clock changes', () => {
    host.__WORKFORT_TIME_ZONE__ = 'America/Denver';
    host.__WORKFORT_TIME_ZONE_OFFSETS__ = ALBERTA;
    zone();
    const now = '2026-07-01T18:00:00Z';
    expect(short('2026-11-01T07:59:00Z', now)).toBe('Nov 1, 1:59 AM');
    expect(short('2026-11-01T08:01:00Z', now)).toBe('Nov 1, 2:01 AM');
    expect(short('2026-12-14T15:30:00Z', now)).toBe('Dec 14, 9:30 AM');
    expect(short('2026-03-08T08:59:00Z', now)).toBe('Mar 8, 1:59 AM');
    expect(short('2026-03-08T09:00:00Z', now)).toBe('Mar 8, 3:00 AM');
    expect(short('2026-01-15T18:00:00Z', now)).toBe('Jan 15, 11:00 AM');
    expect(short('2027-01-02T05:34:00Z', '2027-01-02T05:40:00Z')).toBe('11:34 PM');
    for (const [at, minutes] of [['2026-12-14T15:30:00Z', -360], ['2026-01-15T18:00:00Z', -420], ['2020-01-01T00:00:00Z', -360]] as const) {
      expect(resolveOffsetMinutes(Date.parse(at))).toBe(minutes);
    }
    vi.useFakeTimers({ now: Date.parse('2026-12-14T15:30:00Z') });
    expect(getEffectiveTimeZone()).toBe('-06:00');
  });

  it('moves the moment when the engine has no zones such as -06:00, or the offset has seconds', () => {
    zone({ offsets: [{ fromUtcMs: 0, offsetMinutes: -360.5 }] });
    expect(short('2026-12-14T15:30:30Z', '2026-12-14T16:00:00Z')).toBe('9:30 AM');
    expect(full('2026-12-14T15:30:30Z')).toBe('Dec 14, 2026, 9:30:00 AM');
    expect(getEffectiveTimeZone()).toBeUndefined();
  });

  it.each([
    ['empty', []],
    ['not a list', 'x'],
    ['not in order', [{ fromUtcMs: 5, offsetMinutes: 0 }, { fromUtcMs: 1, offsetMinutes: 0 }]],
    ['too far from UTC', [{ fromUtcMs: 0, offsetMinutes: 1081 }]],
    ['without a start', [{ offsetMinutes: 60 }]],
    ['endless', [{ fromUtcMs: -Infinity, offsetMinutes: 60 }]],
    ['holding null', [null]],
  ])('ignores a list of offsets that is %s', (_, offsets) => {
    zone({ timeZone: 'Asia/Tokyo', offsets });
    expect(getEffectiveTimeZoneOffsets()).toBeUndefined();
    expect(resolveOffsetMinutes(0)).toBe(540);
  });

  it('gives a copy of the offsets', () => {
    zone({ offsets: ALBERTA });
    getEffectiveTimeZoneOffsets()![0]!.offsetMinutes = 0;
    expect(getEffectiveTimeZoneOffsets()).toEqual(ALBERTA);
  });

  it('works out the offset of a named zone', () => {
    zone({ timeZone: 'America/New_York' });
    expect(resolveOffsetMinutes(Date.parse('2026-01-15T12:00:00.789Z'))).toBe(-300);
    expect(resolveOffsetMinutes(Date.parse('2026-07-15T12:00:00Z'))).toBe(-240);
    expect(resolveOffsetMinutes(NaN)).toBeNaN();
  });
});

describe('the hour format', () => {
  it('is the host’s, then that of the page, then Android’s', () => {
    expect(getEffectiveHourCycle()).toBeUndefined();
    host.WorkFortAndroid = { is24HourFormat: () => true };
    cycle();
    expect(getEffectiveHourCycle()).toBe('h23');
    root.dataset.hourCycle = 'h12';
    cycle();
    expect(getEffectiveHourCycle()).toBe('h12');
    host.__WORKFORT_HOUR_CYCLE__ = 'h23';
    cycle();
    expect(getEffectiveHourCycle()).toBe('h23');
    cycle({ hourCycle: 'h12' });
    expect(getEffectiveHourCycle()).toBe('h12');
    cycle({ is24Hour: true });
    expect(getEffectiveHourCycle()).toBe('h23');
    cycle({ hourCycle: 'h11' });
    expect(getEffectiveHourCycle()).toBe('h23');
  });
});

describe('the texts', () => {
  beforeEach(() => { zone({ offsets: ALBERTA }); });

  it('add the day and the year only when they differ, by the host’s calendar', () => {
    const now = '2026-12-15T05:00:00Z'; // Still December 14 in Alberta.
    expect(short('2026-12-14T15:30:00Z', now)).toBe('9:30 AM');
    expect(short('2026-12-14T05:30:00Z', now)).toBe('Dec 13, 11:30 PM');
    expect(short('2025-12-14T15:30:00Z', now)).toBe('Dec 14, 2025, 8:30 AM');
    expect(short('2027-01-01T05:30:00Z', now)).toBe('Dec 31, 11:30 PM');
  });

  it('follow the hour format', () => {
    const at = '2026-12-15T03:05:00Z';
    cycle({ hourCycle: 'h23' });
    expect(short(at, at)).toBe('21:05');
    expect(short('2026-12-14T06:05:00Z', at)).toMatch(/^0?0:05$/);
    expect(full(at)).toBe('Dec 14, 2026, 21:05:00');
    cycle({ hourCycle: 'h12' });
    expect(short(at, at, 'de-DE')).toMatch(/^9:05 PM$/);
    expect(full(at)).toBe('Dec 14, 2026, 9:05:00 PM');
  });

  it('write AM and PM without dots', () => {
    expect(new Intl.DateTimeFormat('en-CA', { timeStyle: 'short', timeZone: 'UTC' }).format(0)).toContain('a.m.');
    expect(short('2026-12-14T15:30:00Z', '2026-12-14T16:00:00Z', 'en-CA')).toBe('9:30 AM');
    expect(full('2026-12-14T21:30:00Z', 'en-CA')).toMatch(/3:30:00 PM$/);
  });

  it('are empty for what is no time, or has no zone', () => {
    for (const input of ['', 'soon', '2026-12-14', '2026-12-14T15:30:00', '2026-02-31T00:00:00Z', '2026-12-14T25:00:00Z']) {
      expect(formatLocalizedTimestamp(input)).toBe('');
      expect(formatFullTimestamp(input)).toBe('');
    }
    expect(formatLocalizedTimestamp(NaN)).toBe('');
  });

  it('take dates, milliseconds and fractions of a second', () => {
    const at = '2026-12-14T15:30:00.123456789Z';
    const texts = [at, '2026-12-14T08:30:00-07:00', new Date(at), Date.parse(at)].map((input) => plain(formatLocalizedTimestamp(input, at, 'en-US')));
    expect(new Set(texts)).toEqual(new Set(['9:30 AM']));
  });
});

describe('a subscription', () => {
  it('hears of both settings after they changed, until it stops', () => {
    const heard: (string | undefined)[] = [];
    const stop = subscribeTimeSettings(() => heard.push(getEffectiveTimeZone(), getEffectiveHourCycle()));
    zone({ timeZone: 'Asia/Tokyo' });
    cycle({ hourCycle: 'h23' });
    expect(heard).toEqual(['Asia/Tokyo', undefined, 'Asia/Tokyo', 'h23']);
    stop();
    zone({ timeZone: 'Europe/Paris' });
    expect(heard).toHaveLength(4);
  });
});
