// SPDX-License-Identifier: Apache-2.0
/**
 * Dates in the host's time zone. Scope publishes it on `window` when the web
 * view's own rules are out of date (Scope's `lib/time-zone.ts`).
 */
declare global {
  interface Window {
    __WORKFORT_TIME_ZONE__?: string;
    __WORKFORT_TIME_ZONE_OFFSETS__?: { fromUtcMs: number; offsetMinutes: number }[];
  }
}

export type HostDateOptions = Omit<Intl.DateTimeFormatOptions, 'timeZone' | 'timeZoneName'>;

/** `date.toLocaleString(undefined, options)` in the host's time zone. */
export function formatHostDate(date: Date, options?: HostDateOptions): string {
  const offsets = window.__WORKFORT_TIME_ZONE_OFFSETS__;
  if (!offsets?.length) return date.toLocaleString(undefined, { ...options, timeZone: window.__WORKFORT_TIME_ZONE__ });
  // Moved by the offset that applies then, and shown as UTC: that works for offsets `Intl` has no zone for.
  const ms = date.getTime();
  const { offsetMinutes } = offsets.filter((o) => o.fromUtcMs <= ms).at(-1) ?? offsets[0]!;
  return new Date(ms + offsetMinutes * 60_000).toLocaleString(undefined, { ...options, timeZone: 'UTC' });
}
