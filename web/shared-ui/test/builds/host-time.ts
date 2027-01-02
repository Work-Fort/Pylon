// SPDX-License-Identifier: Apache-2.0
/** A host's own code, for the type check of the packed declarations. */
import {
  formatFullTimestamp, formatHostDate, formatLocalizedTimestamp, getEffectiveHourCycle, getEffectiveTimeZone, getEffectiveTimeZoneOffsets,
  hostDateParts, hostDayKey, hostLocalToUtc, isSameHostDay, parseHostLocalDateTime, resolveOffsetMinutes, subscribeTimeSettings,
  type HostDateOptions, type HostDateParts, type HourCycle, type TimeZoneOffset,
} from '@workfort/ui/time';

export const texts: string[] = [formatLocalizedTimestamp('2026-12-14T15:30:00Z', new Date()), formatFullTimestamp(0)];
export const cycle: HourCycle | undefined = getEffectiveHourCycle();
export const zone: string | undefined = getEffectiveTimeZone();
export const offsets: TimeZoneOffset[] | undefined = getEffectiveTimeZoneOffsets();
export const minutes: number = resolveOffsetMinutes(Date.now());
export const stop: () => void = subscribeTimeSettings(() => {});
const options: HostDateOptions = { weekday: 'short', timeZoneName: 'short' };
export const day: string[] = [formatHostDate(0, options), formatHostDate('2026-12-14T15:30:00Z'), hostDayKey(0)];
export const parts: HostDateParts | null = hostDateParts(new Date());
export const today: boolean = isSameHostDay(0, Date.now());
export const moments: (Date | null)[] = [hostLocalToUtc(2026, 12, 14, 23, 59), parseHostLocalDateTime('2026-12-14T23:59')];
// @ts-expect-error The zone is the host's.
formatHostDate(0, { timeZone: 'UTC' });
// @ts-expect-error A moment is needed.
formatFullTimestamp();
