// SPDX-License-Identifier: Apache-2.0
/** A host's own code, for the type check of the packed declarations. */
import {
  formatFullTimestamp, formatLocalizedTimestamp, getEffectiveHourCycle, getEffectiveTimeZone, getEffectiveTimeZoneOffsets,
  resolveOffsetMinutes, subscribeTimeSettings, type HourCycle, type TimeZoneOffset,
} from '@workfort/ui/time';

export const texts: string[] = [formatLocalizedTimestamp('2026-12-14T15:30:00Z', new Date()), formatFullTimestamp(0)];
export const cycle: HourCycle | undefined = getEffectiveHourCycle();
export const zone: string | undefined = getEffectiveTimeZone();
export const offsets: TimeZoneOffset[] | undefined = getEffectiveTimeZoneOffsets();
export const minutes: number = resolveOffsetMinutes(Date.now());
export const stop: () => void = subscribeTimeSettings(() => {});
// @ts-expect-error A moment is needed.
formatFullTimestamp();
