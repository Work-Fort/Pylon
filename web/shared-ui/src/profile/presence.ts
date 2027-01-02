// SPDX-License-Identifier: Apache-2.0
/** The words and colours of presence. Every app takes them from here, so that they say the same. */

/** `service` is also a bot. */
export type IdentityType = 'agent' | 'service' | 'user';

/** Chat's own record, as it is: don't make "online" or "away" of it first. */
export interface PresenceInput {
  type: IdentityType;
  online: boolean;
  /** `working`, `active`, `idle`, `waking`, or empty when it reported none. */
  state?: string | null;
  /** State of an open hold on an agent. Leave it out once the hold is over. */
  holdState?: string | null;
}

export interface PresenceDisplay {
  label: string;
  tone: 'online' | 'away' | 'offline';
  dotColor: 'green' | 'yellow' | 'gray';
}

const HOLDS = new Map([
  ['accepted', 'Hold requested'],
  ['holding', 'Holding'],
  ['quiesced', 'Stopped'],
  ['partial', 'Partly stopped'],
  ['paused_unconfirmed', 'Paused, not confirmed'],
  ['released', 'Released'],
]);

/** A state that isn't known here is shown as it is. */
export const holdStateLabel = (state: string): string => HOLDS.get(state) ?? state;

const green = (label: string): PresenceDisplay => ({ label, tone: 'online', dotColor: 'green' });
const yellow = (label: string): PresenceDisplay => ({ label, tone: 'away', dotColor: 'yellow' });
const gray = (label: string): PresenceDisplay => ({ label, tone: 'offline', dotColor: 'gray' });

/** Null when nothing is known, such as when Chat can't be reached: then show no state at all, never "Offline". */
export function formatPresence(input: PresenceInput | null | undefined): PresenceDisplay | null {
  if (input == null) return null;
  const state = input.state?.trim() ?? '';
  if (input.type === 'agent') {
    const hold = input.holdState?.trim();
    if (hold) return yellow(holdStateLabel(hold));
    if (input.online) return state === 'working' || state === 'active' ? green('Working') : yellow('Idle');
    return gray(state === 'waking' ? 'Waking' : 'Offline');
  }
  if (!input.online) return gray('Offline');
  return input.type !== 'service' && state === 'idle' ? yellow('Away') : green('Online');
}
