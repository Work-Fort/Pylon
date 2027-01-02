// SPDX-License-Identifier: Apache-2.0
/** A host's own code, for the type check of the packed declarations. */
import {
  avatarColorKey, formatPresence, holdStateLabel, mountMention, mountProfileCard, unmountMention, unmountProfileCard,
  type MentionProps, type PresenceDisplay, type PresenceInput, type ProfileCardProps,
} from '@workfort/ui/profile';

const presence: PresenceInput = { type: 'agent', online: true, state: 'working', holdState: null };
export const shown: PresenceDisplay | null = formatPresence(presence);
export const hold: string = holdStateLabel('holding');
export const colorKey: string = avatarColorKey('@mara');
const cards: ProfileCardProps[] = [
  { type: 'agent', username: 'archive-dev', presence, recorded: { model: 'm-1' }, live: { model: 'm-2' } },
  { type: 'user', username: 'mara', statusEmoji: '🤒', statusText: 'Out sick', statusEmojiUrl: '/party.gif', statusEmojiStillUrl: '/party.png', hideLastSeen: true },
  { kind: 'unheld', handle: 'archive' },
  { kind: 'group', handle: 'night-crew', memberCount: 6 },
  { kind: 'unknown', name: 'nobody' },
  // @ts-expect-error A group needs its member count.
  { kind: 'group', handle: 'night-crew' },
];
const mention: MentionProps = { name: 'archive', isSelf: true, profile: cards[0]! };
export function show(el: HTMLElement): void {
  mountProfileCard(el, cards[0]!);
  unmountProfileCard(el);
  mountMention(el, mention);
  unmountMention(el);
}
