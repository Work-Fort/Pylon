// SPDX-License-Identifier: Apache-2.0
/** `@workfort/ui/profile`: one look and one wording for a mention and its profile card, for every app. */
// Defines the elements that the card uses. The host loads @voidable/theme.
import '@voidable/ui';

export { formatPresence, holdStateLabel } from '../profile/presence';
export type { IdentityType, PresenceDisplay, PresenceInput } from '../profile/presence';
export { avatarColorKey, mountProfileCard, unmountProfileCard } from '../profile/card';
export type {
  AgentRuntime, GroupCard, IdentityCard, ProfileCardProps, UnheldCard, UnknownCard,
} from '../profile/card';
export { mountMention, unmountMention } from '../profile/mention';
export type { MentionProps } from '../profile/mention';
