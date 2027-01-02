// SPDX-License-Identifier: Apache-2.0
/**
 * The card about a person, an agent, a service, a role or a group. Plain DOM
 * with the look of Voidable's `void-profile-card`, which will take its place.
 */
import { addStyles } from '../lib/styles';
import { formatFullTimestamp, formatLocalizedTimestamp, subscribeTimeSettings } from '../time/index';
import { at, h } from './dom';
import { formatPresence, type IdentityType, type PresenceDisplay, type PresenceInput } from './presence';
import css from './profile.css?inline';

/** What an agent runs on. Empty values are left out. */
export interface AgentRuntime {
  model?: string | null;
  /** The provider's exact name of the model that ran. Wins over `model`. */
  resolvedModel?: string | null;
  requestedModel?: string | null;
  provider?: string | null;
  /** Only shown from `recorded`: agents share an identity, so the live one can be somebody else's. */
  account?: string | null;
  harness?: string | null;
  harnessVersion?: string | null;
  runtime?: string | null;
  adjutantVersion?: string | null;
}

/** A person, an agent or a service. */
export interface IdentityCard {
  kind?: 'identity';
  type: IdentityType;
  username: string;
  displayName?: string | null;
  /** Without it, or when it doesn't load: initials on the colour of `avatarColorKey`. */
  avatarUrl?: string | null;
  /** The role it holds, such as `archive`. */
  heldHandle?: string | null;
  /** Null or missing when it isn't known, such as when Chat can't be reached: then there is no state line. */
  presence?: Omit<PresenceInput, 'type'> | null;
  /** Shown beside the state, and only with one. */
  workItem?: string | null;
  /** The status they set themselves, such as 🤒 and "Out sick". Either can be there without the other. Leave out one that is over. */
  statusEmoji?: string | null;
  statusText?: string | null;
  /**
   * The picture of an emoji of their own, over HTTP(S) or as a path. Wins over `statusEmoji`, which takes its place when
   * it doesn't load.
   */
  statusEmojiUrl?: string | null;
  /** The same picture without motion, for somebody who asked for less of it. Only used with `statusEmojiUrl`. */
  statusEmojiStillUrl?: string | null;
  /** RFC 3339. */
  lastSeen?: string | null;
  /** They chose "Show me as offline": then there is no "Last seen", also when `lastSeen` is set. */
  hideLastSeen?: boolean;
  /** For agents: what the message says it was written with. */
  recorded?: AgentRuntime | null;
  /** For agents: what it runs on now. */
  live?: AgentRuntime | null;
}

/** A role that nobody holds. */
export interface UnheldCard { kind: 'unheld'; handle: string }
export interface GroupCard { kind: 'group'; handle: string; label?: string | null; memberCount: number }
/** A name without details: hidden, gone or not loaded. Don't say which. */
export interface UnknownCard { kind: 'unknown'; name: string }

export type ProfileCardProps = IdentityCard | UnheldCard | GroupCard | UnknownCard;

const text = (value: unknown): string => (typeof value === 'string' ? value.trim() : '');

function initials(name: string): string {
  const words = name.split(/[-_.\s]+/).filter(Boolean);
  const letters = words.length > 1 ? words.slice(0, 2).map((w) => [...w][0]) : [...(words[0] ?? '?')].slice(0, 2);
  return letters.join('').toUpperCase();
}

const name = (value: string) => h('span', { class: 'wf-profile-name' }, value);
const line = (...children: Parameters<typeof h>[2][]) => h('div', { class: 'wf-profile-text' }, ...children);

/** In Chat's words and colours. */
const BADGES: Partial<Record<IdentityType, { label: string; color?: string }>> = {
  agent: { label: 'agent', color: 'info' },
  service: { label: 'bot', color: 'warning' },
  user: { label: 'user' },
};

/** A username, role or group without the `@` it may come with. */
const bare = (value: unknown): string => text(value).replace(/^@/, '');

/**
 * What picks the colour of somebody's initials: the `color-key` of every `<void-avatar color="auto">`. It is the
 * username, so that a new display name doesn't change the colour. `alt` can't pick it: it is empty beside a name.
 */
export const avatarColorKey = (username: string): string => bare(username);

function identityHead(card: IdentityCard): HTMLElement {
  const username = bare(card.username);
  const shown = text(card.displayName) || username;
  const badge = BADGES[card.type];
  const presence = formatPresence(card.presence && { ...card.presence, type: card.type });
  const held = text(card.heldHandle);
  return h('div', { class: 'wf-profile-head' },
    // The name and the state are beside it, so it has none of its own. `lg` is 56px.
    h('void-avatar', {
      size: 'lg', color: 'auto', 'color-key': avatarColorKey(username), src: text(card.avatarUrl), alt: '', initials: initials(shown),
      status: presence?.tone, 'aria-hidden': 'true',
    }),
    h('div', { class: 'wf-profile-who' },
      h('div', { class: 'wf-profile-title' },
        name(shown),
        badge && h('void-badge', { size: 'sm', variant: 'outline', color: badge.color }, badge.label)),
      presence && presenceLine(presence, text(card.workItem)),
      held && line(`Holds ${at(held)}`)));
}

const presenceLine = (presence: PresenceDisplay, workItem: string) => h('div', { class: 'wf-profile-presence' },
  h('void-status-dot', { status: presence.tone, 'aria-hidden': 'true' }),
  h('span', {}, presence.label),
  workItem && h('code', {}, workItem));

/** The address of a picture, or nothing when it isn't HTTP(S) or relative. The base only stands in for the page's own. */
function pictureUrl(value: unknown): string {
  const url = text(value);
  try {
    return url && /^https?:$/.test(new URL(url, 'https://page.invalid').protocol) ? url : '';
  } catch {
    return '';
  }
}

/** The status they set themselves. */
function statusLine(card: IdentityCard): HTMLElement | null {
  const emoji = text(card.statusEmoji);
  const phrase = text(card.statusText);
  const url = pictureUrl(card.statusEmojiUrl);
  if (!emoji && !phrase && !url) return null;
  const mark = (emoji || url) && h('span', { class: 'wf-profile-emoji' }, !url && emoji);
  const row = h('div', { class: 'wf-profile-status' }, mark, phrase && h('span', {}, phrase));
  if (mark && url) {
    const image = h('img', { src: url, alt: '', 'aria-hidden': 'true' });
    // Such as an emoji that was removed: never a broken picture.
    image.addEventListener('error', () => {
      if (emoji) mark.replaceChildren(emoji);
      else (phrase ? mark : row).remove();
    });
    const still = pictureUrl(card.statusEmojiStillUrl);
    // A space would end the address in a `srcset`.
    mark.append(still
      ? h('picture', {}, h('source', { media: '(prefers-reduced-motion: reduce)', srcset: still.replace(/\s/g, '%20') }), image)
      : image);
  }
  return row;
}

/** "Last seen", and what keeps it right when the host's time settings change. */
function lastSeenLine(lastSeen: string): { el: HTMLElement; update: () => void } | null {
  if (!formatLocalizedTimestamp(lastSeen)) return null;
  const time = h('time', { datetime: lastSeen });
  const update = () => {
    time.textContent = formatLocalizedTimestamp(lastSeen);
    time.title = formatFullTimestamp(lastSeen);
  };
  update();
  return { el: line('Last seen ', time), update };
}

const modelOf = (runtime: AgentRuntime | null | undefined) => text(runtime?.resolvedModel) || text(runtime?.model);

/** The model that was asked for, when that isn't the one that ran. */
function requestedOf(runtime: AgentRuntime | null | undefined): string {
  const requested = text(runtime?.requestedModel);
  return requested === modelOf(runtime) ? '' : requested;
}

/** What runs now, when its model or the one that was asked for isn't what the message recorded. */
function currently(recorded: AgentRuntime | null | undefined, live: AgentRuntime | null | undefined): string {
  const model = modelOf(live);
  const requested = requestedOf(live);
  const requestedChanged = requested !== '' && requested !== text(recorded?.requestedModel);
  if (!requestedChanged && (!model || model === modelOf(recorded))) return '';
  return `Currently: ${[model, requestedChanged && `requested ${requested}`].filter(Boolean).join(', ')}`;
}

function runtimeRows(runtime: AgentRuntime | null | undefined): [label: string, value: string][] {
  const harness = text(runtime?.harness);
  const where = text(runtime?.runtime);
  const adjutant = text(runtime?.adjutantVersion) && `Adjutant ${text(runtime?.adjutantVersion)}`;
  const rows: [string, string][] = [
    ['Model', modelOf(runtime)],
    ['Requested', requestedOf(runtime)],
    ['Provider', text(runtime?.provider)],
    ['Account', text(runtime?.account)],
    ['Harness', harness && `${harness} ${text(runtime?.harnessVersion)}`.trim()],
    ['Runtime', where && adjutant ? `${where} (${adjutant})` : where || adjutant],
  ];
  return rows.filter(([, value]) => value);
}

/** What the message recorded, or else what runs now. The two are never mixed. */
function runtimeSection(card: IdentityCard): HTMLElement | null {
  if (card.type !== 'agent') return null;
  const recorded = runtimeRows(card.recorded);
  const rows = recorded.length ? recorded : runtimeRows({ ...card.live, account: null });
  if (!rows.length) return null;
  const now = recorded.length ? currently(card.recorded, card.live) : '';
  return h('div', { class: 'wf-profile-runtime' },
    line(recorded.length ? 'When this message was sent' : 'Current'),
    h('dl', {}, ...rows.map(([label, value]) => h('div', {}, h('dt', {}, label), h('dd', {}, value)))),
    now && h('div', {}, now));
}

/** The card, and what ends its updates. */
export function createCard(card: ProfileCardProps): { el: HTMLElement; dispose: () => void } {
  const el = h('div', { class: 'wf-profile' });
  const head = (value: string) => h('div', { class: 'wf-profile-head' }, name(value));
  switch (card.kind) {
    case 'unheld':
      el.append(head(bare(card.handle)), line('Nobody holds this role right now'));
      break;
    case 'group':
      el.append(head(text(card.label) || bare(card.handle)), line(`${card.memberCount} ${card.memberCount === 1 ? 'member' : 'members'}`));
      break;
    case 'unknown':
      el.append(head(bare(card.name)), line('No details available'));
      break;
    default: {
      const seen = card.hideLastSeen ? null : lastSeenLine(text(card.lastSeen));
      const lines = [identityHead(card), statusLine(card), seen?.el, runtimeSection(card)];
      el.append(...lines.filter((l): l is HTMLElement => Boolean(l)));
      if (seen) return { el, dispose: subscribeTimeSettings(seen.update) };
    }
  }
  return { el, dispose: () => {} };
}

export const addProfileStyles = (): void => addStyles(css);

const mounted = new WeakMap<HTMLElement, () => void>();

/** Shows the card in `el`, in place of what was mounted there. It has no box of its own. Mount again to change it. */
export function mountProfileCard(el: HTMLElement, props: ProfileCardProps): void {
  unmountProfileCard(el);
  addProfileStyles();
  const card = createCard(props);
  mounted.set(el, () => { card.dispose(); card.el.remove(); });
  el.append(card.el);
}

/** Removes it. Does nothing when nothing is mounted. */
export function unmountProfileCard(el: HTMLElement): void {
  const dispose = mounted.get(el);
  mounted.delete(el);
  dispose?.();
}
