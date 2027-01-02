// SPDX-License-Identifier: Apache-2.0
import '@voidable/ui';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  avatarColorKey, formatPresence, holdStateLabel, mountMention, mountProfileCard, unmountMention, unmountProfileCard,
  type IdentityCard, type PresenceInput, type ProfileCardProps,
} from '../src/library/profile';
import { formatFullTimestamp, formatLocalizedTimestamp } from '../src/time';

let el: HTMLElement;
beforeEach(() => { el = document.body.appendChild(document.createElement('div')); });
afterEach(() => {
  unmountProfileCard(el);
  unmountMention(el);
  document.body.replaceChildren();
  window.dispatchEvent(new CustomEvent('workfort:time-zone', { detail: null }));
  window.dispatchEvent(new CustomEvent('workfort:hour-cycle', { detail: null }));
});

const GREEN = { tone: 'online', dotColor: 'green' };
const YELLOW = { tone: 'away', dotColor: 'yellow' };
const GRAY = { tone: 'offline', dotColor: 'gray' };
const HOLDS = [
  ['accepted', 'Hold requested'], ['holding', 'Holding'], ['quiesced', 'Stopped'], ['partial', 'Partly stopped'],
  ['paused_unconfirmed', 'Paused, not confirmed'], ['released', 'Released'],
] as const;

describe('presence', () => {
  it.each<[PresenceInput['type'], boolean, string | undefined, string, object]>([
    ['agent', true, 'working', 'Working', GREEN],
    ['agent', true, 'active', 'Working', GREEN],
    ['agent', true, 'idle', 'Idle', YELLOW],
    ['agent', true, '', 'Idle', YELLOW],
    ['agent', true, undefined, 'Idle', YELLOW],
    ['agent', true, 'waking', 'Idle', YELLOW],
    ['agent', true, 'something-new', 'Idle', YELLOW],
    ['agent', false, 'waking', 'Waking', GRAY],
    ['agent', false, 'working', 'Offline', GRAY],
    ['agent', false, '', 'Offline', GRAY],
    ['service', true, '', 'Online', GREEN],
    ['service', true, 'idle', 'Online', GREEN],
    ['service', false, 'idle', 'Offline', GRAY],
    ['user', true, 'idle', 'Away', YELLOW],
    ['user', true, 'active', 'Online', GREEN],
    ['user', true, '', 'Online', GREEN],
    ['user', false, 'idle', 'Offline', GRAY],
    ['user', false, 'waking', 'Offline', GRAY],
  ])('of a(n) %s with online %s and state %j is %s', (type, online, state, label, look) => {
    expect(formatPresence({ type, online, state })).toEqual({ label, ...look });
  });

  it.each(HOLDS)('of an agent on hold (%s) is %s, whatever else it says', (holdState, label) => {
    expect(holdStateLabel(holdState)).toBe(label);
    for (const online of [true, false]) expect(formatPresence({ type: 'agent', online, state: 'working', holdState })).toEqual({ label, ...YELLOW });
  });

  it('shows an unknown hold as it is, and no hold for an empty one', () => {
    expect(holdStateLabel('constructor')).toBe('constructor');
    expect(formatPresence({ type: 'agent', online: true, state: 'working', holdState: ' ' })?.label).toBe('Working');
  });

  it('is nothing when nothing is known', () => {
    expect(formatPresence(null)).toBeNull();
    expect(formatPresence(undefined)).toBeNull();
  });
});

const agent: IdentityCard = { type: 'agent', username: 'archive-dev', presence: { online: true, state: 'working' } };
const show = (props: ProfileCardProps) => { mountProfileCard(el, props); return el.querySelector('.wf-profile')!; };
/** The text of each line of the card, those beside the avatar first. The avatar draws its initials later. */
const lines = () => [...el.querySelectorAll('.wf-profile-who > *, .wf-profile > :not(:has(> .wf-profile-who))')].map((line) => line.textContent);
const rows = () => [...el.querySelectorAll('dl > div')].map((row) => [...row.children].map((cell) => cell.textContent));
const avatar = () => el.querySelector<HTMLElement>('void-avatar')!;
/** The state's dot, which the avatar has too. */
const dot = () => {
  const status = el.querySelector('void-status-dot')?.getAttribute('status');
  expect(el.querySelector('void-avatar')?.getAttribute('status') ?? undefined).toBe(status);
  return status;
};

describe('the card', () => {
  it('shows an agent from top to bottom', () => {
    const lastSeen = '2025-12-14T15:30:00Z';
    show({
      ...agent, heldHandle: 'archive', workItem: 'wi_12', lastSeen,
      recorded: {
        model: 'm', resolvedModel: 'm-1', requestedModel: 'm-large', provider: 'acme', account: 'team-a',
        harness: 'acp', harnessVersion: '1.2', runtime: 'vm', adjutantVersion: '0.9',
      },
      live: { model: 'm-2', account: 'team-b' },
    });
    expect(lines()).toEqual([
      'archive-devagent', 'Workingwi_12', 'Holds @archive', `Last seen ${formatLocalizedTimestamp(lastSeen)}`,
      expect.stringMatching(/^When this message was sent.*Currently: m-2$/),
    ]);
    expect(dot()).toBe('online');
    expect(el.querySelector('.wf-profile-presence code')!.textContent).toBe('wi_12');
    expect(el.querySelector('time')!.getAttribute('datetime')).toBe(lastSeen);
    expect(el.querySelector('time')!.title).toBe(formatFullTimestamp(lastSeen));
    expect(rows()).toEqual([
      ['Model', 'm-1'], ['Requested', 'm-large'], ['Provider', 'acme'], ['Account', 'team-a'], ['Harness', 'acp 1.2'], ['Runtime', 'vm (Adjutant 0.9)'],
    ]);
    expect(el.textContent).not.toMatch(/team-b|—/);
  });

  it('shows what runs now when the message recorded nothing, without the account', () => {
    show({ ...agent, live: { model: 'm-2', requestedModel: 'm-2', account: 'team-b' } });
    expect(el.querySelector('.wf-profile-runtime')!.textContent).toBe('CurrentModelm-2');
    show({ ...agent, live: { account: 'team-b' } });
    expect(el.querySelector('.wf-profile-runtime')).toBeNull();
    show({ ...agent, recorded: { model: 'm-2' }, live: { resolvedModel: 'm-2' } });
    expect(el.textContent).not.toContain('Currently');
  });

  it.each<[string, IdentityCard['recorded'], IdentityCard['live'], string | undefined]>([
    ['both changed', { model: 'm-1', requestedModel: 'small' }, { model: 'm-2', requestedModel: 'large' }, 'Currently: m-2, requested large'],
    ['only the model changed', { model: 'm-1', requestedModel: 'large' }, { model: 'm-2', requestedModel: 'large' }, 'Currently: m-2'],
    ['only the request changed', { model: 'm-1', requestedModel: 'small' }, { model: 'm-1', requestedModel: 'large' }, 'Currently: m-1, requested large'],
    ['the request is new and the model unknown', { model: 'm-1' }, { requestedModel: 'large' }, 'Currently: requested large'],
    ['it runs what was asked for', { model: 'm-1', requestedModel: 'large' }, { model: 'm-1', requestedModel: 'm-1' }, undefined],
    ['nothing changed', { model: 'm-1', requestedModel: 'large' }, { model: 'm-1', requestedModel: 'large' }, undefined],
    ['nothing is known about now', { model: 'm-1', requestedModel: 'large' }, null, undefined],
  ])('says what runs now when %s', (_, recorded, live, want) => {
    show({ ...agent, recorded, live });
    expect(el.textContent!.match(/Currently: .*$/)?.[0]).toBe(want);
  });

  it('has no state line when presence isn’t known, and no "Last seen" without a time', () => {
    show({ type: 'agent', username: 'archive-dev', presence: null, workItem: 'wi_12', lastSeen: 'soon' });
    expect(lines()).toEqual(['archive-devagent']);
    expect(dot()).toBeUndefined();
  });

  it.each([
    [{ online: true }, 'online'], [{ online: true, state: 'idle' }, 'away'], [{ online: false }, 'offline'], [null, null],
  ])('has a large avatar, and for presence %j the state %j on it', (presence, status) => {
    show({ type: 'user', username: 'mara', avatarUrl: '/mara.png', presence });
    expect(avatar().getAttribute('size')).toBe('lg');
    expect(avatar().getAttribute('status')).toBe(status);
    expect(avatar().getAttribute('aria-hidden')).toBe('true');
    expect(avatar().nextElementSibling!.className).toBe('wf-profile-who');
  });

  it('shows who holds a role beside the avatar when presence isn’t known', () => {
    show({ ...agent, presence: null, heldHandle: '@archive' });
    expect(lines()).toEqual(['archive-devagent', 'Holds @archive']);
  });

  it.each<[string, Partial<IdentityCard>, string[] | undefined]>([
    ['an emoji and a phrase', { statusEmoji: ' 🤒 ', statusText: ' Out sick ' }, ['🤒', 'Out sick']],
    ['only an emoji', { statusEmoji: '🤒', statusText: ' ' }, ['🤒']],
    ['only a phrase', { statusEmoji: null, statusText: 'Out sick' }, ['Out sick']],
    ['empty ones', { statusEmoji: ' ', statusText: '' }, undefined],
    ['none', {}, undefined],
  ])('shows the status somebody set, above "Last seen", with %s', (_, status, want) => {
    const lastSeen = '2025-12-14T15:30:00Z';
    show({ type: 'user', username: 'mara', presence: { online: false }, lastSeen, ...status });
    const row = el.querySelector('.wf-profile-status');
    expect(row ? [...row.children].map((part) => part.textContent) : undefined).toEqual(want);
    expect(lines()).toEqual(['marauser', 'Offline', ...(want ? [want.join('')] : []), `Last seen ${formatLocalizedTimestamp(lastSeen)}`]);
  });

  describe('with a picture as the emoji of the status', () => {
    const person: IdentityCard = { type: 'user', username: 'mara', statusText: 'Out sick' };
    const row = () => el.querySelector('.wf-profile-status');
    const image = () => el.querySelector<HTMLImageElement>('.wf-profile-status img');
    const fail = () => image()!.dispatchEvent(new Event('error'));

    it('shows it in place of the emoji, hidden from a screen reader', () => {
      show({ ...person, statusEmoji: '🎉', statusEmojiUrl: ' https://chat.example/party.gif ' });
      expect(image()!.getAttribute('src')).toBe('https://chat.example/party.gif');
      expect(image()!.getAttribute('alt')).toBe('');
      expect(image()!.getAttribute('aria-hidden')).toBe('true');
      expect(el.querySelector('picture')).toBeNull();
      expect(row()!.textContent).toBe('Out sick');
      show({ type: 'user', username: 'mara', statusEmojiUrl: '/party.gif' });
      expect(image()!.getAttribute('src')).toBe('/party.gif');
      expect(row()!.children).toHaveLength(1);
    });

    it('shows the still one to somebody who wants less motion', () => {
      show({ ...person, statusEmojiUrl: '/party.gif', statusEmojiStillUrl: '/party still.png' });
      const source = el.querySelector('.wf-profile-status picture > source')!;
      expect(source.getAttribute('media')).toBe('(prefers-reduced-motion: reduce)');
      expect(source.getAttribute('srcset')).toBe('/party%20still.png');
      expect(source.nextElementSibling).toBe(image());
      show({ ...person, statusEmojiStillUrl: '/party.png' });
      expect(image()).toBeNull();
    });

    it.each([undefined, '/party.png'])('shows the emoji when it doesn’t load (still: %s)', (statusEmojiStillUrl) => {
      show({ ...person, statusEmoji: '<b>🎉</b>', statusEmojiUrl: '/gone.gif', statusEmojiStillUrl });
      fail();
      expect(el.querySelector('img, picture, b')).toBeNull();
      expect([...row()!.children].map((part) => part.textContent)).toEqual(['<b>🎉</b>', 'Out sick']);
    });

    it('leaves nothing of it when it doesn’t load and there is no emoji', () => {
      show({ ...person, statusEmojiUrl: '/gone.gif', statusEmojiStillUrl: '/gone.png' });
      fail();
      expect([...row()!.children].map((part) => part.textContent)).toEqual(['Out sick']);
      show({ type: 'user', username: 'mara', statusEmojiUrl: '/gone.gif' });
      fail();
      expect(row()).toBeNull();
    });

    it.each([
      'javascript:alert(1)', ' JavaScript:alert(1)', 'java\nscript:alert(1)', 'data:image/svg+xml,<svg/>', 'blob:https://a.example/1',
      'file:///etc/passwd', 'https://', ' ',
    ])('takes no picture from %j', (url) => {
      show({ ...person, statusEmoji: '🎉', statusEmojiUrl: url });
      expect(image()).toBeNull();
      expect(row()!.textContent).toBe('🎉Out sick');
      show({ ...person, statusEmojiUrl: '/party.gif', statusEmojiStillUrl: url });
      expect(image()).not.toBeNull();
      expect(el.querySelector('source')).toBeNull();
      show({ type: 'user', username: 'mara', statusEmojiUrl: url });
      expect(row()).toBeNull();
    });
  });

  it('has no "Last seen" for somebody who shows as offline', () => {
    const person: IdentityCard = { type: 'user', username: 'mara', presence: { online: false }, statusText: 'Out sick', lastSeen: '2025-12-14T15:30:00Z' };
    show({ ...person, hideLastSeen: true });
    expect(lines()).toEqual(['marauser', 'Offline', 'Out sick']);
    expect(el.querySelector('time')).toBeNull();
    show({ ...person, hideLastSeen: false });
    expect(el.querySelector('time')).not.toBeNull();
  });

  it.each(HOLDS)('shows a hold (%s) with a yellow dot', (holdState, label) => {
    show({ ...agent, presence: { online: true, state: 'working', holdState } });
    expect(el.querySelector('.wf-profile-presence')!.textContent).toBe(label);
    expect(dot()).toBe('away');
  });

  it('shows a person with their picture, or initials on their colour when there is none or it doesn’t load', async () => {
    const person: IdentityCard = { type: 'user', username: 'mara', displayName: 'Mara Lind', presence: { online: true, state: 'idle' }, live: { model: 'm' } };
    show({ ...person, avatarUrl: '/mara.png' });
    expect(lines()).toEqual(['Mara Linduser', 'Away']);
    await vi.waitFor(() => expect(avatar().querySelector('img')!.getAttribute('src')).toBe('/mara.png'));
    avatar().querySelector('img')!.dispatchEvent(new Event('error'));
    await vi.waitFor(() => expect(avatar().textContent).toBe('ML'));
    expect(avatar().getAttribute('data-void-color')).toMatch(/^[1-8]$/);
    show({ type: 'user', username: '@mara' });
    await vi.waitFor(() => expect(avatar().textContent).toBe('MA'));
    expect(el.querySelector('.wf-profile-name')!.textContent).toBe('mara');
  });

  it('gives somebody the same colour with and without their name beside the avatar', async () => {
    for (const username of ['mara', '@mara', ' mara ']) expect(avatarColorKey(username)).toBe('mara');
    const colors = new Set<string | null>();
    for (const displayName of ['Mara Lind', null]) {
      show({ type: 'user', username: 'mara', displayName });
      const beside = el.querySelector('void-avatar')!;
      expect(beside.getAttribute('color')).toBe('auto');
      expect(beside.getAttribute('color-key')).toBe('mara');
      expect(beside.getAttribute('alt')).toBe('');
      expect(beside.getAttribute('aria-hidden')).toBe('true');
      const alone = document.createElement('void-avatar');
      // Another name for screen readers must not matter.
      for (const [name, value] of Object.entries({ color: 'auto', 'color-key': avatarColorKey('mara'), alt: 'Mara, on call', initials: 'X' })) alone.setAttribute(name, value);
      document.body.append(alone);
      await vi.waitFor(() => expect(alone.getAttribute('data-void-color')).toMatch(/^[1-8]$/));
      expect(beside.getAttribute('data-void-color')).toBe(alone.getAttribute('data-void-color'));
      colors.add(alone.getAttribute('data-void-color'));
    }
    // Nor does a new display name.
    expect(colors.size).toBe(1);
  });

  it.each([['agent', 'agent', 'info'], ['service', 'bot', 'warning'], ['user', 'user', null]] as const)('marks a(n) %s as %j', (type, label, color) => {
    show({ type, username: 'tide' });
    const badge = el.querySelector('.wf-profile-name + void-badge')!;
    expect(badge.textContent).toBe(label);
    expect(badge.getAttribute('color')).toBe(color);
  });

  it.each<[ProfileCardProps, string[]]>([
    [{ kind: 'unheld', handle: '@archive' }, ['archive', 'Nobody holds this role right now']],
    [{ kind: 'group', handle: 'night-crew', memberCount: 6 }, ['night-crew', '6 members']],
    [{ kind: 'group', handle: 'night-crew', label: 'Night crew', memberCount: 1 }, ['Night crew', '1 member']],
    [{ kind: 'group', handle: 'night-crew', memberCount: 0 }, ['night-crew', '0 members']],
    [{ kind: 'unknown', name: '@nobody' }, ['nobody', 'No details available']],
  ])('has two lines and no state for %j', (props, want) => {
    show(props);
    expect(lines()).toEqual(want);
    expect(dot()).toBeUndefined();
  });

  it('puts names and statuses in as text', () => {
    show({ ...agent, displayName: '<img src=x>', workItem: '<b>1</b>', statusEmoji: '<i>!</i>', statusText: '<script>1</script>' });
    expect(el.querySelector('.wf-profile-name')!.textContent).toBe('<img src=x>');
    expect(el.querySelector('.wf-profile-status')!.textContent).toBe('<i>!</i><script>1</script>');
    expect(el.querySelector('b, i, script, .wf-profile-name img')).toBeNull();
  });

  it('follows the host’s time zone and hour format until it is unmounted', () => {
    const lastSeen = '2026-12-14T21:30:00Z';
    show({ ...agent, lastSeen });
    const time = el.querySelector('time')!;
    window.dispatchEvent(new CustomEvent('workfort:time-zone', { detail: { offsets: [{ fromUtcMs: 0, offsetMinutes: -360 }] } }));
    window.dispatchEvent(new CustomEvent('workfort:hour-cycle', { detail: { hourCycle: 'h23' } }));
    expect(time.textContent).toContain('15:30');
    expect(time.title).toContain('15:30:00');
    window.dispatchEvent(new CustomEvent('workfort:hour-cycle', { detail: { hourCycle: 'h12' } }));
    expect(time.textContent).toMatch(/3:30\sPM/);
    unmountProfileCard(el);
    expect(el.childNodes).toHaveLength(0);
    window.dispatchEvent(new CustomEvent('workfort:time-zone', { detail: { offsets: [{ fromUtcMs: 0, offsetMinutes: 0 }] } }));
    expect(time.textContent).toMatch(/3:30\sPM/);
  });
});

describe('the mention', () => {
  const button = () => el.querySelector('button')!;
  const hover = () => el.querySelector('void-hover-card')!;
  const opened = () => vi.waitFor(() => { expect(hover().open).toBe(true); expect(button().getAttribute('aria-describedby')).toBe(el.querySelector('void-hover-card-content')!.id); });
  const closed = () => vi.waitFor(() => { expect(hover().open).toBe(false); expect(el.querySelector('.wf-profile')).toBeNull(); });
  const mention = (isSelf = false) => mountMention(el, { name: 'archive', isSelf, profile: { ...agent, heldHandle: 'archive' } });

  it('is a button with the name, never underlined, and marked when it is the reader', () => {
    mention();
    expect(button().textContent).toBe('@archive');
    expect(button().type).toBe('button');
    for (const type of ['pointerenter', 'mouseover']) button().dispatchEvent(new MouseEvent(type, { bubbles: true }));
    expect(getComputedStyle(button()).textDecoration).toMatch(/^none/);
    const pill = el.querySelector('.wf-mention')!;
    expect(pill.hasAttribute('data-self')).toBe(false);
    mention(true);
    expect(el.querySelector('.wf-mention')).toBe(pill);
    expect(pill.hasAttribute('data-self')).toBe(true);
  });

  it('opens its card with a click, and closes it with Escape or a press outside', async () => {
    mention();
    expect(el.querySelector('.wf-profile')).toBeNull();
    for (const close of [
      () => document.body.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true })),
      () => document.body.dispatchEvent(new MouseEvent('pointerdown', { bubbles: true, composed: true })),
    ]) {
      button().click();
      await opened();
      expect(lines()).toEqual(['archive-devagent', 'Working', 'Holds @archive']);
      el.querySelector('.wf-profile')!.dispatchEvent(new MouseEvent('pointerdown', { bubbles: true, composed: true }));
      expect(hover().open).toBe(true);
      close();
      await closed();
      expect(button().hasAttribute('aria-describedby')).toBe(false);
    }
  });

  it('opens its card on focus and on hover', async () => {
    mention();
    button().focus();
    await opened();
    button().blur();
    await closed();
    button().dispatchEvent(new MouseEvent('mouseover', { bubbles: true }));
    await opened();
  });

  it('keeps an open card open when it is mounted again, with the new details', async () => {
    mention();
    button().click();
    await opened();
    mountMention(el, { name: 'archive', profile: { ...agent, presence: { online: false } } });
    expect(hover().open).toBe(true);
    expect(lines()).toEqual(['archive-devagent', 'Offline']);
  });

  it('leaves nothing behind', async () => {
    mention();
    button().click();
    await opened();
    unmountMention(el);
    expect(el.childNodes).toHaveLength(0);
    unmountMention(el);
  });

  it('keeps a click on the card from what it is in', async () => {
    const row = vi.fn();
    el.addEventListener('click', row);
    mention();
    button().click();
    await opened();
    row.mockClear();
    el.querySelector<HTMLElement>('.wf-profile')!.click();
    expect(row).not.toHaveBeenCalled();
  });
});
