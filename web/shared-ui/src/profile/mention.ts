// SPDX-License-Identifier: Apache-2.0
/** A name in text that opens its profile card. Plain DOM with the look of Voidable's `void-mention`. */
import type { VoidElementTagNameMap } from '@voidable/ui/types/elements';
import { addProfileStyles, createCard, type ProfileCardProps } from './card';
import { at, h } from './dom';

export interface MentionProps {
  /** The name as it was mentioned, with or without `@`: a username, a role or a group. */
  name: string;
  /** It is the reader: shown in the stronger colour. */
  isSelf?: boolean;
  /** For a role, this is the card of who holds it. */
  profile: ProfileCardProps;
}

interface Mounted { update: (props: MentionProps) => void; dispose: () => void }

let lastId = 0;

function create(el: HTMLElement): Mounted {
  const id = `wf-profile-${++lastId}`;
  const button = h('button', { type: 'button' });
  const pill = h('span', { class: 'wf-mention' }, button);
  const content = h('void-hover-card-content', { id });
  const hover = h('void-hover-card', { class: 'wf-mention-card', side: 'bottom', align: 'start' },
    h('void-hover-card-trigger', {}, pill), content) as VoidElementTagNameMap['void-hover-card'];

  let profile: ProfileCardProps | undefined;
  let card: ReturnType<typeof createCard> | undefined;
  const empty = () => { card?.dispose(); card?.el.remove(); card = undefined; };
  const fill = () => {
    if (card || !profile) return;
    card = createCard(profile);
    content.append(card.el);
  };
  const close = () => { hover.open = false; };
  const pressedOutside = (event: Event) => { if (!event.composedPath().includes(hover)) close(); };
  const escape = (event: KeyboardEvent) => { if (event.key === 'Escape') close(); };
  const listen = (on: boolean) => {
    const change = on ? 'addEventListener' : 'removeEventListener';
    document[change]('pointerdown', pressedOutside, true);
    document[change]('keydown', escape as EventListener);
  };

  // A text can have hundreds of mentions, so a card is only made when it may open, and before it is placed.
  button.addEventListener('pointerenter', fill);
  button.addEventListener('focus', fill);
  // Safari doesn't focus a button that is clicked, and a finger doesn't hover.
  button.addEventListener('click', () => { fill(); hover.open = true; });
  hover.addEventListener('void-open', () => { fill(); listen(true); button.setAttribute('aria-describedby', id); });
  hover.addEventListener('void-close', () => { empty(); listen(false); button.removeAttribute('aria-describedby'); });
  // The mention can be in a link or a row that opens something: a click on its card must not.
  content.addEventListener('click', (event) => { event.preventDefault(); event.stopPropagation(); });
  el.append(hover);

  return {
    update(props) {
      button.textContent = at(props.name);
      pill.toggleAttribute('data-self', Boolean(props.isSelf));
      profile = { ...props.profile };
      if (card) { empty(); fill(); }
    },
    dispose() { listen(false); empty(); hover.remove(); },
  };
}

const mounted = new WeakMap<HTMLElement, Mounted>();

/** Shows the mention in `el`, an inline element such as a `<span>`. Mount again to change it: an open card stays open. */
export function mountMention(el: HTMLElement, props: MentionProps): void {
  addProfileStyles();
  let mention = mounted.get(el);
  if (!mention) mounted.set(el, (mention = create(el)));
  mention.update(props);
}

/** Removes it and its card. Does nothing when nothing is mounted. */
export function unmountMention(el: HTMLElement): void {
  const mention = mounted.get(el);
  mounted.delete(el);
  mention?.dispose();
}
