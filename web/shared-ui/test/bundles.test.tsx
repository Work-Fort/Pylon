import { afterEach, describe, expect, it, vi } from 'vitest';
import { flush } from 'solid-js';
import { mount, unmount } from '../src/access/mount';
import { answerRead, bundleBody, bundlesBody, EXPLICIT, FORT, HIVE, PEOPLE_AND_AGENTS, serviceEntry } from './fixture';

let el: HTMLElement;
let dispose: () => void;
let calls: string[];

/** Hive with 1,200 people and agents. `one` answers the read of a single bundle. */
function show(initial: string, one: (name: string) => Response | Promise<Response>) {
  calls = [];
  vi.stubGlobal('fetch', vi.fn(async (input: string, init?: RequestInit) => {
    calls.push(`${init?.method ?? 'GET'} ${input}`);
    const single = input.split(`${HIVE}/policy/bundles/`)[1];
    if (single) return one(single);
    if (input === `/forts/${FORT}/api/services`) return Response.json({ services: [serviceEntry] });
    const body = answerRead(input);
    return body ? Response.json(body) : new Response(null, { status: 404 });
  }));
  el = document.createElement('div');
  document.body.append(el);
  mount(el, { view: 'bundles', fort: FORT, bundle: initial, directoryService: 'directory' });
  dispose = () => unmount(el);
}
const as = (canReplace: boolean) => (name: string) => Response.json(bundleBody(name, canReplace));
const until = (check: () => void) => vi.waitFor(() => { flush(); check(); }, { timeout: 5000 });
const text = () => el.textContent!;
const buttons = (label: RegExp) => [...el.querySelectorAll('void-button')].filter((b) => label.test(b.getAttribute('aria-label') ?? b.textContent!));
const boxes = () => [...el.querySelectorAll('void-checkbox')] as Array<HTMLElement & { disabled: boolean }>;
const find = (who: string) => el.querySelector('void-input')!.dispatchEvent(new CustomEvent('void-input', { detail: { value: who } }));
const pick = (name: string) => el.querySelector('void-tree')!.dispatchEvent(new CustomEvent('void-select', { detail: { value: name } }));
const offersNothing = () => {
  expect(buttons(/^(Give to|Remove)/)).toHaveLength(0);
  expect(boxes().length).toBeGreaterThan(0);
  expect(boxes().every((b) => b.disabled)).toBe(true);
};

afterEach(() => { dispose(); el.remove(); vi.unstubAllGlobals(); });

describe('a bundle the caller may change', () => {
  it('offers every change', async () => {
    show('service-admin', as(true));
    await until(() => expect(buttons(/^Remove from/).length).toBeGreaterThan(0));
    expect(PEOPLE_AND_AGENTS).toBe(1200);
    expect(buttons(new RegExp(`^Remove ${EXPLICIT}$`))).toHaveLength(1);
    expect(boxes().some((b) => !b.disabled)).toBe(true);
    expect(text()).not.toContain('but not change it');
    find('kaia ito');
    await until(() => expect(buttons(/^Give to kaia-ito$/)).toHaveLength(1));
  });
});

describe('a bundle the caller may not change', () => {
  it.each([
    ['can_replace is false', (name: string) => Response.json({ ...bundleBody(name, false), can_replace: false })],
    ['can_replace is missing', as(false)],
  ])('is read-only when %s', async (_, one) => {
    show('service-admin', one);
    await until(() => expect(text()).toContain('bundle and what it allows, but not change it.'));
    expect(el.querySelectorAll('void-banner')).toHaveLength(1);
    offersNothing();
    expect(text()).toContain('Archive: Act for another person');
    expect(text()).not.toContain('You can remove it.');
    find('kaia ito');
    await until(() => expect(text()).toContain('kaia-ito'));
    offersNothing();
    expect(calls.every((c) => c.startsWith('GET'))).toBe(true);
  });

  it('is read-only, and says why, when Hive can’t answer', async () => {
    show('reader', () => new Response(null, { status: 503 }));
    await until(() => expect(text()).toContain('Teams couldn’t say whether you can change this bundle'));
    offersNothing();
  });

  it('offers nothing before Hive has answered', async () => {
    show('reader', () => new Promise<Response>(() => {}));
    await until(() => expect(boxes().length).toBeGreaterThan(0));
    offersNothing();
    expect(el.querySelectorAll('void-banner')).toHaveLength(0);
  });

  it('doesn’t lend its answer to the next bundle', async () => {
    show('reader', (name) => as(name === 'reader')(name));
    await until(() => expect(buttons(/^Remove from/).length).toBeGreaterThan(0));
    pick('service-admin');
    flush();
    offersNothing();
    await until(() => expect(text()).toContain('but not change it.'));
    offersNothing();
    pick('reader');
    await until(() => expect(buttons(/^Remove from/).length).toBeGreaterThan(0));
    expect(text()).not.toContain('but not change it.');
  });
});

describe('the list of bundles', () => {
  const entry = (name: string) => el.querySelector(`void-tree-item[value="${name}"]`)!;
  it('shows every bundle with its description and how many have it, next to the one that is open', async () => {
    show('reader', as(true));
    await until(() => expect(text()).toContain('A change here reaches'));
    for (const b of bundlesBody.bundles) {
      expect(entry(b.name).textContent).toContain(b.label);
      expect(entry(b.name).textContent).toContain(b.description);
    }
    expect(entry('service-admin').querySelector('void-tree-item-meta')!.textContent).toMatch(/^\d+ teams, people and agents$/);
    expect(el.querySelector('.people-detail h2')!.textContent).toBe('Reader');
    pick('service-admin');
    await until(() => expect(el.querySelector('.people-detail h2')!.textContent).toBe('Service admin'));
    expect(text()).toContain('Given to');
    expect(text()).toContain('What it allows');
  });
  it('is one press away on a narrow screen, where a link opens its bundle', async () => {
    show('reader', as(true));
    await until(() => expect(el.querySelector('.people')).toBeTruthy());
    expect(el.querySelector('.people')!.hasAttribute('data-inside')).toBe(true);
    buttons(/^Back to the list$/)[0]!.dispatchEvent(new CustomEvent('void-click'));
    await until(() => expect(el.querySelector('.people')!.hasAttribute('data-inside')).toBe(false));
    pick('service-admin');
    await until(() => expect(el.querySelector('.people')!.hasAttribute('data-inside')).toBe(true));
  });
});

describe('creating a bundle', () => {
  // The page has no form for it, so whatever `can_create` says, or when it is missing, nothing offers it.
  it.each([true, false])('is not offered (bundle can be changed: %s)', async (canReplace) => {
    show('reader', as(canReplace));
    await until(() => expect(text()).toContain(canReplace ? 'A change here reaches' : 'but not change it.'));
    expect(buttons(/create|new bundle|add bundle/i)).toHaveLength(0);
  });
});
