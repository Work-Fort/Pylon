/**
 * Three rules of every WorkFort screen, checked on each part of the access editor with Voidable's own elements:
 * no line has more than four controls, every button has a border, and every control works from the keyboard. jsdom has no layout, so a line
 * is an element that puts its children side by side; the stylesheet's own rules stand for the narrow screen.
 */
import '@voidable/ui';
import { readdirSync, readFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { flush } from 'solid-js';
import { answerRead, FORT, machinesEntry, MACHINES_BASE, machinesReport, machinesSource, serviceEntry } from './fixture';
import { mount, unmount } from '../src/access/mount';

const MOST = 4;
let el: HTMLElement;
const until = (check: () => void) => vi.waitFor(() => { flush(); check(); }, { timeout: 5000 });
const all = (selector: string, from: ParentNode = document.body) => [...from.querySelectorAll<HTMLElement>(selector)];
const name = (e: Element) => e.getAttribute('aria-label') ?? e.textContent!.trim();
const button = (label: string) => all('void-button').find((b) => b.textContent!.trim() === label);
const press = async (label: string) => {
  await until(() => expect(button(label), label).toBeTruthy());
  button(label)!.dispatchEvent(new CustomEvent('void-click'));
  flush();
};
const tab = async (value: string) => {
  el.querySelector('void-tabs')!.dispatchEvent(new CustomEvent('void-change', { detail: { value } }));
  await until(() => expect(el.querySelector(`void-tabs-content[value=${value}]`)!.children.length).toBeGreaterThan(0));
};

async function show(props: { service?: string; view?: 'bundles'; bundle?: string }, ready: string) {
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url === `/forts/${FORT}/api/services`) return Response.json({ services: [serviceEntry, machinesEntry] });
    if (init?.method === 'POST') {
      return Response.json({ report: url.startsWith(MACHINES_BASE) ? machinesReport(JSON.parse(String(init.body)).draft) : { valid: true } });
    }
    const body = (init?.method ?? 'GET') === 'GET' ? answerRead(url, true) : undefined;
    return body ? Response.json(body) : new Response('no such route', { status: 404 });
  }));
  el = document.createElement('div');
  document.body.append(el);
  mount(el, { fort: FORT, directoryService: 'directory', ...props } as Parameters<typeof mount>[1]);
  await until(() => expect(el.textContent).toContain(ready));
}

/** Each part of the editor, with everything it can offer on screen. */
const PARTS: Array<[part: string, open: () => Promise<void>]> = [
  ['Access, with an unsaved change', async () => {
    await show({ service: 'archive' }, 'Can use');
    await press('Remove');
    await until(() => expect(button('Review and save')).toBeTruthy());
  }],
  ['Access, adding', async () => {
    await show({ service: 'archive' }, 'Can use');
    await press('Add access');
    await until(() => expect(all('void-dialog void-checkbox').length).toBeGreaterThan(0));
  }],
  ['Checker', async () => {
    await show({ service: 'archive' }, 'Can use');
    await tab('check');
    await until(() => expect(el.textContent).toContain('Everyone who can'));
  }],
  ['History', async () => {
    await show({ service: 'archive' }, 'Can use');
    await tab('history');
    await until(() => expect(all('void-list-item').length).toBeGreaterThan(1));
    all('void-list-item')[1]!.dispatchEvent(new CustomEvent('void-click'));
    await until(() => expect(button('Roll back to this version')).toBeTruthy());
  }],
  ['Source, with a problem', async () => {
    await show({ service: 'machines' }, 'Can use');
    await tab('source');
    el.querySelector('void-textarea')!.dispatchEvent(new CustomEvent('void-input', { detail: { value: machinesSource().replace('"limits"', '"limit"') } }));
    await press('Check for problems');
    await until(() => expect(document.body.textContent).toContain('Go to line'));
  }],
  ['Bundles', async () => {
    await show({ view: 'bundles', bundle: 'service-admin' }, 'Given to');
    await until(() => expect(button('Remove')).toBeTruthy());
  }],
];

afterEach(async () => {
  // Drafts outlive the page on purpose, so each test drops its own.
  if (button('Discard')) await press('Discard');
  unmount(el);
  el.remove();
  vi.unstubAllGlobals();
});

/** One of these is one control. A choice of a few counts as each of them, since that is what is on the line. */
const CONTROL = [
  'void-button', 'void-input', 'void-textarea', 'void-select', 'void-combobox', 'void-checkbox', 'void-radio', 'void-accordion-trigger',
  'void-tabs-trigger', 'void-segmented-control-item', 'void-dropdown-menu',
].join();
/** What puts its children side by side, on a wide screen at least. */
const LINE = [
  'void-tabs-list', 'void-segmented-control', 'void-actions', 'void-dialog-actions', 'void-row', '.between', '.filters', '.reason-end',
  '.change-bar', '.question', '.pair', 'void-card-header', 'void-card-footer', '.toolbar.filters',
].join();

describe('action bar max 4 controls', () => {
  it.each(PARTS)('%s', async (_, open) => {
    await open();
    const lines = all(LINE);
    expect(lines.length).toBeGreaterThan(0);
    const long = lines.map((l) => ({ line: l.className || l.localName, controls: all(CONTROL, l).map(name) })).filter((l) => l.controls.length > MOST);
    expect(long).toEqual([]);
    // Buttons outside those lines: a new kind of line can't slip past the list above.
    const crowded = [...new Set(all('void-button').map((b) => b.parentElement!))].filter((p) => p.querySelectorAll(':scope > void-button').length > MOST);
    expect(crowded).toEqual([]);
  }, 20_000);
});

describe('no borderless action buttons', () => {
  /** The looks that Voidable draws with an edge or a fill. Any other reads as loose text beside a real button. */
  const BORDERED = ['outline', 'filled'];

  it.each(PARTS)('%s: every button has a border', async (_, open) => {
    await open();
    const buttons = all('void-button');
    expect(buttons.length).toBeGreaterThan(0);
    const bare = buttons.filter((b) => !BORDERED.includes((b as HTMLElement & { variant?: string }).variant ?? '')).map(name);
    expect(bare).toEqual([]);
  }, 20_000);

  it('no part of the editor asks for a ghost button, also where the parts above do not reach', () => {
    const files = readdirSync('src/access').filter((f) => f.endsWith('.tsx'));
    expect(files.length).toBeGreaterThan(0);
    expect(files.filter((f) => /['"`]ghost['"`]/.test(readFileSync(`src/access/${f}`, 'utf8')))).toEqual([]);
  });
});

describe('a count and its bar are one thing', () => {
  const css = readFileSync('src/access/access.css', 'utf8');

  it.each(PARTS.filter(([part]) => ['Checker', 'Access, with an unsaved change', 'Bundles'].includes(part)))('%s: the bar is in the accent colour and beside its count, not a divider', async (_, open) => {
    await open();
    const bars = all('void-progress');
    expect(bars.length).toBeGreaterThan(0);
    for (const bar of bars) {
      // Voidable's default is the primary accent: how much is used. Blue (`info`) means new.
      expect(bar.getAttribute('color')).toBe('default');
      expect(bar.parentElement!.className).toBe('measure');
      expect(bar.previousElementSibling!.textContent).toMatch(/[\d,]+ of [\d,]+/);
    }
  }, 20_000);

  it('Bundles: every service has a bar that matches its "X of Y allowed"', async () => {
    await show({ view: 'bundles', bundle: 'service-admin' }, 'Given to');
    await until(() => expect(all('void-accordion-trigger').length).toBeGreaterThan(1));
    for (const trigger of all('void-accordion-trigger')) {
      const [bar, ...more] = all('void-progress', trigger) as Array<HTMLElement & { value: number; max: number }>;
      expect(more).toEqual([]);
      expect(bar, name(trigger)).toBeTruthy();
      expect(bar!.previousElementSibling!.textContent).toBe(`${bar!.value} of ${bar!.max} allowed`);
    }
  }, 20_000);

  it('the bar has a width of its own, so it never runs across the card', () => {
    const rule = css.match(/\.measure > void-progress \{([^}]*)\}/)?.[1] ?? '';
    expect(rule).toMatch(/flex: none;/);
    expect(rule).toMatch(/[^-]inline-size: \d+rem;/);
    // Shorter still in a service's row, on wide and narrow screens.
    const rows = [...css.matchAll(/\.trigger > \.measure > void-progress \{([^}]*)\}/g)].map((m) => m[1]);
    expect(rows).toHaveLength(2);
    for (const row of rows) expect(row).toMatch(/^ inline-size: \d+rem; $/);
  });
});

describe('keyboard and touch reachability', () => {
  const focusable = (e: HTMLElement) => e.tabIndex >= 0 && !e.hasAttribute('disabled');
  /** The control itself, or the native one that it wraps. */
  const stops = (e: HTMLElement) => [e, ...all('input, select, textarea, button, [tabindex]', e)].filter(focusable);
  const off = (e: HTMLElement) => (e as HTMLElement & { disabled?: boolean }).disabled === true;

  it.each(PARTS)('%s: every control has a name and a place in the tab order', async (_, open) => {
    await open();
    const single = all('void-button, void-input, void-textarea, void-select, void-combobox, void-checkbox, void-accordion-trigger, void-list-item[interactive]')
      .filter((e) => !off(e));
    expect(single.length).toBeGreaterThan(0);
    await until(() => expect(single.filter((e) => !stops(e).length).map((e) => `${e.localName}: ${name(e)}`)).toEqual([]));
    expect(all('void-button').filter((b) => !name(b))).toEqual([]);
    // One stop for the whole group, and the arrow keys inside it.
    const groups = all('void-tabs-list, void-segmented-control, void-tree');
    await until(() => expect(groups.filter((g) => all('[role=tab], [role=radio], [role=treeitem]', g).filter(focusable).length !== 1).map((g) => g.localName)).toEqual([]));
  }, 20_000);

  it.each(['Enter', ' '])('a button works with the key "%s"', async (key) => {
    await show({ service: 'archive' }, 'Can use');
    const add = button('Add access')!;
    add.focus();
    expect(document.activeElement).toBe(add);
    for (const type of ['keydown', 'keyup']) add.dispatchEvent(new KeyboardEvent(type, { key, bubbles: true, cancelable: true }));
    await until(() => expect(document.querySelector('void-dialog')).toBeTruthy());
  }, 20_000);

  it('a narrow screen can go to a person and back, and keeps the save buttons on one line', () => {
    const css = readFileSync('src/access/access.css', 'utf8');
    const narrow = css.slice(css.indexOf('@media (max-width: 48rem)'));
    // 24px at least, and no less than Voidable's own height with the touch interface.
    expect(css).toMatch(/void-segmented-control-item \{\s*min-block-size: max\(24px, var\(--void-control-least, 0px\)/);
    expect(narrow).toMatch(/\.people-back \{ display: block; \}/);
    expect(narrow).toMatch(/\.change-bar \{ flex-wrap: wrap;/);
    expect(narrow).toMatch(/\.change-bar void-actions \{ flex-wrap: nowrap;/);
  });
});
