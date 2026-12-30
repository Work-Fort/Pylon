/** What the editor's markup becomes with Voidable's own elements, which the other tests of the source leave undefined. */
import '@voidable/ui';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { flush } from 'solid-js';
import { answerRead, BASE, FORT, serviceEntry } from './fixture';
import { mount, unmount } from '../src/access/mount';

let el: HTMLElement;
const until = (check: () => void) => vi.waitFor(() => { flush(); check(); }, { timeout: 3000 });
const show = async () => {
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url === `/forts/${FORT}/api/services`) return Response.json({ services: [serviceEntry] });
    if (init?.method === 'POST' && url === `${BASE}/validate`) return Response.json({ report: { valid: true } });
    const body = (init?.method ?? 'GET') === 'GET' ? answerRead(url, true) : undefined;
    return body ? Response.json(body) : new Response('no such route', { status: 404 });
  }));
  el = document.createElement('div');
  document.body.append(el);
  mount(el, { fort: FORT, service: 'archive', directoryService: 'directory' });
  await until(() => expect(el.textContent).toContain('Can use'));
};

afterEach(() => { unmount(el); el.remove(); vi.unstubAllGlobals(); });

describe('the picker of people, agents and teams', () => {
  it('describes its field while there is something to say, and picks a match with the keyboard', async () => {
    await show();
    const press = (name: string) => [...document.querySelectorAll('void-button')].find((b) => b.textContent?.trim() === name)!
      .dispatchEvent(new CustomEvent('void-click'));
    const picker = () => document.querySelector('.holder-picker')!;
    press('Add access');
    await until(() => expect(picker()).toBeTruthy());
    press('Change');
    /** What a screen reader says after the field's name. */
    const described = () => (picker().querySelector('input')!.getAttribute('aria-describedby') ?? '').split(' ').filter(Boolean)
      .map((id) => document.getElementById(id)?.textContent);
    const type = (value: string) => { picker().querySelector('void-input')!.dispatchEvent(new CustomEvent('void-input', { detail: { value } })); };
    await until(() => expect(described()).toEqual([expect.stringMatching(/^Type a name to search [\d,]+\.$/)]));
    type('nobody-at-all');
    await until(() => expect(described()).toEqual(['Nobody matches “nobody-at-all”.']));
    type('ada chen');
    await until(() => expect(described()).toEqual([]));
    expect(picker().querySelector('void-field-helper')).toBeNull();
    type('a');
    await until(() => expect(described()).toEqual([expect.stringMatching(/^5 of [\d,]+ matches\. Keep typing to narrow it down\.$/)]));

    const row = picker().querySelector<HTMLElement>('void-list-item')!;
    expect(row.getAttribute('role')).toBe('button');
    expect(row.tabIndex).toBe(0);
    row.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
    await until(() => expect(picker().querySelector('.chosen')).toBeTruthy());
  }, 20_000);
});
