// SPDX-License-Identifier: Apache-2.0
/**
 * What both builds have to do, through their public boundary alone: the entry
 * that Pylon serves and the npm package run exactly these tests, against a
 * synthetic fort.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { AccessModule, AccessProps } from '../../src/boundary';
import {
  answerRead, BASE, bundlesBody, FORT, HIVE, MACHINES_BASE, machinesEntry, machinesReport, machinesSource, serviceEntry,
} from '../fixture';

interface Sent { method: string; path: string; body: any }
type Over = (call: Sent) => Response | Promise<Response> | undefined;

export function accessContract(load: () => Promise<AccessModule>): void {
  let access: AccessModule;
  let el: HTMLElement;
  let sent: Sent[];
  let signals: AbortSignal[];
  let busy: boolean[];

  /** A fort whose services take every valid change. `over` answers first. */
  const fort = (over: Over = () => undefined) => {
    sent = [];
    signals = [];
    vi.stubGlobal('fetch', vi.fn(async (input: string, init: RequestInit = {}) => {
      const call = { method: init.method ?? 'GET', path: input, body: init.body ? JSON.parse(String(init.body)) : undefined };
      if (init.signal) signals.push(init.signal);
      if (call.method !== 'GET') sent.push(call);
      const own = over(call);
      if (own) return own;
      if (input === `/forts/${FORT}/api/services`) return Response.json({ services: [serviceEntry, machinesEntry] });
      if (input === `${MACHINES_BASE}/validate`) return Response.json({ report: machinesReport(call.body.draft) });
      if (input.endsWith('/validate')) return Response.json({ report: { valid: true } });
      if (call.method === 'PUT' && !input.startsWith(HIVE)) return Response.json({ saved: true, report: { valid: true } });
      if (call.method !== 'GET') return Response.json({});
      const body = answerRead(input);
      return body ? Response.json(body) : new Response(null, { status: 404 });
    }));
  };
  const show = async (props: Partial<AccessProps> = { service: 'archive' }) => {
    access = await load();
    busy = [];
    el = document.createElement('div');
    document.body.append(el);
    access.mount(el, { fort: FORT, directoryService: 'directory', onBusyChange: (b) => busy.push(b), ...props } as AccessProps);
  };
  const until = (check: () => void) => vi.waitFor(check, { timeout: 8000, interval: 20 });
  const says = (text: string) => until(() => expect(document.body.textContent).toContain(text));
  const button = (name: string | RegExp) => [...document.body.querySelectorAll<HTMLElement & { disabled?: boolean }>('void-button')]
    .find((b) => { const label = b.getAttribute('aria-label') ?? b.textContent!; return typeof name === 'string' ? label === name : name.test(label); });
  const press = async (name: string | RegExp) => {
    await until(() => { expect(button(name), String(name)).toBeTruthy(); expect(button(name)!.disabled).not.toBe(true); });
    button(name)!.dispatchEvent(new CustomEvent('void-click'));
  };
  const marked = () => !!el.querySelector('[data-wf-busy="true"]');
  /** The marker and the callback always say the same. */
  const isBusy = (want: boolean) => until(() => { expect(marked()).toBe(want); expect(busy.at(-1) ?? false).toBe(want); });
  const later = () => { let answer!: (r: Response) => void; return { promise: new Promise<Response>((r) => { answer = r; }), answer: (r: Response) => answer(r) }; };

  afterEach(async () => {
    // Drafts outlive the page on purpose, so each test drops its own.
    if (button('Keep editing')) await press('Keep editing');
    if (button('Discard')) await press('Discard');
    access.unmount(el);
    el.remove();
    vi.unstubAllGlobals();
  });

  describe('mounting', () => {
    it('shows a service, with Voidable’s own elements and the styles', async () => {
      fort();
      await show();
      await says('Set in Archive');
      expect(customElements.get('void-button')).toBeTruthy();
      expect(el.querySelector('void-button')).toBeInstanceOf(customElements.get('void-button')!);
      const adopted = [...document.adoptedStyleSheets ?? []].flatMap((sheet) => [...sheet.cssRules].map((rule) => rule.cssText));
      expect([document.head.textContent, ...adopted].join('\n')).toContain('.access-editor');
      expect(busy).toEqual([]);
    });
    it('says when the service has nothing to show', async () => {
      fort();
      await show({ service: 'unknown' });
      await says('doesn’t share its permissions');
    });
    it('stops loading when it is unmounted, and leaves nothing behind', async () => {
      const list = later();
      fort((c) => (c.path.endsWith('/api/services') ? list.promise : undefined));
      await show();
      await until(() => expect(signals).toHaveLength(1));
      access.unmount(el);
      expect(signals[0]!.aborted).toBe(true);
      expect(el.childNodes).toHaveLength(0);
      list.answer(Response.json({ services: [serviceEntry] }));
      await new Promise((r) => setTimeout(r, 50));
      expect(el.childNodes).toHaveLength(0);
      expect(fetch).toHaveBeenCalledTimes(1);
      access.unmount(el); // Again does nothing.
    });
    it('replaces what was there, whose late answer changes nothing', async () => {
      const [list, first] = [later(), { taken: false }];
      fort((c) => {
        if (!c.path.endsWith('/api/services') || first.taken) return undefined;
        first.taken = true;
        return list.promise;
      });
      await show({ service: 'archive' });
      access.mount(el, { fort: FORT, directoryService: 'directory', service: 'machines' });
      await says('Rules in Machines');
      list.answer(Response.json({ services: [serviceEntry] }));
      await new Promise((r) => setTimeout(r, 50));
      expect(el.textContent).not.toContain('Archive');
      expect(el.querySelectorAll('.access')).toHaveLength(1);
    });
  });

  describe('changing access', () => {
    const removeOne = async () => { await says('Set in Archive'); await press(/^Remove /); };

    it('saves a removed grant on top of the version it is based on, and is busy until then', async () => {
      const put = later();
      fort((c) => (c.method === 'PUT' ? put.promise : undefined));
      await show();
      await removeOne();
      await isBusy(true);
      await press('Review and save');
      await press('Save changes');
      await until(() => expect(sent.at(-1)).toMatchObject({ method: 'PUT', path: BASE }));
      const { snapshot } = answerRead(BASE) as { snapshot: { revision: { revision: string }; policy: { rules: unknown[]; bundle_assignments: unknown[]; groups: unknown[] } } };
      const { draft, base_revision } = sent.at(-1)!.body;
      const size = (p: typeof snapshot.policy) => p.rules.length + p.bundle_assignments.length;
      expect(size(draft.policy)).toBe(size(snapshot.policy) - 1);
      expect(draft.policy.groups).toEqual(snapshot.policy.groups);
      expect(base_revision).toBe(snapshot.revision.revision);
      expect(marked()).toBe(true);
      put.answer(Response.json({ saved: true, report: { valid: true } }));
      await isBusy(false);
      expect(busy).toEqual([true, false]);
    });
    it('is not busy any more once the changes are discarded', async () => {
      fort();
      await show();
      await removeOne();
      await isBusy(true);
      await press('Discard');
      await isBusy(false);
      expect(sent.filter((s) => s.method === 'PUT')).toEqual([]);
    });
    it('stays busy with changes that couldn’t be saved', async () => {
      fort((c) => (c.method === 'PUT' ? Response.json({ detail: 'stale' }, { status: 409 }) : undefined));
      await show();
      await removeOne();
      await press('Review and save');
      await press('Save changes');
      await says('Someone else changed this in the meantime');
      expect(marked()).toBe(true);
      expect(busy).toEqual([true]);
    });
    it('is busy while a rollback runs, though nothing is unsaved, also with its dialog closed', async () => {
      const back = later();
      fort((c) => (c.path.endsWith('/rollback') ? back.promise : undefined));
      await show({ service: 'machines' });
      await says('Rules in Machines');
      el.querySelector('void-tabs')!.dispatchEvent(new CustomEvent('void-change', { detail: { value: 'history' } }));
      await says('First version');
      [...el.querySelectorAll('.versions void-list-item')].at(-1)!.dispatchEvent(new CustomEvent('void-click'));
      await press('Roll back to this version');
      expect(marked()).toBe(false);
      await press('Roll back');
      await isBusy(true);
      document.body.querySelector('void-dialog')!.dispatchEvent(new CustomEvent('void-close'));
      await until(() => expect(document.body.querySelector('void-dialog')).toBeNull());
      expect(marked()).toBe(true);
      back.answer(Response.json({ saved: true, report: { valid: true } }));
      await isBusy(false);
    });
    it('tells the host that it is over when it is unmounted while busy', async () => {
      fort();
      await show();
      await removeOne();
      await isBusy(true);
      access.unmount(el);
      expect(busy).toEqual([true, false]);
      // The draft is still there for the next time.
      await show();
      await isBusy(true);
    });
    it('saves groups in the policy’s own text', async () => {
      fort();
      await show({ service: 'machines' });
      await press('Open Advanced (HuJSON)');
      const text = machinesSource().replace('"group:builders": ["jonas-reed", "kaia-ito"]', '"group:builders": ["jonas-reed"]');
      expect(text).not.toBe(machinesSource());
      await until(() => expect(el.querySelector('void-textarea')).toBeTruthy());
      el.querySelector('void-textarea')!.dispatchEvent(new CustomEvent('void-input', { detail: { value: text } }));
      await isBusy(true);
      await press('Review and save');
      await press('Save changes');
      await until(() => expect(sent.filter((s) => s.method === 'PUT')).toMatchObject([{ path: MACHINES_BASE, body: { draft: { hujson: text }, base_revision: '2' } }]));
      await isBusy(false);
    });
  });

  describe('bundles', () => {
    it('gives one to someone, and saves that to the directory service', async () => {
      const post = later();
      fort((c) => (c.method === 'POST' ? post.promise : undefined));
      await show({ view: 'bundles', bundle: 'reader' });
      await says('What it allows');
      const has = (who: string) => bundlesBody.assignments.some((a) => a.bundle === 'reader' && a.principals.includes(who));
      expect(has('kaia-ito')).toBe(false);
      await until(() => expect(button(/^Remove from /)).toBeTruthy());
      el.querySelector('void-input')!.dispatchEvent(new CustomEvent('void-input', { detail: { value: 'kaia ito' } }));
      await press('Give to kaia-ito');
      await isBusy(true);
      await press('Review and save');
      await press('Save changes');
      await until(() => expect(sent).toEqual([{ method: 'POST', path: `${HIVE}/policy/assignments`, body: { bundle: 'reader', principals: ['kaia-ito'] } }]));
      expect(marked()).toBe(true);
      post.answer(Response.json({}));
      await isBusy(false);
    });
  });
}
