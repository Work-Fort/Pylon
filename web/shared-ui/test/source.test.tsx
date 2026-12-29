import { afterEach, describe, expect, it, vi } from 'vitest';
import { flush } from 'solid-js';
import { answerRead, BASE, bundlesBody, FORT, MACHINES_BASE, MACHINES_REFUSAL, machinesEntry, machinesPolicy, machinesReport, machinesSource, serviceEntry } from './fixture';
import { mount, unmount } from '../src/access/mount';

type Answer = { status?: number; body: unknown };
interface Sent { method: string; path: string; body: any }
let el: HTMLElement;
let sent: Sent[];
/** What the fort has saved: saving changes it. */
let saved: { revision: number; hujson: string; by: string };

function fort(over: (s: Sent) => Answer | undefined = () => undefined, canReplace = true) {
  sent = [];
  saved = { revision: 2, hujson: machinesSource(), by: 'ada-chen' };
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const call = { method: init?.method ?? 'GET', path: String(input), body: init?.body ? JSON.parse(String(init.body)) : undefined };
    if (call.method !== 'GET') sent.push(call);
    const own = over(call);
    if (own) return Response.json(own.body, { status: own.status ?? 200 });
    if (call.path === `/forts/${FORT}/api/services`) return Response.json({ services: [serviceEntry, machinesEntry] });
    if (call.path === `${MACHINES_BASE}/validate`) return Response.json({ report: machinesReport(call.body.draft) });
    if (call.path === `${MACHINES_BASE}/rollback`) return Response.json({ saved: true, report: { valid: true } });
    if (call.path === MACHINES_BASE && call.method === 'PUT') {
      if (call.body.base_revision !== String(saved.revision)) return Response.json({ title: 'Conflict', detail: 'stale revision' }, { status: 409 });
      saved = { revision: saved.revision + 1, hujson: call.body.draft.hujson, by: 'me' };
      return Response.json({ saved: true, report: { valid: true } });
    }
    if (call.path === MACHINES_BASE) {
      const { snapshot, ...rest } = machinesPolicy(canReplace);
      return Response.json({ ...rest, snapshot: { ...snapshot, hujson: saved.hujson, revision: { revision: String(saved.revision), created_by: saved.by } } });
    }
    const body = answerRead(call.path, canReplace);
    return body ? Response.json(body) : new Response('no such route', { status: 404 });
  }));
}
const show = (service = 'machines') => { el = document.createElement('div'); document.body.append(el); mount(el, { fort: FORT, service, directoryService: 'directory' }); };
const until = (check: () => void) => vi.waitFor(() => { flush(); check(); }, { timeout: 5000 });
const says = (text: string) => until(() => expect(document.body.textContent).toContain(text));
const button = (name: string) => [...document.body.querySelectorAll('void-button')].find((b) => b.textContent === name) as (HTMLElement & { disabled?: boolean }) | undefined;
const press = (name: string) => { expect(button(name), name).toBeTruthy(); button(name)!.dispatchEvent(new CustomEvent('void-click')); flush(); };
const pick = (value: string) => { el.querySelector('void-tabs')!.dispatchEvent(new CustomEvent('void-change', { detail: { value } })); flush(); };
const box = () => el.querySelector('void-textarea') as HTMLElement & { value: string };
const type = (value: string) => { box().dispatchEvent(new CustomEvent('void-input', { detail: { value } })); flush(); };
const puts = () => sent.filter((s) => s.method === 'PUT').map((s) => s.body);
const triggers = () => [...el.querySelectorAll('void-tabs-trigger')].map((t) => t.textContent);
const open = async (service?: string) => { show(service); await says('Can use'); pick('source'); };
const review = async () => { press('Review and save'); await until(() => expect(button('Save changes')!.disabled).toBe(false)); };
const bigger = machinesSource().replace('"max_vcpus": 8', '"max_vcpus": 32');

// Drafts outlive the page on purpose, so each test drops its own.
afterEach(async () => {
  if (button('Keep editing')) press('Keep editing');
  if (button('Discard')) press('Discard');
  unmount(el);
  el.remove();
  vi.unstubAllGlobals();
});

describe('a service that refuses structured drafts', () => {
  it.each<[string, Answer]>([
    ['200 with a report', { body: { report: MACHINES_REFUSAL } }],
    ['422 with a report', { status: 422, body: { report: MACHINES_REFUSAL } }],
    ['422 with a code', { status: 422, body: { error: 'structured_draft_unsupported' } }],
    ['422 with a problem', { status: 422, body: { type: 'urn:machines:structured_draft_unsupported', detail: 'send draft.hujson' } }],
  ])('locks the Access tab, says why, and leaves the text open (%s)', async (_, answer) => {
    fort((s) => (s.path.endsWith('/validate') && s.body.draft.policy ? answer : undefined));
    show();
    await says('You can’t change access on this tab. Rules in Machines');
    expect(button('Add access')).toBeUndefined();
    expect(triggers()).toEqual(['Access', 'Who can do this?', 'History', 'Advanced (HuJSON)']);
    press('Open Advanced (HuJSON)');
    expect(box().value).toBe(machinesSource());
    expect(box().hasAttribute('readonly')).toBe(false);
  });
  it('locks everything on a 422 about something else', async () => {
    fort((s) => (s.path.endsWith('/validate') ? { status: 422, body: { detail: 'no' } } : undefined));
    await open();
    await says('couldn’t check whether Machines can save changes');
    expect(box().hasAttribute('readonly')).toBe(true);
  });
  it('can be rolled back when only a limit changed, and shows that', async () => {
    fort();
    show();
    await says('Can use');
    pick('history');
    await says('No access changed in this version.');
    await says('Policy source: 1 changed line');
    [...el.querySelectorAll('.versions void-list-item')].at(-1)!.dispatchEvent(new CustomEvent('void-click'));
    await until(() => expect(button('Roll back to this version')).toBeTruthy());
    press('Roll back to this version');
    await says('"max_vcpus": 4');
    expect(button('Roll back')!.disabled).toBe(false);
    expect(document.body.textContent).not.toContain('It gives the same access as now');
    press('Roll back');
    await until(() => expect(sent.at(-1)).toMatchObject({ path: `${MACHINES_BASE}/rollback`, body: { revision: '1', base_revision: '2' } }));
  });
});

describe('the policy’s text', () => {
  it('is saved as typed, with everything else in it, its base version and the note', async () => {
    fort();
    await open();
    type(bigger);
    await says('1 unsaved line');
    await review();
    await says('"max_vcpus": 32');
    await says('2 tests passed');
    document.body.querySelector('void-dialog void-input')!.dispatchEvent(new CustomEvent('void-input', { detail: { value: 'More cores' } }));
    flush();
    press('Save changes');
    await until(() => expect(button('Review and save')).toBeUndefined());
    expect(puts()).toEqual([{ draft: { hujson: bigger }, base_revision: '2', note: 'More cores' }]);
    // Only the question whether it takes structured drafts has one.
    expect(sent.filter((s) => s.body.draft?.policy).every((s) => s.path.endsWith('/validate'))).toBe(true);
    await until(() => expect(box().value).toBe(bigger));
    // Editing again doesn't open the review by itself.
    type(machinesSource());
    expect(button('Save changes')).toBeUndefined();
  });
  it('keeps Windows line endings', async () => {
    fort();
    saved.hujson = machinesSource().replace(/\n/g, '\r\n');
    await open();
    expect(box().value).toBe(machinesSource());
    type(bigger);
    await review();
    press('Save changes');
    await until(() => expect(puts()).toHaveLength(1));
    expect(puts()[0].draft.hujson).toBe(bigger.replace(/\n/g, '\r\n'));
  });
  it('can’t be saved with a problem, which says its line', async () => {
    fort();
    await open();
    type(machinesSource().replace('"limits"', '"limit"'));
    press('Check for problems');
    await says('Line 15, column 7: unknown key "limit"');
    expect(button('Go to line 15')).toBeTruthy();
    press('Review and save');
    await until(() => expect(document.body.querySelector('void-dialog')!.textContent).toContain('This can’t be saved.'));
    expect(button('Save changes')!.disabled).toBe(true);
    expect(puts()).toEqual([]);
  });
  it('can’t be saved with a failed test, which is listed with the others', async () => {
    fort();
    await open();
    type(machinesSource().replace('"vm:launch", ', ''));
    press('Check for problems');
    await says('1 of 2 tests passed');
    await says('should be allowed, but is denied');
    press('Review and save');
    await until(() => expect(document.body.querySelector('void-dialog')!.textContent).toContain('Test “Kaia can launch” fails'));
    expect(button('Save changes')!.disabled).toBe(true);
  });
  it('can’t be saved when the service refuses it without a report', async () => {
    fort((s) => (s.path.endsWith('/validate') && s.body.draft.hujson ? { status: 422, body: { detail: 'not HuJSON' } } : undefined));
    await open();
    type('{');
    press('Review and save');
    await says('Not HuJSON');
    expect(button('Save changes')!.disabled).toBe(true);
  });
  it('drops an answer about an older text', async () => {
    fort();
    await open();
    type(bigger);
    press('Check for problems');
    await says('Machines accepts this text.');
    type(`${bigger} `);
    expect(el.textContent).not.toContain('Machines accepts this text.');
  });
  it('is read-only without permission', async () => {
    fort(undefined, false);
    await open();
    expect(el.textContent).toContain('but not change it');
    expect(box().hasAttribute('readonly')).toBe(true);
    expect(button('Check for problems')).toBeUndefined();
    type(bigger);
    expect(button('Review and save')).toBeUndefined();
    expect(sent).toEqual([]);
  });
  it('starts empty before the first save', async () => {
    fort((s) => (s.path === MACHINES_BASE && s.method === 'GET' ? { body: { snapshot: { revision: {} }, can_replace: true } } : undefined));
    show();
    await until(() => expect(triggers()).toContain('Advanced (HuJSON)'));
    pick('source');
    expect(box().value).toBe('');
  });
  it('isn’t offered empty when a saved version came without it', async () => {
    fort((s) => {
      if (s.path !== MACHINES_BASE || s.method !== 'GET') return undefined;
      const { snapshot } = machinesPolicy();
      return { body: { snapshot: { ...snapshot, hujson: '' }, can_replace: true } };
    });
    show();
    await says('didn’t send its current one');
    expect(triggers()).not.toContain('Advanced (HuJSON)');
  });
});

describe('when someone else saved first', () => {
  const theirs = () => machinesSource().replace('16GiB', '64GiB');
  const conflict = async () => {
    fort();
    await open();
    type(bigger);
    await review();
    saved = { revision: 3, hujson: theirs(), by: 'mira-okafor' };
    press('Save changes');
    await says('Someone else changed this in the meantime, so nothing was saved.');
    expect(button('Save changes')!.disabled).toBe(true);
    press('Load the new version');
    await says('mira-okafor saved version 3 while you were editing.');
    expect(box().value).toBe(bigger);
    expect(button('Review and save')!.disabled).toBe(true);
  };
  it('keeps the draft, and compares it with their version before saving over it', async () => {
    await conflict();
    press('Keep my draft and compare');
    await review();
    await says('64GiB');
    press('Save changes');
    await until(() => expect(puts()).toHaveLength(2));
    expect(puts()[1]).toEqual({ draft: { hujson: bigger }, base_revision: '3' });
    await until(() => expect(button('Review and save')).toBeUndefined());
  });
  it('drops the draft only when asked', async () => {
    await conflict();
    press('Discard my draft');
    expect(box().value).toBe(theirs());
    expect(button('Review and save')).toBeUndefined();
  });
});

describe('a service that takes both forms', () => {
  const valid = (s: Sent) => (s.path === `${BASE}/validate` ? { body: { report: { valid: true } } } : undefined);
  it('never has unsaved changes in both', async () => {
    fort(valid);
    await open('archive');
    expect(bundlesBody.bundles.length).toBeGreaterThan(0);
    type('{"a": 1}');
    pick('access');
    expect(el.textContent).toContain('You have unsaved changes in Advanced (HuJSON).');
    expect(button('Add access')).toBeUndefined();
    press('Discard');
    expect(button('Add access')).toBeTruthy();

    const remove = [...el.querySelectorAll('void-button')].find((b) => b.textContent === 'Remove');
    expect(remove).toBeTruthy();
    remove!.dispatchEvent(new CustomEvent('void-click'));
    flush();
    pick('source');
    expect(el.textContent).toContain('You have 1 unsaved change on the Access tab.');
    expect(box().hasAttribute('readonly')).toBe(true);
    type('{"a": 2}');
    expect(el.querySelector('.change-bar')!.textContent).toContain('1 unsaved change');
    expect(box().value).toBe('{}');
  });
});
