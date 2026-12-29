import { afterEach, describe, expect, it, vi } from 'vitest';
import { create } from '@bufbuild/protobuf';
import { BundleAssignmentSchema, GrantSchema } from '@workfort/proto';
import { AccessError } from '../src/access/api';
import { changesBetween, inSteps, type Changes } from '../src/access/bundle-changes';
import { saveChanges } from '../src/access/bundle-save';
import { bundlesBody, HIVE, PEOPLE_AND_AGENTS } from './fixture';

interface Call { method: string; path: string; tag: string | null }
const grant = (permission: string) => create(GrantSchema, { permission });
/** Adds a capability to `reader`, gives it to kaia-ito, takes it from Support Core. */
const changes: Changes = {
  bundles: [{ name: 'reader', removed: [], added: [grant('archive:repo:write')] }],
  given: [create(BundleAssignmentSchema, { bundle: 'reader', principals: ['kaia-ito'] })],
  taken: [create(BundleAssignmentSchema, { id: 'reader-team-support-core', bundle: 'reader', principals: ['team:support-core'] })],
};

/**
 * Hive at revision 7. As the real one, it sends no tag with the shared
 * listing. `before` runs ahead of each request, to save as someone else.
 */
function hive({ tags = true, before = () => undefined }: { tags?: boolean; before?: (c: Call, h: { rev: number }) => number | undefined } = {}) {
  const state = { rev: 7, saved: [] as string[], calls: [] as Call[] };
  vi.stubGlobal('fetch', vi.fn(async (input: string, init: RequestInit) => {
    const call = { method: init.method!, path: input.slice(HIVE.length), tag: new Headers(init.headers).get('if-match') };
    state.calls.push(call);
    const refused = before(call, state);
    if (refused) return Response.json({ detail: 'Hive is busy.' }, { status: refused });
    const headers = () => (tags ? { etag: `"${state.rev}"` } : undefined);
    if (call.path === '/policy/shared/bundles') return Response.json(bundlesBody);
    if (call.method === 'GET') return Response.json({ bundles: bundlesBody.bundles }, { headers: headers() });
    if (tags && call.tag && call.tag !== `"${state.rev}"`) return Response.json({ detail: 'stale' }, { status: 409, headers: headers() });
    state.rev += 1;
    state.saved.push(call.method);
    return call.method === 'DELETE' ? new Response(null, { status: 204, headers: headers() }) : Response.json({}, { headers: headers() });
  }));
  return state;
}
const writes = (calls: Call[]) => calls.filter((c) => c.method !== 'GET').map((c) => [c.method, c.tag]);

afterEach(() => { vi.unstubAllGlobals(); });

describe('saving changes to bundles', () => {
  it('names the revision each update is based on', async () => {
    const h = hive();
    const { done, steps, error } = await saveChanges(HIVE, changes);
    expect({ done, steps: steps.length, error }).toEqual({ done: 3, steps: 3, error: undefined });
    expect(writes(h.calls)).toEqual([['PUT', '"7"'], ['POST', '"8"'], ['DELETE', '"9"']]);
  });

  it('reads the revision before the bundles, so a save between the two is a conflict', async () => {
    const h = hive({ before: (c, s) => { if (c.path === '/policy/shared/bundles') s.rev += 1; return undefined; } });
    const { done, error } = await saveChanges(HIVE, changes);
    expect(h.calls.slice(0, 2).map((c) => c.path)).toEqual(['/policy/bundles', '/policy/shared/bundles']);
    expect(done).toBe(0);
    expect((error as AccessError).conflict).toBe(true);
    expect(h.saved).toEqual([]);
  });

  it('stops at a conflict, and what is left is exactly what didn’t run', async () => {
    const h = hive({ before: (c, s) => { if (c.method === 'POST') s.rev += 1; return undefined; } });
    const { now, wanted, done, error } = await saveChanges(HIVE, changes);
    expect(done).toBe(1);
    expect((error as AccessError).conflict).toBe(true);
    expect(h.saved).toEqual(['PUT']);
    expect(writes(h.calls)).toHaveLength(2); // The DELETE wasn't sent.
    const left = changesBetween(now, wanted);
    expect(inSteps(left)).toHaveLength(2);
    expect(left.bundles).toEqual([]);
    expect(left.given.map((a) => a.principals)).toEqual([['kaia-ito']]);
    expect(left.taken.map((a) => a.id)).toEqual(['reader-team-support-core']);
  });

  it('saves without If-Match when Hive sends no ETag', async () => {
    const h = hive({ tags: false });
    expect((await saveChanges(HIVE, changes)).done).toBe(3);
    expect(writes(h.calls)).toEqual([['PUT', null], ['POST', null], ['DELETE', null]]);
  });

  it('sends nothing when the revision can’t be read', async () => {
    const h = hive({ before: (c) => (c.path === '/policy/bundles' ? 503 : undefined) });
    await expect(saveChanges(HIVE, changes)).rejects.toThrow('Hive is busy.');
    expect(writes(h.calls)).toEqual([]);
  });

  it('gives a bundle to 1,200 people and agents, each on the revision of the one before', async () => {
    const h = hive();
    const given = Array.from({ length: PEOPLE_AND_AGENTS }, (_, i) => create(BundleAssignmentSchema, { bundle: 'reader', principals: [`new-${i}`] }));
    const { done, error } = await saveChanges(HIVE, { bundles: [], given, taken: [] });
    expect({ done, error }).toEqual({ done: 1200, error: undefined });
    expect(writes(h.calls).map(([, tag]) => tag)).toEqual(given.map((_, i) => `"${7 + i}"`));
  }, 15_000); // On a busy CI runner, 1,200 saves can take longer than Vitest's default 5 s.
});
