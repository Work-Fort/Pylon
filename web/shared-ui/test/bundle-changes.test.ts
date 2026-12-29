import { describe, expect, it } from 'vitest';
import { create } from '@bufbuild/protobuf';
import { BundleAssignmentSchema, BundleSchema } from '@workfort/proto';
import { applyChanges, changesBetween, inSteps, type Changes, type Sets } from '../src/access/bundle-changes';

const bundle = (name: string, ...grants: string[]) => create(BundleSchema, { name, grants: grants.map((permission) => ({ permission })) });
const gift = (to: string, id = '', description = '') => create(BundleAssignmentSchema, { id, bundle: 'reader', principals: [to], description });
const short = (s: Sets) => ({
  grants: Object.fromEntries(s.bundles.map((b) => [b.name, b.grants.map((g) => g.permission)])),
  has: s.assignments.map((a) => a.principals.join('+')),
});
const count = (c: Changes) => inSteps(c).length;

const loaded: Sets = { bundles: [bundle('reader', 'a:x:read', 'a:y:read'), bundle('writer', 'a:x:write')], assignments: [gift('ann', '1'), gift('bob', '2')] };
/** Drops a:y:read, adds a:z:read, gives it to cat, takes it from ann. */
const edited: Sets = { bundles: [bundle('reader', 'a:x:read', 'a:z:read'), loaded.bundles[1]!], assignments: [gift('bob', '2'), gift('cat')] };
const mine = changesBetween(loaded, edited);

describe('changes to bundles', () => {
  it('are one step for each request, and none without changes', () => {
    expect(count(mine)).toBe(3);
    expect(count(changesBetween(loaded, loaded))).toBe(0);
    expect(short(applyChanges(loaded, mine))).toEqual(short(edited));
  });

  it('keep what someone else changed in the meantime', () => {
    const now: Sets = {
      bundles: [bundle('reader', 'a:x:read', 'a:y:read', 'a:other:read'), bundle('writer', 'a:other:write')],
      assignments: [gift('ann', '1'), gift('dan', '3')], // bob is gone, dan is new
    };
    const next = applyChanges(now, mine);
    expect(short(next)).toEqual({
      grants: { reader: ['a:x:read', 'a:other:read', 'a:z:read'], writer: ['a:other:write'] }, has: ['dan', 'cat'],
    });
    const left = changesBetween(now, next);
    expect(left.taken.map((a) => a.id)).toEqual(['1']);
    expect(left.given.map((a) => a.principals)).toEqual([['cat']]);
    expect(left.bundles).toMatchObject([{ name: 'reader', removed: [{ permission: 'a:y:read' }], added: [{ permission: 'a:z:read' }] }]);
  });

  it('leave out what is already so, and what has no bundle any more', () => {
    expect(count(changesBetween(edited, applyChanges(edited, mine)))).toBe(0);
    expect(short(applyChanges({ bundles: [bundle('writer')], assignments: [] }, mine))).toEqual({ grants: { writer: [] }, has: [] });
  });

  it('take away what was given directly, and leave what comes with a role', () => {
    const both: Sets = { bundles: loaded.bundles, assignments: [gift('ann', '1'), gift('ann', '9', 'Role auditor')] };
    const taken = changesBetween(both, { ...both, assignments: [both.assignments[1]!] });
    expect(taken.taken.map((a) => a.id)).toEqual(['1']);
    expect(applyChanges(both, taken).assignments.map((a) => a.id)).toEqual(['9']);
  });
});
