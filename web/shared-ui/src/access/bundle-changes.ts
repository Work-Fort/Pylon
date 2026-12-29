// SPDX-License-Identifier: Apache-2.0
/**
 * Changes to Hive's bundles, apart from what they were made on. Hive takes one
 * change at a time and others may change the same bundles meanwhile, so what
 * is saved is always the user's own changes on top of what Hive has now.
 */
import { clone } from '@bufbuild/protobuf';
import { BundleSchema, type Bundle, type BundleAssignment, type Grant } from '@workfort/proto';

export interface Sets { bundles: Bundle[]; assignments: BundleAssignment[] }
export interface BundleChange { name: string; removed: Grant[]; added: Grant[] }
export interface Changes { bundles: BundleChange[]; given: BundleAssignment[]; taken: BundleAssignment[] }

/** Hive writes a role's holders into one assignment. Only Hive can change who holds a role. */
export const isRole = (a: BundleAssignment) => a.principals.length !== 1 || /^Role /.test(a.description);
const assignmentKey = (a: BundleAssignment) => JSON.stringify([a.bundle, a.principals, Object.entries(a.scope).sort(), isRole(a)]);
export const grantKey = (g: Grant) => JSON.stringify([g.permission, Object.entries(g.scope).sort()]);
const byKey = <T,>(items: T[], key: (item: T) => string) => new Map(items.map((x) => [key(x), x]));
const without = <T,>(from: Map<string, T>, other: Map<string, T>) => [...from].filter(([k]) => !other.has(k)).map(([, v]) => v);

export function changesBetween(before: Sets, after: Sets): Changes {
  const [was, now] = [byKey(before.assignments, assignmentKey), byKey(after.assignments, assignmentKey)];
  const old = byKey(before.bundles, (b) => b.name);
  return {
    taken: without(was, now), given: without(now, was),
    bundles: after.bundles.filter((b) => b !== old.get(b.name)).map((b) => {
      const [had, has] = [byKey(old.get(b.name)?.grants ?? [], grantKey), byKey(b.grants, grantKey)];
      return { name: b.name, removed: without(had, has), added: without(has, had) };
    }).filter((b) => b.removed.length || b.added.length),
  };
}

/** The same changes on other sets. What is already so, or whose bundle is gone, is left out. */
export function applyChanges(to: Sets, changes: Changes): Sets {
  const names = new Set(to.bundles.map((b) => b.name));
  const has = new Set(to.assignments.map(assignmentKey));
  const gone = new Set(changes.taken.map(assignmentKey));
  return {
    bundles: to.bundles.map((b) => {
      const change = changes.bundles.find((c) => c.name === b.name);
      if (!change) return b;
      const removed = new Set(change.removed.map(grantKey));
      const grants = b.grants.filter((g) => !removed.has(grantKey(g)));
      const kept = new Set(grants.map(grantKey));
      const next = clone(BundleSchema, b);
      next.grants = [...grants, ...change.added.filter((g) => !kept.has(grantKey(g)))];
      return next;
    }),
    assignments: [
      ...to.assignments.filter((a) => !gone.has(assignmentKey(a))),
      ...changes.given.filter((a) => names.has(a.bundle) && !has.has(assignmentKey(a))),
    ],
  };
}

/** One change per request to Hive, in the order they are sent. */
export const inSteps = (c: Changes): Changes[] => {
  const none: Changes = { bundles: [], given: [], taken: [] };
  return [
    ...c.bundles.map((b) => ({ ...none, bundles: [b] })),
    ...c.given.map((a) => ({ ...none, given: [a] })),
    ...c.taken.map((a) => ({ ...none, taken: [a] })),
  ];
};
