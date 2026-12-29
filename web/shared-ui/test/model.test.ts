import { describe, expect, it } from 'vitest';
import { create, fromJson, type JsonValue } from '@bufbuild/protobuf';
import {
  BundleSchema, CapabilitySchema, fromWireJson, ListBundlesResponseSchema, ListCapabilitiesResponseSchema, PolicySchema,
  TeamDirectorySchema,
} from '@workfort/proto';
import { bundlesBody, capabilitiesBody, directoryBody, EXPLICIT, getPolicyBody, PEOPLE_AND_AGENTS } from './fixture';
import {
  addAccess, buildWorld, bundleCapabilities, changeEntry, cleanScope, covers, countChanges, diffPolicies, gives, isUnscoped, permissionLabel, placeOf,
  plainMessage, scopeText, toService, whoCan, type Scope, type World,
} from '../src/access/model';

const service = toService('Archive', fromWireJson(ListCapabilitiesResponseSchema, capabilitiesBody as JsonValue));
const cap = (name: string) => service.capabilities.find((c) => c.name === `archive:${name}`)!;

describe('what a permission gives', () => {
  const read = cap('repo:read');
  const write = cap('repo:write');
  const admin = cap('policy:admin');
  const secret = service.capabilities.find((c) => c.name === EXPLICIT)!;
  const narrow = create(CapabilitySchema, { name: 'archive:web:upload', privileged: true, scopeKeys: ['repo'] });

  it('matches names, aliases and wildcards', () => {
    expect(gives('archive:repo:read', [], read, false)).toBe(true);
    expect(gives('repo:read', [], read, false)).toBe(true);
    expect(gives('*:*:read', [], read, true)).toBe(true);
    expect(gives('archive:*:read', [], write, true)).toBe(false);
    expect(gives('planner:*:read', [], read, true)).toBe(false);
  });

  it('keeps privileged capabilities out of a wildcard resource, not a wildcard service', () => {
    expect(gives('*:*:admin', [], admin, true)).toBe(false);
    expect(gives('*:policy:admin', [], admin, true)).toBe(true);
    expect(gives('*', [], admin, false)).toBe(true);
    expect(gives('*', [], read, true)).toBe(false); // Never in a bundle.
  });

  it('counts a scope of only "*" as none, so it keeps privileged capabilities', () => {
    expect(gives('*', [{ repo: '*' }], admin, false)).toBe(true);
    expect(gives('*', [{ repo: 'self' }], admin, false)).toBe(false);
    expect(gives('*', [{ repo: 'web' }], read, false)).toBe(true);
    expect(gives('*', [{ repo: 'web' }], narrow, false)).toBe(false);
  });

  it('gives nothing when a limit does not fit, also through an assignment', () => {
    expect(gives('archive:repo:read', [{ branch: 'main' }], read, false)).toBe(false);
    expect(gives('*:repo:write', [{}, { repo: 'web' }], write, true)).toBe(true);
    expect(gives('*:repo:read', [{}, { branch: 'main' }], read, true)).toBe(false);
  });

  it('gives a limited privileged capability only by name in a rule', () => {
    expect(gives('archive:web:upload', [{ repo: 'web' }], narrow, false)).toBe(true);
    expect(gives('archive:web:upload', [{ repo: 'web' }], narrow, true)).toBe(false);
    expect(gives('*:web:upload', [{ repo: 'web' }], narrow, false)).toBe(false);
  });

  it('gives an explicit-only capability only by name in a rule, never by a wildcard or a bundle', () => {
    expect(secret.explicitOnly).toBe(true);
    for (const p of ['*', '*:web:act', 'archive:*:act']) expect(gives(p, [], secret, false)).toBe(false);
    expect(gives(EXPLICIT, [], secret, false)).toBe(true);
    expect(gives(EXPLICIT, [], secret, true)).toBe(false);
    const bundle = create(BundleSchema, { name: 'b', grants: [{ permission: EXPLICIT }, { permission: 'archive:repo:read' }] });
    expect(bundleCapabilities(service, bundle).map((c) => c.name)).toEqual(['archive:repo:read']);
  });

  it('says what a grant is in words', () => {
    expect(permissionLabel(service, '*')).toBe('Everything in Archive');
    expect(permissionLabel(service, 'pr:merge')).toBe('Merge pull requests');
    expect(permissionLabel(service, '*:pr:merge')).toBe('Merge pull requests');
    expect(permissionLabel(service, '*:*:read')).toBe('Every ordinary “read” capability');
    expect(permissionLabel(service, 'archive:gone:thing')).toBe('archive:gone:thing');
  });
});

describe('where', () => {
  it('shows all-"*" as everywhere, unscoped', () => {
    expect(isUnscoped({ repo: '*', branch: '*' })).toBe(true);
    expect(scopeText(service, { repo: '*' })).toBe('Everywhere (unscoped)');
    expect(scopeText(service, { repo: 'web', branch: '*' })).toBe('repository web, every branch');
    expect(cleanScope({ repo: ' * ', branch: ' main ' })).toEqual({ branch: 'main' });
  });

  it('needs every limit to match, and never treats a limited grant as global', () => {
    const at = (scopes: Scope[], asked: Scope) => covers(service, scopes, asked);
    expect(at([{ repo: 'web-*' }], { repo: 'web-api' })).toBe(true);
    expect(at([{ repo: 'web-*' }, { repo: '*-api' }], { repo: 'web-docs' })).toBe(false);
    expect(at([{ repo: 'web-*' }], {})).toBe(false);
    expect(at([{ repo: 'a.c' }], { repo: 'abc' })).toBe(false);
    const exact = { ...service, scopeKeys: [{ ...service.scopeKeys[0]!, valueSyntax: 'exact' }] };
    expect(covers(exact, [{ repo: 'web-*' }], { repo: 'web-api' })).toBe(false);
  });
});

describe('with 1,200 people and agents', () => {
  const hive = fromWireJson(ListBundlesResponseSchema, bundlesBody as JsonValue);
  const world = buildWorld({
    service,
    policy: fromWireJson(PolicySchema, getPolicyBody(true).snapshot.policy as JsonValue),
    bundles: hive.bundles, central: hive.assignments,
    directory: fromWireJson(TeamDirectorySchema, directoryBody as JsonValue),
  });
  const names = (id: string, w: World = world) => new Set(w.effective(id).map((r) => r.capability.name));

  it('knows everyone', () => {
    expect(PEOPLE_AND_AGENTS).toBe(1200);
    expect(world.actors).toHaveLength(1200);
    expect(world.unknownTeams.map((t) => t.name)).toEqual(['left-hive']);
  });

  it('adds up rules, groups, teams, bundles and everyone', () => {
    const via = (name: string) => world.effective('jonas-reed').filter((r) => r.capability.name === `archive:${name}`).map((r) => r.via?.name);
    expect(via('ci:secrets')).toEqual([undefined]);
    expect(via('pr:merge')).toContain('leads');
    expect(via('repo:read')).toContain('Payments Core');
    expect(via('package:read')).toContain('Everyone');
    expect(names('ada-chen').size).toBe(service.capabilities.length - 1);
    expect(names('ada-chen')).not.toContain(EXPLICIT);
  });

  it('finds people by name and by team, names first', () => {
    expect(world.find('jonas reed')[0]!.id).toBe('jonas-reed');
    const found = world.find('payments core');
    expect(found[0]!.id).toBe('team:payments-core');
    expect(found.map((h) => h.id)).toContain('jonas-reed');
  });

  it('names a person once when a policy uses their sign-in ID', () => {
    const policy = create(PolicySchema, { rules: [{ principals: ['sub-jonas-reed'], grants: [{ permission: 'pr:close' }] }] });
    const w = buildWorld({ ...world, policy });
    expect(names('jonas-reed', w)).toContain('archive:pr:close');
    expect(w.entries[0]!.holder).toBe('jonas-reed');
    expect(w.actors).toHaveLength(1200);
  });

  it('answers who can do something, with what gives it', () => {
    const merge = whoCan(world, cap('pr:merge'), { repo: 'payments-api', branch: 'release/2' });
    const jonas = merge.can.find((h) => h.who.id === 'jonas-reed')!;
    expect(jonas.reasons.map((r) => r.bundle?.name ?? r.via?.id)).toEqual(expect.arrayContaining(['release-manager', 'group:leads']));
    const { partly } = whoCan(world, cap('pr:merge'), {});
    expect(partly.length).toBeGreaterThan(0);
    expect(partly.every((h) => h.reasons.every((r) => r.scopes.some((s) => !isUnscoped(s))))).toBe(true);
    const everyone = whoCan(world, cap('package:read'), {});
    expect(everyone.can).toHaveLength(1200);
    expect(everyone.origins[0]).toMatchObject({ title: 'Given to everyone' });
  });

  describe('changes', () => {
    const entry = (w: World, holder: string, permission: string) =>
      w.entries.find((e) => e.holder === holder && e.permission === permission)!;
    const shared = buildWorld({
      ...world,
      policy: create(PolicySchema, {
        rules: [{ id: 'both', principals: ['ada-chen', 'jonas-reed'], grants: [{ permission: 'pr:merge' }, { permission: 'pr:close' }], description: 'Both' }],
        bundleAssignments: [{ id: 'b', bundle: 'reader', principals: ['ada-chen', 'jonas-reed'] }],
      }),
    });
    const lines = (after: ReturnType<typeof addAccess>) =>
      diffPolicies(shared, shared.policy, after).map((g) => [g.title, ...g.lines.map((l) => `${l.kind} ${l.text}${l.mark}`)]);

    it('removes from one person and leaves the others in the rule', () => {
      const after = changeEntry(shared, entry(shared, 'ada-chen', 'pr:merge'));
      expect(after.rules.map((r) => [r.id, r.principals, r.grants.map((g) => g.permission)])).toEqual([
        ['both', ['jonas-reed'], ['pr:merge', 'pr:close']],
        ['', ['ada-chen'], ['pr:close']],
      ]);
      expect(lines(after)).toEqual([['ada-chen', 'del Merge pull requests: Everywhere (unscoped)']]);
      expect(shared.policy.rules).toHaveLength(1);
    });

    it('changes where for one person of an assignment', () => {
      const after = changeEntry(shared, shared.entries.find((e) => e.bundle && e.holder === 'jonas-reed')!, { repo: 'web' });
      expect(after.bundleAssignments.map((a) => [a.id, a.principals, a.scope])).toEqual([
        ['b', ['ada-chen'], {}], ['', ['jonas-reed'], { repo: 'web' }],
      ]);
      expect(lines(after)).toEqual([['jonas-reed', 'del Reader bundle: Everywhere (unscoped)', 'add Reader bundle: repository web']]);
    });

    it('adds to a rule of their own, never one with a note, and skips what they have', () => {
      const one = buildWorld({ ...shared, policy: addAccess(shared, { holder: 'ada-chen', permissions: ['repo:read'], scope: {} }) });
      expect(one.policy.rules).toHaveLength(2);
      const two = addAccess(one, { holder: 'ada-chen', permissions: ['repo:read', 'pr:read'], bundle: 'reader', scope: {} });
      expect(two.rules).toHaveLength(2);
      expect(two.rules[1]!.grants.map((g) => g.permission)).toEqual(['repo:read', 'pr:read']);
      expect(two.bundleAssignments).toHaveLength(1);
    });

    it('drops a rule with nothing left, and undoing leaves no difference', () => {
      const added = buildWorld({ ...shared, policy: addAccess(shared, { holder: 'kaia-ito', permissions: ['pr:read'], scope: {} }) });
      const undone = changeEntry(added, entry(added, 'kaia-ito', 'pr:read'));
      expect(undone.rules).toHaveLength(1);
      expect(countChanges(diffPolicies(shared, shared.policy, undone))).toBe(0);
    });

    it('shows changed members, tests and other settings', () => {
      const after = fromJson(PolicySchema, {
        groups: [{ name: 'leads', members: ['jonas-reed'] }], tests: [{ principal: 'ada-chen', allow: ['pr:read'] }], serviceSettings: { limits: 1 },
      });
      const before = create(PolicySchema);
      expect(diffPolicies(shared, before, after).map((g) => [g.title, g.lines[0]!.mark])).toEqual([
        ['Group leads', 'jonas-reed'], ['Tests', 'for ada-chen'], ['Other settings', 'limits'],
      ]);
    });
  });

  it('gives nothing through a bundle that Hive no longer has', () => {
    const w = buildWorld({ ...world, bundles: [create(BundleSchema, { name: 'x' })] });
    expect(w.direct('team:payments-core').filter((r) => r.bundle)).toEqual([]);
  });
});

describe('what a service says about a draft', () => {
  const world = buildWorld({
    service, bundles: [], central: [],
    policy: fromJson(PolicySchema, { rules: [{ principals: ['a'] }, { principals: ['a', 'b', 'group:c', 'd'] }], bundleAssignments: [{ principals: ['a', 'b'] }] }),
  });
  it('names who it is about instead of a path', () => {
    expect(placeOf(world, world.policy, 'rules[0].grants[2].permission')).toBe('Rule for a');
    expect(placeOf(world, world.policy, 'rules[1]')).toBe('Rule for a, b and 2 more');
    expect(placeOf(world, world.policy, 'bundle_assignments[0].bundle')).toBe('Bundle for a and b');
    for (const path of ['', 'groups[0].name', 'rules[9]']) expect(placeOf(world, world.policy, path)).toBeUndefined();
  });
  it('drops the path and "permission denied" from the message', () => {
    expect(plainMessage('rules[3].grants[0]: a rule has one scope', 'Rule for a')).toBe('Rule for a: a rule has one scope');
    expect(plainMessage('planner[4] (id "polr_1"): no instance has the key "x"')).toBe('No instance has the key "x"');
    expect(plainMessage('permission denied: only policy:super_admin may')).toBe('Only policy:super_admin may');
    expect(plainMessage('unknown group: x')).toBe('Unknown group: x');
  });
});
