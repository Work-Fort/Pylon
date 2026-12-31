// SPDX-License-Identifier: Apache-2.0
/**
 * Who has what under `workfort.policy.v1`, worked out from a service's policy,
 * Hive's bundles and Hive's team directory (Proto `docs/policy-v1.md`). Pure:
 * no requests and no signals. The service has the last word on every check;
 * this explains the documents, drafts included.
 */
import { clone, create, equals } from '@bufbuild/protobuf';
import {
  BundleAssignmentSchema, GrantSchema, PolicySchema, RuleSchema,
  type Bundle, type BundleAssignment, type Capability, type Grant, type ListCapabilitiesResponse, type Policy,
  type ScopeKey, type TeamDirectory,
} from '@workfort/proto';

/** Scope key to value pattern. A missing key means everything. */
export type Scope = Record<string, string>;
export type HolderKind = 'everyone' | 'group' | 'team' | 'person' | 'agent' | 'other';

/** Anything a policy can give access to. `id` is the principal as policies write it. */
export interface Holder {
  id: string;
  name: string;
  kind: HolderKind;
  /** Principals in this group or team. Missing for a team Hive doesn't list. */
  members?: string[];
}

export interface Service {
  /** The name in permissions, for example "archive". */
  id: string;
  label: string;
  capabilities: Capability[];
  scopeKeys: ScopeKey[];
}

/** Everything the screens are worked out from. */
export interface Source {
  service: Service;
  policy: Policy;
  bundles: Bundle[];
  /** Hive's own assignments of bundles. */
  central: BundleAssignment[];
  directory?: TeamDirectory;
}

export const toService = (label: string, list: ListCapabilitiesResponse): Service => ({
  id: list.service, label, capabilities: list.capabilities, scopeKeys: list.scopeKeys,
});

// --- Words ------------------------------------------------------------------

export const number = (n: number) => n.toLocaleString();
export const plural = (n: number, one: string, many = `${one}s`) => `${number(n)} ${n === 1 ? one : many}`;
const lower = (text: string) => text[0]!.toLowerCase() + text.slice(1);

const plain = (text: string) => text.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();
const wordsOf = (query: string) => plain(query).split(/\s+/).filter(Boolean);
/** Every word has to appear, in any order; accents and case don't matter. */
export function matcher(query: string): (text: string) => boolean {
  const words = wordsOf(query);
  return (text) => { const t = plain(text); return words.every((w) => t.includes(w)); };
}
export const capabilityText = (c: Capability) => `${c.label} ${c.description} ${c.category} ${c.name}`;

export function groupBy<T>(items: T[], key: (item: T) => string): Array<{ group: string; items: T[] }> {
  const groups = new Map<string, T[]>();
  for (const item of items) {
    const k = key(item);
    const list = groups.get(k);
    if (list) list.push(item); else groups.set(k, [item]);
  }
  return [...groups].map(([group, list]) => ({ group, items: list }));
}
export const byCategory = (items: Capability[]) => groupBy(items, (c) => c.category || 'Other');

// --- Where ------------------------------------------------------------------

/** A scope whose every value is `*` matches every resource, so it counts as none. */
export const isUnscoped = (s: Scope) => Object.values(s).every((v) => v === '*');
/** What the fields mean: empty and `*` are both everything. */
export const cleanScope = (s: Scope): Scope =>
  Object.fromEntries(Object.entries(s).map(([k, v]) => [k, v.trim()]).filter(([, v]) => v && v !== '*'));

const scopeId = (s: Scope) => (isUnscoped(s) ? '' : JSON.stringify(Object.entries(s).sort(([a], [z]) => (a < z ? -1 : 1))));

/** Each limit on its own: "repository payments-api" and "branch release/*", or only "Everywhere (unscoped)". */
export function scopeParts(service: Service, scope: Scope): string[] {
  if (isUnscoped(scope)) return ['Everywhere (unscoped)'];
  return Object.entries(scope).map(([k, v]) => {
    const label = lower(service.scopeKeys.find((s) => s.key === k)?.label || k);
    return v === '*' ? `every ${label}` : `${label} ${v}`;
  });
}
/** "repository payments-api, branch release/*", or "Everywhere (unscoped)". */
export const scopeText = (service: Service, scope: Scope): string => scopeParts(service, scope).join(', ');
/** Several scopes that all apply, for example a bundle's own and its assignment's. */
export const scopesText = (service: Service, scopes: Scope[]) => {
  const limits = scopes.filter((s) => !isUnscoped(s));
  return limits.length ? limits.map((s) => scopeText(service, s)).join(', and ') : scopeText(service, {});
};

const patterns = new Map<string, RegExp>();
function matches(pattern: string, value: string, syntax: string): boolean {
  if (pattern === '*' || pattern === value) return true;
  if (syntax !== 'glob' || !/[*?]/.test(pattern)) return false;
  let re = patterns.get(pattern);
  if (!re) {
    const source = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
    re = new RegExp(`^${source}$`, 's');
    patterns.set(pattern, re);
  }
  return re.test(value);
}
/** Whether a grant applies at `asked`. A place that isn't named asks about all of them. */
export const covers = (service: Service, scopes: Scope[], asked: Scope) =>
  scopes.every((scope) => isUnscoped(scope) || Object.entries(scope).every(([k, pattern]) => (
    asked[k] === undefined
      ? pattern === '*'
      : matches(pattern, asked[k], service.scopeKeys.find((s) => s.key === k)?.valueSyntax ?? ''))));

// --- Grants -----------------------------------------------------------------

/** The contract: a limit the capability doesn't have means the grant doesn't apply to it. */
export const fits = (c: Capability, scope: Scope) =>
  isUnscoped(scope) || Object.keys(scope).every((k) => c.scopeKeys.includes(k));
/** Privileged capabilities that a service doesn't let anyone narrow. */
export const alwaysEverywhere = (c: Capability) => c.privileged && !c.scopeKeys.length;

const isNamed = (c: Capability, permission: string) => c.name === permission || c.aliases.includes(permission);
export const findCapability = (service: Service, permission: string) =>
  service.capabilities.find((c) => isNamed(c, permission));

/**
 * Whether `permission` gives `c`, where `scopes` all apply.
 *   - A limited privileged capability comes only from a rule that names it.
 *   - An explicit-only capability comes only from a rule that names it: never
 *     from a wildcard, nor from a bundle, even one that names it.
 *   - A wildcard resource leaves privileged capabilities out; a wildcard
 *     service doesn't. The bare `*` is everything the service has.
 */
export function gives(permission: string, scopes: Scope[], c: Capability, inBundle: boolean): boolean {
  if (!scopes.every((s) => fits(c, s))) return false;
  const limited = !scopes.every(isUnscoped);
  if (isNamed(c, permission)) return !inBundle || !(c.explicitOnly || (c.privileged && limited));
  if (c.explicitOnly) return false;
  if (permission === '*') return !inBundle && !(c.privileged && limited);
  const [service, resource, action, ...more] = permission.split(':');
  const [cs, cr, ca] = c.name.split(':');
  if (more.length || action !== ca || (service !== '*' && service !== cs)) return false;
  if (resource === '*') return !c.privileged;
  return resource === cr && !(c.privileged && limited);
}
export const isWildcard = (permission: string) => permission.split(':').includes('*');

export function permissionLabel(service: Service, permission: string): string {
  if (permission === '*') return `Everything in ${service.label}`;
  const known = findCapability(service, permission);
  if (known) return known.label;
  const [s, resource, action] = permission.split(':');
  if (resource === '*' && action) return `Every ordinary “${action}” capability`;
  if (s === '*') return findCapability(service, `${service.id}:${resource}:${action}`)?.label ?? permission;
  return permission;
}
/** What a bundle gives in this service when it is assigned with `scope`. */
export const bundleCapabilities = (service: Service, bundle: Bundle, scope: Scope = {}) =>
  service.capabilities.filter((c) => bundle.grants.some((g) => gives(g.permission, [g.scope, scope], c, true)));

// --- Who has what -----------------------------------------------------------

/** One reason a holder has a capability. */
export interface Reason {
  capability: Capability;
  /** Every one of them applies. */
  scopes: Scope[];
  permission: string;
  bundle?: Bundle;
  /** True when set in the service itself; false when it comes from Hive. */
  local: boolean;
  /** The group, team or "everyone" it came through. */
  via?: Holder;
}

/** Something set in the service for one holder: the unit the editor changes. */
export interface Entry {
  holder: string;
  at: { rule: number; grant: number } | { assignment: number };
  /** Exactly one of `permission` and `bundle` is set. */
  permission?: string;
  bundle?: string;
  scope: Scope;
  note: string;
}
/** The same for two entries that give the same thing. */
export const entryId = (e: Pick<Entry, 'holder' | 'permission' | 'bundle' | 'scope'>) =>
  JSON.stringify([e.holder, e.permission ?? null, e.bundle ?? null, scopeId(e.scope)]);

export function entriesOf(policy: Policy): Entry[] {
  return [
    ...policy.bundleAssignments.flatMap((a, assignment) => a.principals.map((holder): Entry => (
      { holder, at: { assignment }, bundle: a.bundle, scope: a.scope, note: a.description }))),
    ...policy.rules.flatMap((r, rule) => r.principals.flatMap((holder) => r.grants.map((g, grant): Entry => (
      { holder, at: { rule, grant }, permission: g.permission, scope: g.scope, note: r.description })))),
  ];
}
export const entryLabel = (source: Pick<Source, 'service' | 'bundles'>, e: Pick<Entry, 'permission' | 'bundle'>) => (e.bundle
  ? `${bundleLabel(source.bundles, e.bundle)} bundle`
  : permissionLabel(source.service, e.permission!));
export const bundleLabel = (bundles: Bundle[], name: string) => bundles.find((b) => b.name === name)?.label || name;

const ORDER: HolderKind[] = ['everyone', 'group', 'team', 'person', 'agent', 'other'];
const isActor = (h: Holder) => h.kind === 'person' || h.kind === 'agent' || h.kind === 'other';

/** The source with everything looked up once, so that 1,000s of holders stay quick. */
export interface World extends Source {
  /** Everyone, then groups, teams, people and agents, each by name. */
  holders: Holder[];
  /** People, agents and names that Hive doesn't list. */
  actors: Holder[];
  entries: Entry[];
  /** Teams with access whose members Hive doesn't list. */
  unknownTeams: Holder[];
  holder: (id: string) => Holder;
  /** The teams and groups it is in, and "everyone". */
  containers: (id: string) => Holder[];
  /** What it was given itself. */
  direct: (id: string) => Reason[];
  /** Everything it ends up with. */
  effective: (id: string) => Reason[];
  /** The holders that match, best first. Names come before members of a matching team. */
  find: (query: string, from?: Holder[]) => Holder[];
}

export function buildWorld(source: Source): World {
  const { service, policy, bundles, central, directory } = source;
  const entries = entriesOf(policy);
  const holders = new Map<string, Holder>();
  // Policies may name a person by their sign-in ID; show them as one person.
  const alias = new Map<string, string>();
  const canonical = (id: string) => alias.get(id) ?? id;

  for (const team of directory?.teams ?? []) {
    const members = team.members.map((m) => {
      const id = m.username || m.principal;
      if (m.principal && m.principal !== id) alias.set(m.principal, id);
      if (!holders.has(id)) holders.set(id, { id, name: id, kind: m.kind === 'agent' ? 'agent' : 'person' });
      return id;
    });
    holders.set(`team:${team.slug}`, { id: `team:${team.slug}`, name: team.displayName || team.slug, kind: 'team', members });
  }
  for (const g of policy.groups) {
    holders.set(`group:${g.name}`, { id: `group:${g.name}`, name: g.name, kind: 'group', members: g.members.map(canonical) });
  }
  const add = (id: string) => {
    if (holders.has(id)) return;
    const [prefix, ...rest] = id.split(':');
    const name = rest.join(':');
    if (id === '*') holders.set(id, { id, name: 'Everyone', kind: 'everyone' });
    else if ((prefix === 'team' || prefix === 'group') && name) holders.set(id, { id, name, kind: prefix });
    else holders.set(id, { id, name: id, kind: 'other' });
  };
  for (const g of policy.groups) g.members.map(canonical).forEach(add);
  for (const e of entries) add(canonical(e.holder));
  for (const a of central) a.principals.map(canonical).forEach(add);

  const direct = new Map<string, Reason[]>();
  const put = (id: string, reasons: Reason[]) => {
    const list = direct.get(id);
    if (list) list.push(...reasons); else direct.set(id, [...reasons]);
  };
  // Rules can name 1,000s of principals: work each grant out once.
  const given = (permission: string, scopes: Scope[], bundle: Bundle | undefined, local: boolean) =>
    service.capabilities.filter((c) => gives(permission, scopes, c, !!bundle))
      .map((capability): Reason => ({ capability, scopes, permission, bundle, local }));
  for (const rule of policy.rules) {
    const reasons = rule.grants.flatMap((g) => given(g.permission, [g.scope], undefined, true));
    for (const p of rule.principals) put(canonical(p), reasons);
  }
  const assign = (list: BundleAssignment[], local: boolean) => {
    for (const a of list) {
      const bundle = bundles.find((b) => b.name === a.bundle);
      const reasons = bundle?.grants.flatMap((g) => given(g.permission, [g.scope, a.scope], bundle, local)) ?? [];
      for (const p of a.principals) put(canonical(p), reasons);
    }
  };
  assign(policy.bundleAssignments, true);
  assign(central, false);

  const parents = new Map<string, Holder[]>();
  for (const h of holders.values()) {
    for (const m of new Set(h.members)) {
      const list = parents.get(m);
      if (list) list.push(h); else parents.set(m, [h]);
    }
  }
  const everyone = holders.get('*');
  const containers = (id: string): Holder[] => {
    const found = new Set<Holder>();
    const walk = (of: string) => {
      for (const h of parents.get(of) ?? []) if (!found.has(h)) { found.add(h); walk(h.id); }
    };
    walk(id);
    const self = holders.get(id);
    return [...found, ...(everyone && self && isActor(self) ? [everyone] : [])];
  };

  const sorted = [...holders.values()].sort((a, z) => (
    ORDER.indexOf(a.kind) - ORDER.indexOf(z.kind) || (a.name < z.name ? -1 : a.name > z.name ? 1 : 0)));
  const names = new Map(sorted.map((h) => [h.id, plain(h.name)]));
  const texts = new Map(sorted.map((h) => [h.id, plain([h.name, h.id, ...(parents.get(h.id) ?? []).map((t) => t.name)].join(' '))]));
  const directOf = (id: string) => direct.get(id) ?? [];
  const holder = (id: string) => holders.get(canonical(id)) ?? { id, name: id, kind: 'other' as const };
  return {
    ...source,
    entries: entries.map((e) => ({ ...e, holder: canonical(e.holder) })),
    holders: sorted,
    actors: sorted.filter(isActor),
    unknownTeams: sorted.filter((h) => h.kind === 'team' && !h.members && direct.has(h.id)),
    holder,
    containers,
    direct: directOf,
    effective: (id) => [
      ...directOf(id),
      ...containers(id).flatMap((via) => directOf(via.id).map((r) => ({ ...r, via }))),
    ],
    find: (query, from = sorted) => {
      const words = wordsOf(query);
      if (!words.length) return from;
      const ranks: Holder[][] = [[], [], []];
      for (const h of from) {
        const name = names.get(h.id)!;
        if (words.every((w) => name.includes(w))) ranks[name.startsWith(words[0]!) ? 0 : 1]!.push(h);
        else if (words.every((w) => texts.get(h.id)!.includes(w))) ranks[2]!.push(h);
      }
      return ranks.flat();
    },
  };
}

export const KIND_LABEL: Record<HolderKind, string> = {
  everyone: 'Everyone', group: 'Group', team: 'Team', person: 'Person', agent: 'Agent', other: 'Not in a Hive team',
};
export function holderParts(world: World, h: Holder): string[] {
  if (h.kind === 'everyone') return ['Every person and agent'];
  if (h.kind === 'group') return [`Group in ${world.service.label}`, plural(h.members?.length ?? 0, 'member')];
  if (h.kind === 'team') return ['Team', h.members ? plural(h.members.length, 'member') : 'members unknown'];
  if (h.kind === 'other') return [KIND_LABEL.other];
  const [first, ...more] = world.containers(h.id).filter((c) => c.kind === 'team');
  return first ? [KIND_LABEL[h.kind], `${first.name}${more.length ? ` and ${more.length} more` : ''}`] : [KIND_LABEL[h.kind]];
}
export const aboutHolder = (world: World, h: Holder): string => holderParts(world, h).join(', ');
/** Where access comes from, in the same words on every screen. */
export const sourceName = (service: Service, r: Reason) => (r.bundle
  ? `${r.bundle.label || r.bundle.name} bundle, ${r.local ? `set in ${service.label}` : 'from Hive'}`
  : `Set in ${service.label}`);

export const throughText = (via: Holder) => (via.kind === 'everyone' ? 'Given to everyone' : `Through ${via.name}`);

// --- Who can do this? -------------------------------------------------------

export interface Hit { who: Holder; reasons: Reason[] }
export interface Origin { id: string; title: string; caption: string; hits: Hit[] }
export interface Answer { can: Hit[]; partly: Hit[]; origins: Origin[] }

export function whoCan(world: World, capability: Capability, asked: Scope): Answer {
  const answer: Answer = { can: [], partly: [], origins: [] };
  for (const who of world.actors) {
    const reasons = world.effective(who.id).filter((r) => r.capability === capability);
    const here = reasons.filter((r) => covers(world.service, r.scopes, asked));
    if (here.length) answer.can.push({ who, reasons: here });
    else if (reasons.length) answer.partly.push({ who, reasons });
  }
  // What gives the access: each bundle, each team or group with its own rule, then single people and agents.
  const found = new Map<string, Origin & { through: Set<string>; own: boolean }>();
  for (const hit of answer.can) {
    for (const r of hit.reasons) {
      const id = r.bundle ? `bundle/${r.bundle.name}/${r.local}` : r.via?.id ?? 'direct';
      let o = found.get(id);
      if (!o) {
        const title = r.bundle ? sourceName(world.service, r) : r.via ? throughText(r.via) : 'Given to them directly';
        o = { id, title, caption: `Set in ${world.service.label}`, hits: [], through: new Set(), own: false };
        found.set(id, o);
      }
      if (r.via) o.through.add(r.via.id); else o.own = true;
      if (r.bundle) {
        const ways = [o.through.size && `through ${plural(o.through.size, 'team or group', 'teams and groups')}`, o.own && 'directly'];
        const text = ways.filter(Boolean).join(' and ');
        o.caption = `Given ${text}`;
      }
      if (o.hits.at(-1) !== hit) o.hits.push(hit);
    }
  }
  answer.origins = [...found.values()].sort((a, z) => z.hits.length - a.hits.length);
  return answer;
}

// --- What a service says about a draft --------------------------------------

/** Who the rule or assignment at `path` of `policy` is for, for example "rules[2].grants[0]". */
export function placeOf(world: World, policy: Policy, path: string): string | undefined {
  const [, list, at] = /^(rules|bundle_assignments)\[(\d+)\]/.exec(path) ?? [];
  if (!list) return undefined;
  const principals = (list === 'rules' ? policy.rules : policy.bundleAssignments)[Number(at)]?.principals ?? [];
  const names = [...new Set(principals.map((p) => world.holder(p).name))];
  if (!names.length) return undefined;
  const more = names.length - 2;
  return `${list === 'rules' ? 'Rule' : 'Bundle'} for ${more > 0 ? `${names.slice(0, 2).join(', ')} and ${number(more)} more` : names.join(' and ')}`;
}
/** Services start a message with the path in the document, or "permission denied". People get `place` instead. */
export function plainMessage(message: string, place?: string): string {
  const text = message.replace(/^permission denied: /i, '').replace(/^[a-z_]+\[\d+\]\S*(?: \(id "[^"]*"\))?: /, '');
  return place ? `${place}: ${text}` : text.charAt(0).toUpperCase() + text.slice(1);
}

// --- Changes ----------------------------------------------------------------
// Each returns a new policy. A rule or assignment can name several principals:
// a change for one of them must leave the others as they are.

const sole = (list: string[], who: (id: string) => boolean) => list.every(who);

/** Takes one entry away from its holder, or with `scope`, changes where it applies. */
export function changeEntry(world: World, entry: Entry, scope?: Scope): Policy {
  const policy = clone(PolicySchema, world.policy);
  const mine = (p: string) => world.holder(p).id === entry.holder;
  if ('assignment' in entry.at) {
    const a = policy.bundleAssignments[entry.at.assignment]!;
    if (sole(a.principals, mine)) {
      if (scope) a.scope = scope;
      else policy.bundleAssignments.splice(entry.at.assignment, 1);
      return policy;
    }
    a.principals = a.principals.filter((p) => !mine(p));
    if (scope) {
      policy.bundleAssignments.push(create(BundleAssignmentSchema, {
        bundle: a.bundle, principals: [entry.holder], scope, description: a.description,
      }));
    }
    return policy;
  }
  const { rule: at, grant } = entry.at;
  const rule = policy.rules[at]!;
  const changed = (grants: Grant[]) => (scope
    ? grants.map((g, i) => (i === grant ? create(GrantSchema, { permission: g.permission, scope }) : g))
    : grants.filter((_, i) => i !== grant));
  if (sole(rule.principals, mine)) {
    rule.grants = changed(rule.grants);
    if (!rule.grants.length) policy.rules.splice(at, 1);
    return policy;
  }
  rule.principals = rule.principals.filter((p) => !mine(p));
  const own = changed(rule.grants);
  if (own.length) {
    policy.rules.splice(at + 1, 0, create(RuleSchema, {
      principals: [entry.holder], grants: own.map((g) => clone(GrantSchema, g)), description: rule.description,
    }));
  }
  return policy;
}

export interface Addition { holder: string; permissions?: string[]; bundle?: string; scope: Scope }
export function addAccess(world: World, { holder, permissions = [], bundle, scope }: Addition): Policy {
  const policy = clone(PolicySchema, world.policy);
  const has = new Set(world.entries.map(entryId));
  if (bundle && !has.has(entryId({ holder, bundle, scope }))) {
    policy.bundleAssignments.push(create(BundleAssignmentSchema, { bundle, principals: [holder], scope }));
  }
  const grants = permissions.filter((permission) => !has.has(entryId({ holder, permission, scope })))
    .map((permission) => create(GrantSchema, { permission, scope }));
  if (!grants.length) return policy;
  // A rule with a note says what it is for, so new access doesn't go in it.
  const own = policy.rules.find((r) => !r.description && r.principals.length === 1 && world.holder(r.principals[0]!).id === holder);
  if (own) own.grants.push(...grants);
  else policy.rules.push(create(RuleSchema, { principals: [holder], grants }));
  return policy;
}

// --- Differences ------------------------------------------------------------

export interface DiffLine { kind: 'add' | 'del'; text: string; mark: string }
export interface DiffGroup { title: string; lines: DiffLine[] }
export const countChanges = (groups: DiffGroup[]) => groups.reduce((n, g) => n + g.lines.length, 0);

/** The difference between two policies, one group per holder that changed. */
export function diffPolicies(world: World, before: Policy, after: Policy): DiffGroup[] {
  if (before === after) return [];
  const groups = new Map<string, DiffLine[]>();
  const put = (title: string, line: DiffLine) => {
    const list = groups.get(title);
    if (list) list.push(line); else groups.set(title, [line]);
  };
  const compare = <T,>(was: Map<string, T>, now: Map<string, T>, show: (item: T) => [title: string, text: string, mark: string]) => {
    const each = (from: Map<string, T>, other: Map<string, T>, kind: 'add' | 'del') => {
      for (const [id, item] of from) {
        if (other.has(id)) continue;
        const [title, text, mark] = show(item);
        put(title, { kind, text, mark });
      }
    };
    each(was, now, 'del');
    each(now, was, 'add');
  };
  const entries = (p: Policy) => new Map(entriesOf(p).map((e) => {
    const own = { ...e, holder: world.holder(e.holder).id };
    return [entryId(own), own] as const;
  }));
  compare(entries(before), entries(after), (e) => (
    [world.holder(e.holder).name, `${entryLabel(world, e)}: `, scopeText(world.service, e.scope)]));
  const members = (p: Policy) => new Map(p.groups.flatMap((g) => g.members.map((m) => (
    [JSON.stringify([g.name, m]), { group: g.name, member: world.holder(m).name }] as const))));
  compare(members(before), members(after), (m) => [`Group ${m.group}`, 'Member: ', m.member]);
  const tests = (p: Policy) => new Map(p.tests.map((t) => (
    [JSON.stringify([t.name, t.principal, scopeId(t.resource), t.allow, t.deny]), t] as const)));
  compare(tests(before), tests(after), (t) => ['Tests', 'Test: ', t.name || `for ${t.principal}`]);
  const settings = (p: Policy) => new Map(Object.entries(p.serviceSettings ?? {})
    .map(([key, value]) => [JSON.stringify([key, value]), key] as const));
  compare(settings(before), settings(after), (key) => ['Other settings', 'Setting: ', key]);
  return [...groups].map(([title, lines]) => ({ title, lines }));
}
export const samePolicy = (a: Policy, z: Policy) => a === z || equals(PolicySchema, a, z);
