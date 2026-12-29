// SPDX-License-Identifier: Apache-2.0
/**
 * Made-up sample data for the Access mock-up. No API is called. The shapes
 * follow the shared policy contract (workfort.policy.v1, Proto wi_0123c76f):
 *   - access only adds up: there are no "deny" rules;
 *   - an entry gives one holder one capability, or one Hive bundle;
 *   - an entry can be limited by the service's scope keys (Archive: repo and
 *     branch). Values may be patterns. No scope means everything;
 *   - privileged capabilities can't be limited;
 *   - Hive gives bundles centrally too, always for every service.
 * People, agents, teams and entries are generated from a fixed seed: 960
 * people, 240 agents and 60 teams, so each run and screenshot is the same.
 */
export type ServiceId = 'archive' | 'planner' | 'lounge' | 'hive';
export type HolderKind = 'team' | 'person' | 'agent';
/** Scope key to value or pattern. A missing key means everything. */
export type Scope = Record<string, string>;

export interface ScopeKey {
  key: string;
  label: string;
  /** "all repositories", for an empty field. */
  all: string;
  example: string;
  /** Known names to suggest while typing. */
  values: string[];
}
export interface Capability {
  id: string;
  label: string;
  description: string;
  group: string;
  /** The scope keys it can be limited by. */
  scopes: string[];
  privileged?: boolean;
}
export interface Service {
  id: ServiceId;
  name: string;
  about: string;
  scopeKeys: ScopeKey[];
  capabilities: Capability[];
}
export interface Holder {
  id: string;
  name: string;
  kind: HolderKind;
  members?: string[];
}
/** Exactly one of `capability` and `bundle` is set. */
export interface Entry {
  holder: string;
  capability?: string;
  bundle?: string;
  scope: Scope;
}
export interface Bundle {
  id: string;
  name: string;
  about: string;
  /** Given centrally, in Hive. */
  holders: string[];
  capabilities: Record<ServiceId, string[]>;
}
export interface Version {
  number: number;
  by: string;
  at: string;
  note: string;
  entries: Entry[];
}

// --- A small seeded random source -------------------------------------------

let seed = 20261222;
const rnd = () => {
  seed = (seed * 1664525 + 1013904223) % 4294967296;
  return seed / 4294967296;
};
const int = (n: number) => Math.floor(rnd() * n);
const pick = <T,>(list: T[]): T => list[int(list.length)]!;
const slug = (name: string) => name.normalize('NFD').replace(/[^\w\s-]/g, '').toLowerCase().replace(/\s+/g, '-');

// --- Teams, people and agents -----------------------------------------------

const AREAS = ['Payments', 'Platform', 'Design', 'Mobile', 'Search', 'Security', 'Data', 'Support', 'Growth', 'Identity',
  'Billing', 'Docs', 'Infrastructure', 'Media', 'Release'];
const PARTS = ['Core', 'Tools', 'Quality', 'Operations'];
const TEAM_NAMES = AREAS.flatMap((a) => PARTS.map((p) => `${a} ${p}`));

const FIRST = ['Ada', 'Amara', 'Anton', 'Bea', 'Carlos', 'Chidi', 'Dana', 'Elif', 'Emil', 'Farah', 'Goran', 'Hana', 'Ines',
  'Ivo', 'Jonas', 'Kaia', 'Kofi', 'Lena', 'Luca', 'Mei', 'Mira', 'Nadia', 'Noah', 'Olga', 'Omar', 'Priya', 'Rafael',
  'Rosa', 'Sam', 'Sana', 'Tomás', 'Uma', 'Viktor', 'Wen', 'Yara', 'Zoe'];
const LAST = ['Adeyemi', 'Almeida', 'Bauer', 'Castillo', 'Chen', 'Dubois', 'Eriksen', 'Fischer', 'Garcia', 'Haddad',
  'Ito', 'Jansen', 'Kaya', 'Kowalski', 'Lindqvist', 'Marino', 'Mensah', 'Moreno', 'Nair', 'Novak', 'Okafor', 'Petrov',
  'Quinn', 'Reed', 'Rossi', 'Sato', 'Silva', 'Tanaka', 'Varga', 'Weber'];
const JOBS = ['dev', 'review', 'release', 'triage'];

const names = FIRST.flatMap((f) => LAST.map((l) => `${f} ${l}`));
for (let i = names.length - 1; i > 0; i--) {
  const j = int(i + 1);
  [names[i], names[j]] = [names[j]!, names[i]!];
}
const byName = (a: Holder, b: Holder) => a.name.localeCompare(b.name);
const people: Holder[] = names
  .filter((n) => n !== 'Jonas Reed').slice(0, 959).concat('Jonas Reed')
  .map((name) => ({ id: slug(name), name, kind: 'person' as const }));
const agents: Holder[] = TEAM_NAMES.flatMap((t) =>
  JOBS.map((job) => ({ id: `${slug(t)}-${job}`, name: `${slug(t)}-${job}`, kind: 'agent' as const })));
const teams: Holder[] = TEAM_NAMES.map((name) => ({ id: `team:${slug(name)}`, name, kind: 'team' as const, members: [] as string[] }));
people.forEach((p, i) => {
  if (p.id === 'jonas-reed') return;
  // The last few belong to no team, as outside testers and new starters do.
  if (i < 920) teams[i % teams.length]!.members!.push(p.id);
  if (rnd() < 0.2) {
    const extra = pick(teams);
    if (!extra.members!.includes(p.id)) extra.members!.push(p.id);
  }
});
agents.forEach((a, i) => teams[Math.floor(i / JOBS.length)]!.members!.push(a.id));
for (const id of ['team:payments-core', 'team:release-operations']) {
  teams.find((t) => t.id === id)!.members!.push('jonas-reed');
}
/** Teams first, then people, then agents, each by name. */
export const HOLDERS: Holder[] = [...teams.sort(byName), ...people.sort(byName), ...agents.sort(byName)];

// --- Services ---------------------------------------------------------------

type Line = [id: string, label: string, description: string, scopes?: string];
/** scopes: r = repo, b = branch, ! = privileged. */
const caps = (group: string, keys: Record<string, string>, lines: Line[]): Capability[] =>
  lines.map(([id, label, description, scopes = '']) => ({
    id, label, description, group,
    scopes: Object.entries(keys).filter(([k]) => scopes.includes(k)).map(([, v]) => v),
    ...(scopes.includes('!') ? { privileged: true } : {}),
  }));

const RB = { r: 'repo', b: 'branch' };
const REPOS = AREAS.flatMap((a) => ['api', 'web', 'worker', 'infra', 'docs'].map((k) => `${slug(a)}-${k}`)).sort();
const BRANCHES = ['main', 'develop', 'release/*', 'hotfix/*', 'feat/*', 'docs/*'];

export const SERVICES: Service[] = [
  {
    id: 'archive',
    name: 'Archive',
    about: 'Repositories, pull requests and releases',
    scopeKeys: [
      { key: 'repo', label: 'Repository', all: 'all repositories', example: 'payments-*', values: REPOS },
      { key: 'branch', label: 'Branch', all: 'all branches', example: 'release/*', values: BRANCHES },
    ],
    capabilities: [
      ...caps('Code', RB, [
        ['repo:read', 'Read code', 'Browse, clone and download.', 'r'],
        ['repo:write', 'Push code', 'Push commits to branches that aren’t protected.', 'rb'],
        ['repo:push_protected', 'Push to protected branches', 'Skip the pull request on a protected branch.', 'rb'],
        ['repo:force_push', 'Force-push', 'Rewrite the history of a branch.', 'rb'],
        ['branch:create', 'Create branches', 'Start new branches.', 'rb'],
        ['branch:delete', 'Delete branches', 'Remove branches, merged or not.', 'rb'],
        ['tag:create', 'Create tags', 'Mark a commit with a version.', 'r'],
        ['tag:delete', 'Delete tags', 'Remove a version mark.', 'r'],
      ]),
      ...caps('Pull requests', RB, [
        ['pr:read', 'View pull requests', 'See changes, comments and checks.', 'r'],
        ['pr:create', 'Open pull requests', 'Propose a change.', 'rb'],
        ['pr:comment', 'Comment on pull requests', 'Write comments and suggestions.', 'r'],
        ['pr:review', 'Approve pull requests', 'Approve a change or ask for more work.', 'rb'],
        ['pr:merge', 'Merge pull requests', 'Merge once the checks pass.', 'rb'],
        ['pr:merge_bypass', 'Merge without checks', 'Merge even when a check fails.', 'rb'],
        ['pr:close', 'Close pull requests', 'Close other people’s pull requests.', 'r'],
      ]),
      ...caps('Issues', RB, [
        ['issue:read', 'View issues', 'See issues and their comments.', 'r'],
        ['issue:write', 'Edit issues', 'Open, change and comment on issues.', 'r'],
        ['issue:close', 'Close issues', 'Close or reopen any issue.', 'r'],
        ['issue:label', 'Manage labels', 'Create labels and put them on issues.', 'r'],
      ]),
      ...caps('Releases', RB, [
        ['release:read', 'View releases', 'See releases and download files.', 'r'],
        ['release:create', 'Publish releases', 'Create a release from a tag.', 'r'],
        ['release:delete', 'Delete releases', 'Remove a release and its files.', 'r'],
        ['package:read', 'Download packages', 'Pull packages and images.', 'r'],
        ['package:write', 'Publish packages', 'Push packages and images.', 'r'],
        ['package:delete', 'Delete packages', 'Remove a package version.', 'r'],
      ]),
      ...caps('Checks', RB, [
        ['ci:read', 'View checks', 'See runs and their logs.', 'r'],
        ['ci:run', 'Run checks', 'Start, stop and repeat a run.', 'rb'],
        ['ci:secrets', 'Manage check secrets', 'Add or replace secrets. Values stay hidden.', 'r'],
        ['ci:runners', 'Manage runners', 'Choose the machines that run checks.', 'r'],
      ]),
      ...caps('Repositories', RB, [
        ['repo:create', 'Create repositories', 'Start a new repository.', 'r'],
        ['repo:settings', 'Change repository settings', 'Edit the name, description and defaults.', 'r'],
        ['repo:protect', 'Protect branches', 'Set the rules for a protected branch.', 'rb'],
        ['repo:archive', 'Archive repositories', 'Make a repository read-only.', 'r'],
        ['repo:delete', 'Delete repositories', 'Remove a repository for good.', 'r'],
        ['webhook:admin', 'Manage webhooks', 'Send events to other tools.', 'r'],
        ['key:manage', 'Manage deploy keys', 'Add or remove keys for one repository.', 'r'],
      ]),
      ...caps('Administration', RB, [
        ['repo:forge_admin', 'Manage forge connections', 'Connect GitHub and other forges.', '!'],
        ['agent-key:manage', 'Manage agent keys', 'Issue and revoke keys for agents.', '!'],
        ['policy:read', 'View access', 'See this page.', '!'],
        ['policy:admin', 'Change access', 'Edit who can do what in Archive.', '!'],
      ]),
    ],
  },
  {
    id: 'planner',
    name: 'Planner',
    about: 'Work items and approvals',
    scopeKeys: [
      { key: 'project', label: 'Project', all: 'all projects', example: 'website-*', values: AREAS.map((a) => `${slug(a)}-sdlc`) },
      { key: 'instance', label: 'Instance', all: 'all instances', example: 'beta-*', values: ['beta-feedback', 'main', 'staging'] },
    ],
    capabilities: [
      ...caps('Work items', { p: 'project', i: 'instance' }, [
        ['item:read', 'View work items', 'See items, comments and their history.', 'pi'],
        ['item:write', 'Edit work items', 'Create items, change fields and comment.', 'pi'],
        ['item:approve', 'Approve steps', 'Pass or reject an item that waits for review.', 'pi'],
      ]),
      ...caps('Administration', { p: 'project' }, [
        ['template:write', 'Edit templates', 'Change the steps that new projects start with.', 'p'],
        ['bot:manage', 'Manage bots', 'Add bots and choose what starts them.', 'p'],
        ['policy:super_admin', 'Change access', 'Edit who can do what in Planner.', '!'],
      ]),
    ],
  },
  {
    id: 'lounge',
    name: 'Lounge',
    about: 'Channels and messages',
    scopeKeys: [
      { key: 'channel', label: 'Channel', all: 'all channels', example: 'design-*', values: AREAS.map(slug) },
    ],
    capabilities: [
      ...caps('Messages', { c: 'channel' }, [
        ['channel:read', 'Read messages', 'See messages and their history.', 'c'],
        ['channel:write', 'Send messages', 'Post, reply and react.', 'c'],
        ['channel:manage', 'Manage channels', 'Rename, archive and choose the members.', 'c'],
      ]),
    ],
  },
  {
    id: 'hive',
    name: 'Hive',
    about: 'Teams, roles and shared memory',
    scopeKeys: [
      { key: 'team', label: 'Team', all: 'all teams', example: 'payments-*', values: TEAM_NAMES.map(slug) },
    ],
    capabilities: [
      ...caps('Teams', { t: 'team' }, [
        ['team:read', 'View teams', 'See teams, their members and their projects.', 't'],
        ['team:write', 'Manage teams', 'Create teams and change who is in them.', 't'],
        ['memory:write', 'Write shared memory', 'Add and change notes that agents read.', 't'],
      ]),
      ...caps('Administration', {}, [
        ['policy:admin', 'Change access', 'Edit who can do what in Hive.', '!'],
      ]),
    ],
  },
];

// --- Bundles ----------------------------------------------------------------

const all = SERVICES[0]!.capabilities;
const readAll = all.filter((c) => c.id.endsWith(':read') && !c.privileged).map((c) => c.id);
const teamIds = (test: (name: string) => boolean) => teams.filter((t) => test(t.name)).map((t) => t.id);
const some = (list: Holder[], n: number) => [...new Set(Array.from({ length: n }, () => pick(list).id))];
const bundle = (
  id: string, name: string, about: string, holders: string[], archive: string[], planner: string[], lounge: string[], hive: string[],
): Bundle => ({ id, name, about, holders, capabilities: { archive, planner, lounge, hive } });

export const BUNDLES: Bundle[] = [
  bundle('contributor', 'Contributor', 'Everyday work in every service.',
    teamIds((n) => !n.startsWith('Support')),
    [...readAll, 'repo:write', 'branch:create', 'pr:create', 'pr:comment', 'issue:write', 'ci:run'],
    ['item:read', 'item:write'], ['channel:read', 'channel:write'], ['team:read']),
  bundle('reader', 'Reader', 'Sees everything, changes nothing.', teamIds((n) => n.startsWith('Support')),
    readAll, ['item:read'], ['channel:read'], ['team:read']),
  bundle('team-lead', 'Team lead', 'Runs a team: approvals, members and clean-up.', some(people, 60),
    ['pr:review', 'pr:merge', 'pr:close', 'issue:close', 'issue:label', 'branch:delete'],
    ['item:approve'], ['channel:manage'], ['team:write', 'memory:write']),
  bundle('release-manager', 'Release manager', 'Ships releases and packages.', ['team:release-operations', 'team:release-core'],
    ['tag:create', 'release:create', 'package:write', 'pr:merge'], ['item:approve'], ['channel:write'], []),
  bundle('reviewer', 'Reviewer', 'Reviews and approves changes.', some(agents, 30),
    ['repo:read', 'pr:read', 'pr:comment', 'pr:review'], ['item:read'], ['channel:read'], []),
  bundle('service-admin', 'Service admin', 'Full control, including who has access.', some(people, 5),
    all.map((c) => c.id), ['item:read', 'policy:super_admin'], ['channel:manage'], ['policy:admin']),
];

// --- Entries and history ----------------------------------------------------

const e = (holder: string, capability: string, scope: Scope = {}): Entry => ({ holder, capability, scope });
const b = (holder: string, id: string, scope: Scope = {}): Entry => ({ holder, bundle: id, scope });
const NOTES = ['Access for a new starter', 'Release week', 'Tidy up after a project', 'Team moved to a new repository',
  'New agent', 'Quarterly review', 'Hotfix access', 'Docs clean-up'];
const AUTHORS = ['Mira Okafor', 'Priya Nair', 'Omar Haddad', 'Lena Fischer'];
const limited = all.filter((c) => !c.privileged && c.id !== 'repo:delete');

/** The entries in the order they were added, then cut into versions. */
function history(first: Entry[], extra: Entry[], last: Entry[], count: number): Version[] {
  const list: Version[] = [];
  const start = Date.UTC(2026, 1, 2, 9);
  const step = (Date.UTC(2026, 11, 18, 14) - start) / count;
  for (let i = 0; i < count; i++) {
    const final = i === count - 1;
    const upTo = Math.ceil((extra.length * (i + 1)) / count);
    list.push({
      number: i + 1,
      by: AUTHORS[i % AUTHORS.length]!,
      at: new Date(start + step * (i + 1) + (i % 7) * 37 * 60000).toISOString(),
      note: i === 0 ? 'First setup' : final ? 'Release access for Jonas and the release agents' : NOTES[(i * 5) % NOTES.length]!,
      entries: [...first, ...extra.slice(0, upTo), ...(final ? last : [])],
    });
  }
  return list;
}

const extra: Entry[] = [];
const seen = new Set<string>();
for (const who of [...some(teams, 24), ...some(people, 90), ...some(agents, 50)]) {
  if (who === 'jonas-reed') continue;
  for (let n = 1 + int(3); n > 0; n--) {
    const c = pick(limited);
    if (seen.has(who + c.id)) continue;
    seen.add(who + c.id);
    const scope: Scope = {};
    if (rnd() < 0.85) scope.repo = rnd() < 0.5 ? pick(REPOS) : `${slug(pick(AREAS))}-*`;
    if (c.scopes.includes('branch') && rnd() < 0.5) scope.branch = pick(BRANCHES);
    extra.push(rnd() < 0.15 ? b(who, 'reviewer', scope.repo ? { repo: scope.repo } : {}) : e(who, c.id, scope));
  }
}

/** Oldest first. The last version is what is live. */
export const HISTORY: Record<ServiceId, Version[]> = {
  archive: history(
    [e('team:platform-core', 'agent-key:manage'), e('team:platform-core', 'repo:create')],
    extra,
    [
      b('jonas-reed', 'release-manager', { repo: 'payments-*' }),
      e('jonas-reed', 'repo:push_protected', { repo: 'payments-api', branch: 'release/*' }),
      e('jonas-reed', 'ci:secrets', { repo: 'payments-api' }),
      e('release-core-release', 'pr:merge', { branch: 'release/*' }),
    ],
    128,
  ),
  planner: history([e('team:platform-core', 'template:write')], some(people, 40).map((p) => e(p, 'item:approve', { project: `${slug(pick(AREAS))}-sdlc` })), [], 36),
  lounge: history([e('team:support-core', 'channel:manage', { channel: 'support' })], some(agents, 30).map((a) => e(a, 'channel:write', { channel: slug(pick(AREAS)) })), [], 22),
  hive: history([e('team:platform-core', 'team:write')], some(agents, 20).map((a) => e(a, 'memory:write', { team: slug(pick(TEAM_NAMES)) })), [], 14),
};
