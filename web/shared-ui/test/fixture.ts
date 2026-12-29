// SPDX-License-Identifier: Apache-2.0
/**
 * Test data on the wire: the design's 960 people, 240 agents and 60 teams
 * (`design/access/data.ts`, a fixed seed), as a service and Hive send them.
 */
import { BUNDLES, HISTORY, HOLDERS, SERVICES, type Entry, type ServiceId } from './data';

export const FORT = 'home';
export const BASE = `/forts/${FORT}/api/archive/api/v1/policy/shared`;
export const HIVE = `/forts/${FORT}/api/directory/v1`;
export const PEOPLE_AND_AGENTS = HOLDERS.filter((h) => h.kind !== 'team').length;

/** Given only by a rule that names it. The service-admin bundle names it too, which gives nothing. */
export const EXPLICIT = 'archive:web:act';
/** This version adds a group of everyone, for a difference of over 1,000 lines. The next one drops it. */
export const LONG_VERSION = 122;

const long = (service: ServiceId, id: string) => `${service}:${id}`;
const archive = SERVICES[0]!;

export const capabilitiesBody = {
  service: 'archive',
  capabilities: [
    ...archive.capabilities.map((c) => ({
      name: long('archive', c.id), label: c.label, description: c.description, aliases: [c.id],
      ...(c.privileged ? { privileged: true } : {}), scope_keys: c.scopes, category: c.group,
    })),
    {
      name: EXPLICIT, label: 'Act for another person', description: 'Do anything that person can do, in their name.',
      privileged: true, explicit_only: true, category: 'Administration',
    },
  ],
  scope_keys: archive.scopeKeys.map((k) => ({
    key: k.key, label: k.label, description: `${k.label} name pattern.`, value_syntax: 'glob', examples: [k.example, '*'],
  })),
};

const rule = (e: Entry) => ({ principals: [e.holder], grants: [{ permission: long('archive', e.capability!), scope: e.scope }] });
const assignment = (e: Entry) => ({ bundle: e.bundle!, principals: [e.holder], scope: e.scope });
/** What only the build has to show: a shared rule, a group, everyone, "*", and a team Hive doesn't know. */
const special = [
  { id: 'leads', principals: ['group:leads', 'team:left-hive'], grants: [{ permission: 'pr:merge', scope: { branch: 'release/*' } }], description: 'Leads merge releases' },
  { id: 'owner', principals: ['ada-chen'], grants: [{ permission: '*', scope: { repo: '*' } }] },
  { id: 'all-read', principals: ['*'], grants: [{ permission: 'archive:package:read' }] },
];
export const policyBody = (entries: Entry[]) => ({
  groups: [{ name: 'leads', members: ['jonas-reed', 'release-core-release'] }],
  bundle_assignments: entries.filter((e) => e.bundle).map(assignment),
  rules: [...special, ...entries.filter((e) => e.capability).map(rule)],
  tests: [{ name: 'Jonas can’t delete repositories', principal: 'jonas-reed', deny: ['archive:repo:delete'] }],
  service_settings: { limits: { size: '1GiB' } },
});
const versions = HISTORY.archive;
const revisionBody = (v: (typeof versions)[number]) => ({
  revision: String(v.number), sha256: 'ab'.repeat(32), created_by: v.by, note: v.note, created_at: v.at,
});
export const getPolicyBody = (canReplace: boolean) => ({
  snapshot: { revision: revisionBody(versions.at(-1)!), policy: policyBody(versions.at(-1)!.entries), hujson: '{}' },
  ...(canReplace ? { can_replace: true } : {}),
});
export const revisionsBody = (before = Infinity, limit = 50) => {
  const older = versions.filter((v) => v.number < before).reverse();
  const page = older.slice(0, limit).map(revisionBody);
  return { revisions: page, ...(older.length > limit ? { next_before: page.at(-1)!.revision } : {}) };
};
export const revisionSnapshotBody = (n: number) => {
  const v = versions.find((x) => x.number === n)!;
  const policy = policyBody(v.entries);
  if (n === LONG_VERSION) policy.groups.push({ name: 'all-hands', members: HOLDERS.filter((h) => h.kind !== 'team').map((h) => h.id) });
  return { snapshot: { revision: revisionBody(v), policy, hujson: '{}' } };
};

export const bundlesBody = {
  version: 'bv-1',
  max_age: '900s',
  bundles: BUNDLES.map((b) => ({
    name: b.id, label: b.name, description: b.about,
    grants: b.id === 'reader'
      ? [{ permission: '*:*:read' }]
      : [
        ...SERVICES.flatMap((s) => b.capabilities[s.id].map((c) => ({ permission: long(s.id, c) }))),
        ...(b.id === 'service-admin' ? [{ permission: EXPLICIT }] : []),
      ],
    ...(b.id === 'service-admin' ? { privileged: true } : {}),
  })),
  assignments: [
    ...BUNDLES.flatMap((b) => b.holders.map((h) => ({ id: `${b.id}-${h.replace(':', '-')}`, bundle: b.id, principals: [h] }))),
    { id: 'role-auditor', bundle: 'reader', principals: ['ada-chen', 'mira-okafor'], description: 'Role auditor' },
  ],
};
/** One bundle, as Hive sends it: `can_replace` is left out when it is false. */
export const bundleBody = (name: string, canReplace = true) => {
  const bundle = bundlesBody.bundles.find((b) => b.name === name);
  return bundle && { ...bundle, ...(canReplace ? { can_replace: true } : {}), revision: 7 };
};
const kinds = new Map(HOLDERS.map((h) => [h.id, h.kind === 'agent' ? 'agent' : 'user']));
const member = (id: string) => ({ kind: kinds.get(id), principal: kinds.get(id) === 'user' ? `sub-${id}` : id, username: id });
/** Forty people are in no team: they join the last one, since the directory lists people by team. */
const inTeams = new Set(HOLDERS.flatMap((h) => h.members ?? []));
const loose = HOLDERS.filter((h) => h.kind === 'person' && !inTeams.has(h.id)).map((h) => h.id);
export const directoryBody = {
  etag: 'd-1',
  teams: [
    ...HOLDERS.filter((h) => h.kind === 'team').map((t) => ({
      id: `tm_${t.id.slice(5)}`, slug: t.id.slice(5), display_name: t.name, members: t.members!.map(member),
    })),
    { id: 'tm_newcomers', slug: 'newcomers', display_name: 'Newcomers', members: loose.map(member) },
  ],
};
export const serviceEntry = {
  name: 'archive', label: 'Archive', route: '/archive', connected: true, ui: true, display: 'nav',
  capabilities: ['workfort.policy.v1'], capability_base_paths: { 'workfort.policy.v1': '/api/v1/policy/shared' },
};

// --- Planner, whose saving differs: no bundles, one scope for each rule, and delegated admins.
// Names and answers are those of Planner v0.134.0, with the `bundles_supported` that it sends since wi_1c6ba749.
export const PLANNER_BASE = `/forts/${FORT}/api/planner/v1/policy/shared`;
export const plannerEntry = {
  ...serviceEntry, name: 'planner', label: 'Planner', route: '/planner', capability_base_paths: { 'workfort.policy.v1': '/v1/policy/shared' },
};
const plannerCapability = (name: string, category: string, label: string, description: string, scope_keys: string[], privileged = false) => (
  { name: `planner:${name}`, category, label, description, scope_keys, aliases: [name], ...(privileged ? { privileged } : {}) });
export const plannerCapabilitiesBody = {
  service: 'planner',
  bundles_supported: false,
  capabilities: [
    plannerCapability('project:read', 'Projects', 'Read projects', 'See projects and their settings.', ['project']),
    plannerCapability('template:read', 'Workflows', 'Read workflow templates', 'See the templates that workflows are made from.', []),
    plannerCapability('work_item:read', 'Work items', 'Read work items', 'See work items with their comments, history and milestones.', ['project', 'instance']),
    plannerCapability('work_item:transition', 'Work items', 'Move and change work items', 'Move, approve, reject, assign and edit existing work items.', ['project', 'instance']),
    plannerCapability('audit:read', 'Audit', 'Read the audit trail', 'See who did what and when.', ['project'], true),
    plannerCapability('policy:operate', 'Permissions', 'Onboard people and agents', 'Change groups and rules that give no administrative permission.', [], true),
    plannerCapability('policy:super_admin', 'Permissions', 'Administer permissions', 'Make any change to the permission policy.', [], true),
  ],
  scope_keys: [
    { key: 'project', label: 'Project', value_syntax: 'project', description: 'A project name or a pattern for names.', examples: ['planner', 'app-*'] },
    { key: 'instance', label: 'Workflow', value_syntax: 'instance', description: 'One workflow of the project.', examples: ['feedback'] },
  ],
};
export const plannerPolicyBody = {
  groups: [{ name: 'operators', members: ['jonas-reed'] }],
  rules: [
    { id: 'r-admin', principals: ['ada-chen'], grants: [{ permission: '*' }] },
    { id: 'r-ops', principals: ['group:operators'], grants: [{ permission: 'planner:policy:operate' }] },
    { id: 'r-kaia', principals: ['kaia-ito'], grants: [{ permission: 'planner:work_item:read', scope: { project: 'website' } }] },
  ],
};
const plannerVersions = [
  { revision: '2', created_by: 'ada-chen', note: 'Kaia reads the website’s items', created_at: '2026-12-22T09:30:00Z' },
  { revision: '1', created_by: 'ada-chen', note: 'First version', created_at: '2026-12-20T09:30:00Z' },
];
/** Planner's answer to `validate`. The delegated admin who asks may not change who has a privileged permission. */
export function plannerReport(policy: { rules?: { grants: { permission: string; scope?: Record<string, string> }[] }[]; bundle_assignments?: unknown[] }) {
  const bundles = policy.bundle_assignments ?? [];
  if (bundles.length) {
    return {
      issues: bundles.map((_, i) => ({
        severity: 'error', code: 'unknown_bundle', path: `bundle_assignments[${i}].bundle`,
        message: `bundle_assignments[${i}]: Planner does not support shared bundles yet`,
      })),
    };
  }
  const rules = policy.rules ?? [];
  const issues = rules.flatMap((r, i) => {
    const scopes = new Set(r.grants.map((g) => JSON.stringify(g.scope ?? {}))).size;
    return scopes < 2 ? [] : [{
      severity: 'warning', code: 'rule_split', path: `rules[${i}].grants`,
      message: `rules[${i}]: a Planner rule has one scope, so this one is saved as ${scopes} rules`,
    }];
  });
  if (!rules.some((r) => r.grants.some((g) => g.permission === 'planner:audit:read'))) return { valid: true, issues };
  return { issues: [...issues, { severity: 'error', code: 'policy_admin_required', message: PLANNER_REFUSAL }] };
}
export const PLANNER_REFUSAL = 'permission denied: only policy:super_admin may change who holds a privileged permission (planner:audit:read)';
function answerPlannerRead(path: string): unknown {
  if (path === '') return { snapshot: { revision: plannerVersions[0], policy: plannerPolicyBody, hujson: '{}' }, can_replace: true };
  if (path === '/capabilities') return plannerCapabilitiesBody;
  if (path === '/revisions') return { revisions: plannerVersions };
  if (path === '/revisions/2') return { snapshot: { revision: plannerVersions[0], policy: plannerPolicyBody, hujson: '{}' } };
  if (path === '/revisions/1') {
    return { snapshot: { revision: plannerVersions[1], policy: { ...plannerPolicyBody, rules: plannerPolicyBody.rules.slice(0, 2) }, hujson: '{}' } };
  }
  return undefined;
}

// --- Machines, which takes its policy only as text: its rules have limits and a VM scope that the structured form can't hold.
export const MACHINES_BASE = `/forts/${FORT}/api/machines/v1/policy/shared`;
export const machinesEntry = {
  ...serviceEntry, name: 'machines', label: 'Machines', route: '/machines', capability_base_paths: { 'workfort.policy.v1': '/v1/policy/shared' },
};
const machinesCapability = (name: string, label: string, description: string, privileged = false) => (
  { name: `machines:${name}`, category: 'Machines', label, description, aliases: [name], ...(privileged ? { privileged } : {}) });
export const machinesCapabilitiesBody = {
  service: 'machines',
  bundles_supported: false,
  capabilities: [
    machinesCapability('vm:read', 'View VMs', 'See virtual machines and their state.'),
    machinesCapability('vm:launch', 'Launch VMs', 'Start new virtual machines.'),
    machinesCapability('vm:delete', 'Delete VMs', 'Delete virtual machines and their disks.'),
    machinesCapability('policy:admin', 'Administer permissions', 'Make any change to the permission policy.', true),
  ],
};
/** With what an edit has to leave alone: comments, limits, a VM scope, a scoped deny, tests and a trailing comma. */
export const machinesSource = (cpus = 8) => `// Who may use the machines. Ask Ada before changing limits.
{
  "groups": {
    "group:builders": ["jonas-reed", "kaia-ito"],
  },
  "machines": [
    {
      "principals": ["ada-chen"],
      "capabilities": ["*"],
    },
    {
      // Builders get small machines, and only their own.
      "principals": ["group:builders"],
      "capabilities": ["vm:read", "vm:launch", "vm:delete"],
      "limits": {"max_vcpus": ${cpus}, "max_memory": "16GiB"},
      "vm_scope": {"owner": "self", "tags": ["build"]},
    },
  ],
  // Nobody deletes production machines.
  "deny": [
    {"principals": ["*"], "capabilities": ["vm:delete"], "vm_scope": {"tags": ["production"]}},
  ],
  "tests": [
    {"name": "Kaia can launch", "principal": "kaia-ito", "allow": ["vm:launch"]},
    {"name": "Kaia is no admin", "principal": "kaia-ito", "deny": ["policy:admin"]},
  ],
}
`;
const machinesPolicyBody = {
  groups: [{ name: 'builders', members: ['jonas-reed', 'kaia-ito'] }],
  rules: [
    { principals: ['ada-chen'], grants: [{ permission: '*' }] },
    { principals: ['group:builders'], grants: ['read', 'launch', 'delete'].map((a) => ({ permission: `machines:vm:${a}` })) },
  ],
  service_settings: { deny: [{ principals: ['*'], capabilities: ['vm:delete'] }] },
};
/** Versions 1 and 2 differ only in a limit, which the structured form doesn't have. */
const machinesVersions = [
  { revision: '2', created_by: 'ada-chen', note: 'Bigger build machines', created_at: '2026-12-22T09:30:00Z' },
  { revision: '1', created_by: 'ada-chen', note: 'First version', created_at: '2026-12-20T09:30:00Z' },
];
const machinesSnapshot = (n: number) => ({ revision: machinesVersions[2 - n], policy: machinesPolicyBody, hujson: machinesSource(n === 2 ? 8 : 4) });
export const machinesPolicy = (canReplace = true) => ({ snapshot: machinesSnapshot(2), ...(canReplace ? { can_replace: true } : {}) });
export const MACHINES_REFUSAL = {
  issues: [{
    severity: 'error', code: 'structured_draft_unsupported', path: 'draft.policy',
    message: 'send the policy as draft.hujson: Machines rules carry limits and scopes the structured form cannot express',
  }],
};
const machinesTest = (test_index: number, test_name: string, permission: string, want: boolean, allowed: boolean) => ({
  test_index, test_name, principal: 'kaia-ito', permission, ...(want ? { want_allowed: true } : {}),
  ...(allowed ? { allowed: true } : {}), ...(want === allowed ? { passed: true } : {}),
});
/** The answer to a draft: refuses the structured form, an unknown "limit" key, and a policy that takes launching from Kaia. */
export function machinesReport(draft: { policy?: unknown; hujson?: string }) {
  if (draft.hujson === undefined) return MACHINES_REFUSAL;
  const lines = draft.hujson.split('\n');
  const bad = lines.findIndex((l) => l.includes('"limit"'));
  if (bad >= 0) {
    return { issues: [{ severity: 'error', code: 'invalid_policy', path: 'draft', message: 'unknown key "limit", did you mean "limits"?', line: bad + 1, column: lines[bad]!.indexOf('"limit"') + 1 }] };
  }
  const launches = /"capabilities": \[[^\]]*"vm:launch"/.test(draft.hujson);
  return {
    ...(launches ? { valid: true } : {}),
    tests: [machinesTest(0, 'Kaia can launch', 'machines:vm:launch', true, launches), machinesTest(1, 'Kaia is no admin', 'machines:policy:admin', false, false)],
  };
}
function answerMachinesRead(path: string, canReplace: boolean): unknown {
  if (path === '') return machinesPolicy(canReplace);
  if (path === '/capabilities') return machinesCapabilitiesBody;
  if (path === '/revisions') return { revisions: machinesVersions };
  if (path === '/revisions/2') return { snapshot: machinesSnapshot(2) };
  if (path === '/revisions/1') return { snapshot: machinesSnapshot(1) };
  return undefined;
}

/** The answer to a read, or undefined for a path that isn't one. `url` has no origin. */
export function answerRead(url: string, canReplace = true): unknown {
  const { pathname, searchParams } = new URL(url, 'http://fort.invalid');
  if (pathname === BASE) return getPolicyBody(canReplace);
  if (pathname === `${BASE}/capabilities`) return capabilitiesBody;
  if (pathname === `${BASE}/revisions`) {
    return revisionsBody(Number(searchParams.get('before') ?? Infinity), Number(searchParams.get('limit') ?? 50));
  }
  if (pathname.startsWith(`${BASE}/revisions/`)) return revisionSnapshotBody(Number(pathname.split('/').at(-1)));
  if (pathname.startsWith(MACHINES_BASE)) return answerMachinesRead(pathname.slice(MACHINES_BASE.length), canReplace);
  if (pathname.startsWith(PLANNER_BASE)) return answerPlannerRead(pathname.slice(PLANNER_BASE.length));
  if (pathname === `${HIVE}/policy/shared/bundles`) return bundlesBody;
  if (pathname === `${HIVE}/policy/bundles`) return { bundles: bundlesBody.bundles };
  if (pathname.startsWith(`${HIVE}/policy/bundles/`)) return bundleBody(decodeURIComponent(pathname.split('/').at(-1)!));
  if (pathname === `${HIVE}/directory/teams`) return directoryBody;
  return undefined;
}
