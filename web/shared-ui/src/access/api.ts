// SPDX-License-Identifier: Apache-2.0
/**
 * `workfort.policy.v1` over REST, through Scope's proxy, for any service that
 * advertises it; and Hive's bundles and team directory.
 */
import { clone, create, type DescMessage, type MessageShape } from '@bufbuild/protobuf';
import {
  BundleAssignmentSchema, BundleSchema, fromWireJson, GetBundleResponseSchema, GetPolicyResponseSchema, GetPolicyRevisionResponseSchema,
  ListBundlesResponseSchema, ListCapabilitiesResponseSchema, ListPolicyRevisionsResponseSchema, PolicyDraftSchema,
  PolicySchema, ReplacePolicyRequestSchema, ReplacePolicyResponseSchema, RollbackPolicyRequestSchema,
  RollbackPolicyResponseSchema, TeamDirectorySchema, toWireJson, ValidatePolicyRequestSchema, ValidatePolicyResponseSchema, ValidationReportSchema,
  type Bundle, type BundleAssignment, type GetBundleResponse, type GetPolicyResponse, type ListBundlesResponse, type ListCapabilitiesResponse,
  type ListPolicyRevisionsResponse, type Policy, type PolicySnapshot, type ReplacePolicyResponse,
  type RollbackPolicyResponse, type TeamDirectory, type ValidationReport,
} from '@workfort/proto';
import { stripNulls } from '../lib/wire';

/** The most that services return at once. */
export const REVISIONS_PAGE = 200;

export class AccessError extends Error {
  /** `body` is the service's whole answer, if it was JSON. */
  constructor(readonly status: number, message: string, readonly body?: unknown) {
    super(message);
    this.name = 'AccessError';
  }
  get noAccess() { return this.status === 401 || this.status === 403; }
  /** Someone else saved in the meantime. */
  get conflict() { return this.status === 409; }
  /** The service doesn't have this route. */
  get notServed() { return this.status === 404 || this.status === 405 || this.status === 501; }
}

async function request(method: string, url: string, body?: unknown, signal?: AbortSignal, ifMatch?: string): Promise<Response> {
  try {
    return await fetch(url, {
      method,
      signal,
      headers: {
        accept: 'application/json',
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
        ...(ifMatch ? { 'if-match': ifMatch } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (e) {
    if (signal?.aborted) throw e;
    throw new AccessError(0, 'Could not reach the fort.');
  }
}
/** Each service has its own error format; most have one of these fields. */
async function failure(res: Response): Promise<AccessError> {
  let body: any;
  try {
    body = await res.json();
  } catch {
    // Not JSON, for example a proxy's own answer.
  }
  return failed(res.status, body);
}
function failed(status: number, body: any): AccessError {
  const message = [body?.detail, body?.message, body?.error].find((m) => typeof m === 'string' && m);
  return new AccessError(status, message || `The fort answered with an error (${status}).`, body);
}
async function call<S extends DescMessage>(
  schema: S, method: string, url: string, body?: unknown, options: { signal?: AbortSignal; also?: number } = {},
): Promise<MessageShape<S>> {
  const res = await request(method, url, body, options.signal);
  if (!res.ok && res.status !== options.also) throw await failure(res);
  let answer: any;
  try {
    answer = await res.json();
    // An error in another format has no report, so it must not pass for an answer without problems.
    if (res.ok || answer?.report) return fromWireJson(schema, stripNulls(answer));
  } catch {
    throw new AccessError(res.status, 'The fort sent an answer that WorkFort can’t read.');
  }
  throw failed(res.status, answer);
}

export const getCapabilities = (base: string, signal?: AbortSignal): Promise<ListCapabilitiesResponse> =>
  call(ListCapabilitiesResponseSchema, 'GET', `${base}/capabilities`, undefined, { signal });
export const getPolicy = (base: string, signal?: AbortSignal): Promise<GetPolicyResponse> =>
  call(GetPolicyResponseSchema, 'GET', base, undefined, { signal });
export const getBundles = (hive: string, signal?: AbortSignal): Promise<ListBundlesResponse> =>
  call(ListBundlesResponseSchema, 'GET', `${hive}/policy/shared/bundles`, undefined, { signal });
export const getDirectory = (hive: string, signal?: AbortSignal): Promise<TeamDirectory> =>
  call(TeamDirectorySchema, 'GET', `${hive}/directory/teams`, undefined, { signal });

export const listRevisions = (base: string, before?: bigint): Promise<ListPolicyRevisionsResponse> =>
  call(ListPolicyRevisionsResponseSchema, 'GET', `${base}/revisions?limit=${REVISIONS_PAGE}${before ? `&before=${before}` : ''}`);
export const getRevision = async (base: string, revision: bigint): Promise<PolicySnapshot | undefined> =>
  (await call(GetPolicyRevisionResponseSchema, 'GET', `${base}/revisions/${revision}`)).snapshot;

/** What to save: the structured policy, or the service's own HuJSON text, which goes out exactly as it is. */
export type Draft = Policy | string;
/** Other settings are read-only in the structured form; the service keeps its own, whatever a draft says. */
const draftOf = (draft: Draft) => {
  if (typeof draft === 'string') return create(PolicyDraftSchema, { source: { case: 'hujson', value: draft } });
  const value = clone(PolicySchema, draft);
  value.serviceSettings = undefined;
  return create(PolicyDraftSchema, { source: { case: 'policy', value } });
};
/** Revision 0 is a policy that was never saved, so there is nothing to base on. */
const baseRevision = (revision: bigint | undefined) => revision || undefined;

/** Some services answer 422 to a draft that doesn't pass, with a report or only a message. Either way it can't be saved. */
export async function validatePolicy(base: string, draft: Draft): Promise<ValidationReport | undefined> {
  const body = create(ValidatePolicyRequestSchema, { draft: draftOf(draft) });
  try {
    return (await call(
      ValidatePolicyResponseSchema, 'POST', `${base}/validate`, toWireJson(ValidatePolicyRequestSchema, body), { also: 422 },
    )).report;
  } catch (e) {
    if (!(e instanceof AccessError) || e.status !== 422) throw e;
    const code = refusesStructured(e.body) ? STRUCTURED_UNSUPPORTED : UNREADABLE_REFUSAL;
    return create(ValidationReportSchema, { issues: [{ severity: 'error', code, message: e.message }] });
  }
}
/** The service takes only its own HuJSON text: its rules hold more than the structured form does. */
const STRUCTURED_UNSUPPORTED = 'structured_draft_unsupported';
/** Ours, for a 422 without a report. */
const UNREADABLE_REFUSAL = 'scope_refused_without_report';
/** An error can have the code in any of its fields, for example `error`, `code` or a problem's `type`. */
const refusesStructured = (body: any) => Object.values(body ?? {}).some((v) => typeof v === 'string' && v.includes(STRUCTURED_UNSUPPORTED));

export interface Writing {
  /** Some services serve only the reading part, and still say that the caller may replace the policy. */
  saves: boolean;
  /** False when it takes changes only as HuJSON text. */
  structured: boolean;
  /** Whether it takes Hive's bundles, as far as validating tells. Undefined when that wasn't asked or isn't known. */
  takesBundles?: boolean;
}
/**
 * What the service can save. Validating never saves, and comes with saving.
 *
 * `probe` is for an older service whose capabilities don't say whether it takes
 * bundles: the draft then assigns each of these to a made-up name. Only a service
 * that refuses every one doesn't take them: a new bundle may not have reached it yet.
 */
export async function askWriting(base: string, policy: Policy, probe: Bundle[] = []): Promise<Writing> {
  const first = policy.bundleAssignments.length;
  const draft = clone(PolicySchema, policy);
  draft.bundleAssignments.push(...probe.map((b) => create(BundleAssignmentSchema, { bundle: b.name, principals: ['scope-check'] })));
  try {
    const issues = (await validatePolicy(base, draft))?.issues ?? [];
    if (issues.some((i) => i.code === STRUCTURED_UNSUPPORTED)) return { saves: true, structured: false };
    const unreadable = issues.find((i) => i.code === UNREADABLE_REFUSAL);
    if (unreadable) throw new AccessError(422, unreadable.message);
    const refused = (at: number) => issues.some((i) => (
      i.severity === 'error' && i.code === 'unknown_bundle' && i.path.startsWith(`bundle_assignments[${at}]`)));
    return { saves: true, structured: true, takesBundles: probe.length ? probe.some((_, i) => !refused(first + i)) : undefined };
  } catch (e) {
    if (e instanceof AccessError && e.notServed) return { saves: false, structured: false };
    throw e;
  }
}
/** A draft that doesn't pass (422) is an answer too: `saved` is false and `report` says why. */
export function replacePolicy(base: string, draft: Draft, revision: bigint | undefined, note: string): Promise<ReplacePolicyResponse> {
  const body = create(ReplacePolicyRequestSchema, { draft: draftOf(draft), baseRevision: baseRevision(revision), note });
  return call(ReplacePolicyResponseSchema, 'PUT', base, toWireJson(ReplacePolicyRequestSchema, body), { also: 422 });
}
export function rollbackPolicy(base: string, to: bigint, revision: bigint | undefined, note: string): Promise<RollbackPolicyResponse> {
  const body = create(RollbackPolicyRequestSchema, { revision: to, baseRevision: baseRevision(revision), note });
  return call(RollbackPolicyResponseSchema, 'POST', `${base}/rollback`, toWireJson(RollbackPolicyRequestSchema, body), { also: 422 });
}

// --- Bundles, in Hive -------------------------------------------------------

/**
 * One bundle, with whether the caller may change it. The generated type of the
 * listing doesn't have that. Hive leaves it out when it is false.
 */
export const getBundle = (hive: string, name: string, signal?: AbortSignal): Promise<GetBundleResponse> =>
  call(GetBundleResponseSchema, 'GET', `${hive}/policy/bundles/${encodeURIComponent(name)}`, undefined, { signal });

/** Answers with the `ETag` of the bundles, if Hive sent one. With `tag`, Hive refuses (409) a write once they have another. */
async function send(method: string, url: string, body?: unknown, tag?: string): Promise<string | undefined> {
  const res = await request(method, url, body, undefined, tag);
  if (!res.ok) throw await failure(res);
  return res.headers.get('etag') ?? undefined;
}
/**
 * One tag covers all bundles and assignments. The shared listing that
 * `getBundles` reads has none, so it comes from Hive's own listing.
 * Undefined before Hive v0.98.0, which doesn't check.
 */
export const getBundlesTag = (hive: string) => send('GET', `${hive}/policy/bundles`);
export const saveBundle = (hive: string, bundle: Bundle, tag?: string) => {
  const body = clone(BundleSchema, bundle);
  body.privileged = false; // Hive works it out.
  return send('PUT', `${hive}/policy/bundles/${encodeURIComponent(bundle.name)}`, toWireJson(BundleSchema, body), tag);
};
export const giveBundle = (hive: string, assignment: BundleAssignment, tag?: string) => send(
  'POST', `${hive}/policy/assignments`, toWireJson(BundleAssignmentSchema, assignment), tag,
);
export const takeBundle = (hive: string, id: string, tag?: string) => send(
  'DELETE', `${hive}/policy/assignments/${encodeURIComponent(id)}`, undefined, tag,
);
