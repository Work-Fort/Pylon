// SPDX-License-Identifier: Apache-2.0
/** The services of a fort, through Scope's proxy, and where they serve the shared policy contract. */
import { fromWireJson, ServiceEntrySchema, type ServiceEntry } from '@workfort/proto';
import { isObject, stripNulls } from './wire';

export const POLICY_CAPABILITY = 'workfort.policy.v1';

/** A service whose access can be shown. `base` is the URL prefix of its policy contract. */
export interface PolicyService { name: string; label: string; base: string }

/** URL prefix of a service's own API. */
export const serviceRoot = (fort: string, name: string) => `/forts/${encodeURIComponent(fort)}/api/${encodeURIComponent(name)}`;

/** `prefix` and `path` as one URL path, or null when that would leave the prefix. */
function joinUnder(prefix: string, path: string): string | null {
  const joined = `${prefix}${path}`;
  try {
    const url = new URL(joined, 'http://fort.invalid');
    return url.origin === 'http://fort.invalid' && url.pathname === joined && joined.startsWith(`${prefix}/`) ? joined : null;
  } catch {
    return null;
  }
}

/** Null when the service doesn't serve the contract, doesn't say where, or names an unsafe path. It is never guessed. */
export function policyService(fort: string, s: Pick<ServiceEntry, 'name' | 'label' | 'capabilities' | 'capabilityBasePaths'>): PolicyService | null {
  const path = s.capabilityBasePaths[POLICY_CAPABILITY];
  if (!s.capabilities.includes(POLICY_CAPABILITY) || !path || path.endsWith('/')) return null;
  const base = joinUnder(serviceRoot(fort, s.name), path);
  return base === null ? null : { name: s.name, label: s.label || s.name, base };
}

/** Every service of the fort that serves the contract. An entry that can't be read is left out. */
export async function fetchPolicyServices(fort: string, signal: AbortSignal): Promise<PolicyService[]> {
  const res = await fetch(`/forts/${encodeURIComponent(fort)}/api/services`, { signal, headers: { accept: 'application/json' } });
  if (!res.ok) throw new Error(`The fort couldn’t list its services (${res.status}).`);
  const body: unknown = await res.json();
  const entries = isObject(body) && Array.isArray(body.services) ? body.services : [];
  return entries.flatMap((raw) => {
    try {
      const entry = fromWireJson(ServiceEntrySchema, stripNulls(raw));
      // A blank project is broken, and must not pass for a service of the whole fort.
      if (entry.projectId !== undefined && !entry.projectId.trim()) return [];
      return policyService(fort, entry) ?? [];
    } catch {
      return [];
    }
  });
}
