// SPDX-License-Identifier: Apache-2.0
/**
 * The entry script that Pylon serves: a Module Federation container in a single
 * file. There are no chunks to miss after Pylon is upgraded or rolled back.
 *
 * It brings its own Solid. Voidable (with its Lit) and the theme are the host's:
 * the container takes `@voidable/ui` from the share scope and has no copy.
 */
import type { AccessModule } from './boundary';
import { mount, unmount } from './access/mount';

interface Shared { get: () => unknown; loaded?: unknown }
export type ShareScope = Record<string, Record<string, Shared> | undefined>;

const access: AccessModule = { mount, unmount };
const modules: Record<string, unknown> = { './access': access };

let voidable: Promise<unknown> | undefined;

/** Loads the host's Voidable, which defines its elements. A scope without it is fine when the page has them already. */
export async function init(scope: ShareScope = {}): Promise<void> {
  const versions = Object.values(scope['@voidable/ui'] ?? {});
  // Scope shares one version. If there are more, the one that already runs is right.
  const shared = versions.find((v) => v.loaded) ?? versions[0];
  voidable ??= shared && Promise.resolve(shared.get()).then((factory) => (typeof factory === 'function' ? factory() : factory));
  await voidable;
}

/** Module Federation's way to get a module: a function that returns it. */
export async function get(name: string): Promise<() => unknown> {
  if (!Object.hasOwn(modules, name)) throw new Error(`The shared UI has no module "${name}".`);
  await voidable;
  if (!customElements.get('void-button')) throw new Error('The shared UI needs the host’s @voidable/ui, which isn’t loaded.');
  return () => modules[name];
}
