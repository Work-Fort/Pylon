import type { Plugin } from 'vite';

/**
 * Node loads Voidable itself: the Solid plugin has Vitest inline it, and Vite's
 * transform for that takes a `let` in a class's `static {}` block for the import
 * of the same name. Browsers and builds don't go through that transform.
 */
export const voidableNotInlined = (): Plugin => ({
  name: 'voidable-not-inlined',
  enforce: 'post',
  config(config) {
    const deps = (config as { test?: { server?: { deps?: { inline?: unknown } } } }).test?.server?.deps;
    if (Array.isArray(deps?.inline)) deps.inline = deps.inline.filter((name) => name !== '@voidable/ui');
  },
});
