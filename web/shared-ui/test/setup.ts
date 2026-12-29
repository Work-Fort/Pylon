// SPDX-License-Identifier: Apache-2.0
// Node 22+ ships an experimental global `localStorage` that is undefined without
// `--localstorage-file` and shadows jsdom's. Install an in-memory Storage.
const store = new Map<string, string>();
const memoryStorage: Storage = {
  get length() {
    return store.size;
  },
  clear: () => store.clear(),
  getItem: (k) => store.get(k) ?? null,
  key: (i) => [...store.keys()][i] ?? null,
  removeItem: (k) => void store.delete(k),
  setItem: (k, v) => void store.set(k, String(v)),
};
Object.defineProperty(globalThis, 'localStorage', { value: memoryStorage, configurable: true });

// jsdom does not implement scrolling; the router calls it after navigation.
window.scrollTo = () => {};

// jsdom's ElementInternals has no form-association methods; Voidable form
// controls (registered once a module imports `@voidable/ui`) call them.
if (typeof ElementInternals !== 'undefined') {
  const proto = ElementInternals.prototype as unknown as Record<string, unknown>;
  for (const method of ['setFormValue', 'setValidity'] as const) {
    if (typeof proto[method] !== 'function') proto[method] = () => {};
  }
}

// jsdom reports an error for each style of a pseudo-element that Voidable asks for.
const computedStyle = window.getComputedStyle;
window.getComputedStyle = (el) => computedStyle(el);
