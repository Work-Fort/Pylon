// SPDX-License-Identifier: Apache-2.0
// WorkFort keeps state in a service's database, never in the browser, so any use
// of browser storage fails the test. Vitest's global is not jsdom's own window.
function banStorage(target: object, name: string) {
  const fail = () => {
    throw new Error(`${name}: browser storage is banned, keep state in the database`);
  };
  // Not enumerable: Lit's build for Node copies all enumerable globals when it loads.
  Object.defineProperty(target, name, { get: fail, set: fail, configurable: true, enumerable: false });
}
for (const scope of new Set([globalThis, document.defaultView!])) {
  for (const name of ['localStorage', 'sessionStorage', 'indexedDB', 'caches']) banStorage(scope, name);
}
banStorage(document, 'cookie');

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
