// SPDX-License-Identifier: Apache-2.0
const added = new Set<string>();

/** Adds styles to the page once. They come with the code; adopted sheets also work under a strict `style-src`. */
export function addStyles(css: string): void {
  if (added.has(css)) return;
  added.add(css);
  if ('adoptedStyleSheets' in document && 'replaceSync' in CSSStyleSheet.prototype) {
    const sheet = new CSSStyleSheet();
    sheet.replaceSync(css);
    document.adoptedStyleSheets = [...document.adoptedStyleSheets, sheet];
  } else {
    document.head.append(Object.assign(document.createElement('style'), { textContent: css }));
  }
}
