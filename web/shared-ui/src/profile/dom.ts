// SPDX-License-Identifier: Apache-2.0
type Child = Node | string | false | null | undefined;

/**
 * An element with attributes, without those that are undefined, and children. Strings become text, never HTML: names
 * and states come from other people.
 */
export function h(tag: string, attributes: Record<string, string | undefined>, ...children: Child[]): HTMLElement {
  const el = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) if (value !== undefined) el.setAttribute(name, value);
  el.append(...children.filter((child): child is Node | string => Boolean(child)));
  return el;
}

/** `@name`, whether or not the name came with its `@`. */
export const at = (name: string): string => `@${name.trim().replace(/^@/, '')}`;
