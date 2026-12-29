// SPDX-License-Identifier: Apache-2.0
/** The packed npm package, installed in a host (scripts/test-packed.mjs). */
import { readFileSync, realpathSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { accessContract } from './contract';

describe('the npm package', () => {
  accessContract(() => import('@workfort/ui/access'));
});

describe('its dependencies', () => {
  const here = join(import.meta.dirname, '../../package.json');
  const dir = realpathSync(join(import.meta.dirname, '../../node_modules/@workfort/ui'));
  const code = readFileSync(join(dir, 'dist/lib/access.js'), 'utf8');
  const pkg = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
  /** The real file that `name` is, seen from `from`. */
  const find = (from: string, name: string) => realpathSync(createRequire(from).resolve(name));

  it('has one Lit, the host’s: the one that Voidable uses', () => {
    const lit = find(here, 'lit');
    const ui = find(here, '@voidable/ui');
    expect(find(join(dir, 'package.json'), 'lit')).toBe(lit);
    expect(find(join(dir, 'package.json'), '@voidable/ui')).toBe(ui);
    expect(find(ui, 'lit')).toBe(lit);
    expect(code).not.toMatch(/litElementVersions|litHtmlVersions|reactiveElementVersions/);
  });
  it('imports Solid and Voidable, and leaves them to the host', () => {
    const imports = new Set([...code.matchAll(/^import\s(?:[^'"]*from\s*)?["']([^"']+)["']/gm)].map((m) => m[1]!));
    expect(imports).toContain('solid-js');
    expect(imports).toContain('@solidjs/web');
    expect(imports).toContain('@voidable/ui');
    const declared = [...Object.keys(pkg.peerDependencies), ...Object.keys(pkg.dependencies)];
    for (const name of imports) expect(declared.some((d) => name === d || name.startsWith(`${d}/`)), name).toBe(true);
    expect(Object.keys(pkg.peerDependencies).sort()).toEqual(['@solidjs/web', '@voidable/theme', '@voidable/ui', 'lit', 'solid-js']);
    expect(code).not.toMatch(/customElements\s*\.\s*define/);
  });
  it('accepts every 0.x of Voidable from 0.73.0', () => {
    // A caret would stop at the next 0.x minor version.
    expect(pkg.peerDependencies).toMatchObject({ '@voidable/theme': '>=0.73.0 <1.0.0', '@voidable/ui': '>=0.73.0 <1.0.0' });
  });
  it('is only found by its public name', () => {
    expect(Object.keys(pkg.exports)).toEqual(['./access']);
  });
});
