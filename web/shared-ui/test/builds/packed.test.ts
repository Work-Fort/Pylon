// SPDX-License-Identifier: Apache-2.0
/** The packed npm package, installed in a host (scripts/test-packed.mjs). */
import { readFileSync, realpathSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { accessContract } from './contract';

describe('the npm package', () => {
  accessContract(() => import('@workfort/ui/access'));
});

describe('its mentions, cards and times', () => {
  afterEach(() => { document.body.replaceChildren(); });

  it('shows a card and a mention, and updates their times with the host', async () => {
    const { mountProfileCard, unmountProfileCard, mountMention, unmountMention } = await import('@workfort/ui/profile');
    const { formatLocalizedTimestamp, hostDayKey, parseHostLocalDateTime } = await import('@workfort/ui/time');
    const el = document.body.appendChild(document.createElement('div'));
    const lastSeen = '2026-12-14T15:30:00Z';
    mountProfileCard(el, { type: 'agent', username: 'archive-dev', presence: { online: true, state: 'working' }, lastSeen });
    expect(el.textContent).toContain('Working');
    const zone = (offsetMinutes: number) => window.dispatchEvent(new CustomEvent('workfort:time-zone', { detail: { offsets: [{ fromUtcMs: 0, offsetMinutes }] } }));
    for (const offset of [-360, 120]) {
      zone(offset);
      expect(el.querySelector('time')!.textContent).toBe(formatLocalizedTimestamp(lastSeen));
      expect(el.querySelector('time')!.textContent).toContain(offset < 0 ? '9:30' : '5:30');
      expect(parseHostLocalDateTime('2026-12-14T23:59')!.toISOString()).toBe(offset < 0 ? '2026-12-15T05:59:00.000Z' : '2026-12-14T21:59:00.000Z');
      expect(hostDayKey('2026-12-15T05:59:00Z')).toBe(offset < 0 ? '2026-12-14' : '2026-12-15');
    }
    unmountProfileCard(el);
    mountMention(el, { name: 'archive', profile: { kind: 'unheld', handle: 'archive' } });
    expect(el.querySelector('button')!.textContent).toBe('@archive');
    unmountMention(el);
    expect(el.childNodes).toHaveLength(0);
  });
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
    const packages = [...imports].filter((name) => !['./styles.js', './time.js'].includes(name)); // In the package itself.
    for (const name of packages) expect(declared.some((d) => name === d || name.startsWith(`${d}/`)), name).toBe(true);
    expect(Object.keys(pkg.peerDependencies).sort()).toEqual(['@solidjs/web', '@voidable/theme', '@voidable/ui', 'lit', 'solid-js']);
    expect(code).not.toMatch(/customElements\s*\.\s*define/);
  });
  it('needs neither Solid nor Lit for mentions, cards and times', () => {
    const importsOf = (file: string) => [...readFileSync(join(dir, 'dist/lib', file), 'utf8').matchAll(/^import\s(?:[^'"]*from\s*)?["']([^"']+)["']/gm)].map((m) => m[1]!);
    expect(importsOf('profile.js').sort()).toEqual(['./styles.js', './time.js', '@voidable/ui']);
    expect(importsOf('time.js')).toEqual([]);
    expect(importsOf('styles.js')).toEqual([]);
  });
  it('accepts every 0.x of Voidable from 0.79.0', () => {
    // A caret would stop at the next 0.x minor version.
    expect(pkg.peerDependencies).toMatchObject({ '@voidable/theme': '>=0.79.0 <1.0.0', '@voidable/ui': '>=0.79.0 <1.0.0' });
  });
  it('is only found by its public name', () => {
    expect(Object.keys(pkg.exports)).toEqual(['./access', './profile', './time']);
  });
});
