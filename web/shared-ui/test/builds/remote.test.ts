// SPDX-License-Identifier: Apache-2.0
/** The entry script that Pylon serves, loaded as Scope loads it: by the Module Federation runtime, with Scope's Voidable. */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { describe, expect, it } from 'vitest';
import { createInstance } from '@module-federation/runtime';
import type { AccessModule } from '../../src/boundary';
import { accessContract } from './contract';

const root = join(import.meta.dirname, '../..');
const manifest = JSON.parse(readFileSync(join(root, 'dist/remote/manifest.json'), 'utf8'));
const file = join(root, 'dist/remote/build', manifest.entry_path);
const code = readFileSync(file, 'utf8');
const container = () => import(/* @vite-ignore */ pathToFileURL(file).href);
let taken = 0;
const voidable = async () => { taken += 1; const lib = await import('@voidable/ui'); return () => lib; };

// First, while nothing has loaded Voidable yet.
it('refuses to run without the host’s Voidable', async () => {
  const { init, get } = await container();
  await init({});
  await expect(get('./access')).rejects.toThrow('@voidable/ui');
  await expect(get('./other')).rejects.toThrow('./other');
  await expect(get('toString')).rejects.toThrow('toString');
});

describe('the Pylon entry', () => {
  const host = createInstance({
    name: 'shell',
    remotes: [{ name: 'shared_ui', entry: 'http://fort.invalid/remoteEntry.js', type: 'module' }],
    shared: { '@voidable/ui': { version: manifest.built_with_voidable_ui, get: voidable, shareConfig: { singleton: true, requiredVersion: false } } },
    plugins: [{ name: 'from-disk', loadEntry: container }],
  });
  accessContract(async () => (await host.loadRemote<AccessModule>(`shared_ui/${manifest.modules[0].key}`))!);

  it('took Voidable from the host, once', () => { expect(taken).toBe(1); });
});

describe('the files', () => {
  it('match the manifest', () => {
    const hash = (enc: 'hex' | 'base64', data: string | Buffer) => createHash('sha256').update(data).digest(enc);
    expect(manifest.entry_integrity).toBe(`sha256-${hash('base64', readFileSync(file))}`);
    expect(manifest.build_id).toBe(hash('hex', `${hash('hex', readFileSync(file))}  remoteEntry.js\n`));
    for (const lib of ['ui', 'theme']) {
      const { version } = JSON.parse(readFileSync(join(root, `node_modules/@voidable/${lib}/package.json`), 'utf8'));
      expect(manifest[`built_with_voidable_${lib}`]).toBe(version);
    }
  });
  it('import nothing, neither Lit nor anything else', () => {
    expect(code).not.toMatch(/(?:^|[;}\n])\s*(?:import|export)\s*(?:[\w*{][^;'"]*from\s*)?["']/);
    expect(code).not.toMatch(/\bimport\s*\(/);
    expect(code).not.toMatch(/customElements\s*\.\s*define/);
    expect(code).not.toMatch(/litElementVersions|litHtmlVersions|reactiveElementVersions/);
  });
});
