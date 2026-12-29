// SPDX-License-Identifier: Apache-2.0
/**
 * Builds the bundle that Pylon embeds: dist/remote/build/remoteEntry.js, and
 * dist/remote/manifest.json about it (Proto's workfort.pylon.v1.SharedUIManifest).
 * The same source and lockfile give the same bytes, so the same build ID.
 */
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build, loadConfigFromFile } from 'vite';
import { packageDir } from './notices.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
process.chdir(root);
const fail = (why) => { throw new Error(`shared UI bundle: ${why}`); };

rmSync('dist/remote/manifest.json', { force: true }); // Never an old manifest with new files.
const { config } = await loadConfigFromFile({ command: 'build', mode: 'production' }, 'vite.remote.config.ts');
const [{ output }] = [await build({ ...config, configFile: false })].flat();

// One file that needs no other: pages that are open during an upgrade never miss a chunk.
const [entry, ...others] = output;
if (others.length || entry.fileName !== 'remoteEntry.js') fail(`want only remoteEntry.js, got ${output.map((o) => o.fileName).join(', ')}`);
if (entry.imports.length || entry.dynamicImports.length) fail(`the entry imports ${[...entry.imports, ...entry.dynamicImports].join(', ')}`);

// Solid is ours; Voidable, its theme and Lit are the host's.
const packages = new Set(Object.entries(entry.modules).filter(([, m]) => m.renderedLength > 0).map(([id]) => packageDir(id))
  .filter(Boolean).map((dir) => JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')).name));
for (const name of ['solid-js', '@solidjs/web']) if (!packages.has(name)) fail(`${name} isn't in it`);
for (const name of packages) if (/^(@voidable\/|lit$|lit-|@lit\/|@lit-labs\/)/.test(name)) fail(`it has a copy of ${name}, which is the host's`);
const code = readFileSync('dist/remote/build/remoteEntry.js', 'utf8');
if (/customElements\s*\.\s*define\b/.test(code)) fail('it defines custom elements, which is up to the host');

const sha256 = (data) => createHash('sha256').update(data);
const files = readdirSync('dist/remote/build', { recursive: true, withFileTypes: true })
  .filter((f) => f.isFile()).map((f) => join(f.parentPath, f.name).slice('dist/remote/build/'.length)).sort();
// Pylon works it out in the same way: internal/domain/shared_ui.go.
const buildId = sha256(files.map((f) => `${sha256(readFileSync(join('dist/remote/build', f))).digest('hex')}  ${f}\n`).join('')).digest('hex');
const installed = (name) => JSON.parse(readFileSync(`node_modules/${name}/package.json`, 'utf8')).version;

writeFileSync('dist/remote/manifest.json', `${JSON.stringify({
  build_id: buildId,
  asset_base_path: `/api/shared-ui/builds/${buildId}/`,
  entry_path: entry.fileName,
  entry_integrity: `sha256-${sha256(readFileSync('dist/remote/build/remoteEntry.js')).digest('base64')}`,
  supported_shell_interface_versions: [1],
  built_with_voidable_ui: installed('@voidable/ui'),
  built_with_voidable_theme: installed('@voidable/theme'),
  modules: [{ key: 'access', export_path: './access', min_shell_interface_version: 1 }],
}, null, 2)}\n`);
writeFileSync('dist/remote/.gitkeep', '');
console.log(`shared UI ${buildId}: ${Math.round(code.length / 1024)} KiB with ${[...packages].sort().join(', ')}`);
