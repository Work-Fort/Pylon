// SPDX-License-Identifier: Apache-2.0
/** Builds the npm package's dist/lib: access.js and its declarations. */
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build, loadConfigFromFile } from 'vite';

process.chdir(fileURLToPath(new URL('..', import.meta.url)));
const fail = (why) => { throw new Error(`shared UI library: ${why}`); };
const { config } = await loadConfigFromFile({ command: 'build', mode: 'production' }, 'vite.lib.config.ts');
const [{ output }] = [await build({ ...config, configFile: false })].flat();
const [entry, ...others] = output;
if (others.length) fail(`want only access.js, got ${output.map((o) => o.fileName).join(', ')}`);
const inside = Object.keys(entry.modules).filter((id) => id.includes('/node_modules/'));
if (inside.length) fail(`it has copies of ${inside.join(', ')}`);
for (const name of ['solid-js', '@solidjs/web', '@voidable/ui']) if (!entry.imports.includes(name)) fail(`it doesn't import ${name}`);

// Only the declarations of the boundary: the others name Solid and Proto types, which hosts never see.
const types = mkdtempSync(join(tmpdir(), 'shared-ui-types-'));
try {
  execFileSync('node_modules/.bin/tsc', ['-p', 'tsconfig.types.json', '--outDir', types], { stdio: 'inherit' });
  for (const file of ['boundary.d.ts', 'access/mount.d.ts', 'library/access.d.ts']) {
    mkdirSync(dirname(join('dist/lib', file)), { recursive: true });
    // With the extension, hosts can also use `moduleResolution: nodenext`.
    writeFileSync(join('dist/lib', file), readFileSync(join(types, file), 'utf8').replace(/(from '\.[^']*)'/g, "$1.js'"));
  }
} finally {
  rmSync(types, { recursive: true });
}
console.log(`library: access.js imports ${[...entry.imports].sort().join(', ')}`);
