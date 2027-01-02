// SPDX-License-Identifier: Apache-2.0
/** Builds the npm package's dist/lib: a file for each export, what they share, and their declarations. */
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
/** What each file must import. `styles.js` is what access and profile share; both take the time from time.js. */
const files = {
  'access.js': ['solid-js', '@solidjs/web', '@voidable/ui', 'time.js'],
  'profile.js': ['@voidable/ui', 'time.js'],
  'styles.js': [],
  'time.js': [],
};
const names = output.map((o) => o.fileName).sort();
if (names.join() !== Object.keys(files).join()) fail(`want only ${Object.keys(files).join(', ')}, got ${names.join(', ')}`);
for (const file of output) {
  const inside = Object.keys(file.modules).filter((id) => id.includes('/node_modules/'));
  if (inside.length) fail(`${file.fileName} has copies of ${inside.join(', ')}`);
  for (const name of files[file.fileName]) if (!file.imports.includes(name)) fail(`${file.fileName} doesn't import ${name}`);
  // Apps without Solid use these too.
  const extra = file.imports.filter((name) => !['@voidable/ui', 'styles.js', 'time.js'].includes(name));
  if (file.fileName !== 'access.js' && extra.length) fail(`${file.fileName} imports ${extra.join(', ')}`);
}

// Only the declarations of the boundary: the others name Solid and Proto types, which hosts never see.
const types = mkdtempSync(join(tmpdir(), 'shared-ui-types-'));
try {
  execFileSync('node_modules/.bin/tsc', ['-p', 'tsconfig.types.json', '--outDir', types], { stdio: 'inherit' });
  for (const file of [
    'boundary.d.ts', 'access/mount.d.ts', 'library/access.d.ts', 'library/profile.d.ts',
    'profile/card.d.ts', 'profile/mention.d.ts', 'profile/presence.d.ts', 'time/index.d.ts',
  ]) {
    mkdirSync(dirname(join('dist/lib', file)), { recursive: true });
    // With the extension, hosts can also use `moduleResolution: nodenext`.
    writeFileSync(join('dist/lib', file), readFileSync(join(types, file), 'utf8').replace(/(from '\.[^']*)'/g, "$1.js'"));
  }
} finally {
  rmSync(types, { recursive: true });
}
for (const file of output) console.log(`library: ${file.fileName} imports ${[...file.imports].sort().join(', ') || 'nothing'}`);
