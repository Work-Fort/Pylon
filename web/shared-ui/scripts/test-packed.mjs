// SPDX-License-Identifier: Apache-2.0
/**
 * Packs the npm package, installs the tarball in a project of its own as a host
 * would, and runs the tests of both builds against it there. With a tarball as
 * its argument it tests that one. Run build:lib first.
 */
import { execFileSync } from 'node:child_process';
import { cpSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const given = process.argv[2] && resolve(process.argv[2]);
process.chdir(fileURLToPath(new URL('..', import.meta.url)));
const host = resolve('.packed');
rmSync(host, { recursive: true, force: true });
mkdirSync(host);
const run = (cmd, args, cwd = host) => execFileSync(cmd, args, { cwd, stdio: 'inherit' });

if (given) cpSync(given, join(host, 'shared-ui.tgz'));
else {
  run('pnpm', ['pack', '--out', join(host, 'shared-ui.tgz')], process.cwd());
}
const files = execFileSync('tar', ['-tzf', join(host, 'shared-ui.tgz')], { encoding: 'utf8' }).trim().split('\n').sort();
const want = [
  'LICENSE.md', 'README.md', 'package.json',
  ...['access.js', 'profile.js', 'styles.js', 'time.js',
    'boundary.d.ts', 'access/mount.d.ts', 'library/access.d.ts', 'library/profile.d.ts',
    'profile/card.d.ts', 'profile/mention.d.ts', 'profile/presence.d.ts', 'time/index.d.ts'].map((f) => `dist/lib/${f}`),
];
if (files.join() !== want.map((f) => `package/${f}`).sort().join()) throw new Error(`the tarball has ${files.join(', ')}`);

// The host has the versions that this workspace has, so its lockfile decides here too.
const own = JSON.parse(readFileSync('package.json', 'utf8'));
const installed = (names) => Object.fromEntries(names.map((n) => [n, JSON.parse(readFileSync(`node_modules/${n}/package.json`, 'utf8')).version]));
writeFileSync(join(host, 'package.json'), JSON.stringify({
  private: true,
  type: 'module',
  dependencies: { '@workfort/ui': 'file:shared-ui.tgz', ...installed(Object.keys(own.peerDependencies)) },
  devDependencies: installed(['jsdom', 'typescript', 'vitest', 'vite', '@types/node', '@bufbuild/protobuf', '@workfort/proto']),
}, null, 2));
// Not a part of the workspace around it.
writeFileSync(join(host, 'pnpm-workspace.yaml'), 'packages: ["."]\nstrictPeerDependencies: true\n');
// Resolves the package as a host would, so it needs the registry, or pnpm's cache from an earlier run.
run('pnpm', ['install', '--prefer-offline', '--no-frozen-lockfile']);

const hosts = ['host.ts', 'host-profile.ts', 'host-time.ts']; // Code of a host, one for each export.
mkdirSync(join(host, 'test/builds'), { recursive: true });
mkdirSync(join(host, 'src'));
for (const f of readdirSync('test').filter((f) => ['fixture.ts', 'data.ts', 'setup.ts'].includes(f))) cpSync(join('test', f), join(host, 'test', f));
for (const f of ['contract.ts', 'packed.test.ts', ...hosts]) cpSync(join('test/builds', f), join(host, 'test/builds', f));
cpSync('src/boundary.ts', join(host, 'src/boundary.ts')); // Only types, for the tests.
cpSync('vitest.packed.config.ts', join(host, 'vitest.config.ts'));

// The declarations of each export stand on their own, in both ways of finding modules.
for (const [module, moduleResolution] of [['ESNext', 'bundler'], ['NodeNext', 'nodenext']]) {
  for (const f of hosts) {
    run('pnpm', ['exec', 'tsc', '--ignoreConfig', '--noEmit', '--strict', '--target', 'ES2022', '--lib', 'ES2022,DOM', '--types', 'node',
      '--module', module, '--moduleResolution', moduleResolution, `test/builds/${f}`]);
  }
}
run('pnpm', ['exec', 'vitest', 'run']);
