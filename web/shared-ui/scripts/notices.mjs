// SPDX-License-Identifier: Apache-2.0
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

/** Folder of the npm package that the file `id` is in, or undefined for our own. */
export function packageDir(id) {
  const file = id.replace(/^\0/, '').split('?')[0];
  if (!file.includes('/node_modules/')) return undefined;
  for (let dir = dirname(file); dir !== dirname(dir); dir = dirname(dir)) {
    const manifest = join(dir, 'package.json');
    if (existsSync(manifest) && JSON.parse(readFileSync(manifest, 'utf8')).name) return dir;
  }
  return undefined;
}

/** Ends the entry with the licenses of the packages in it, so that it stays one file. */
export const notices = () => ({
  name: 'license-notices',
  enforce: 'post',
  generateBundle(_, output) {
    for (const chunk of Object.values(output)) {
      if (chunk.type !== 'chunk') continue;
      const used = Object.entries(chunk.modules).filter(([, m]) => m.renderedLength > 0).map(([id]) => packageDir(id));
      const texts = [...new Set(used)].filter(Boolean).map((dir) => {
        const { name, version, license } = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
        const file = readdirSync(dir).sort().find((f) => /^licen[cs]e/i.test(f));
        return `${name} ${version} (${license})\n${file ? `\n${readFileSync(join(dir, file), 'utf8').trim()}\n` : ''}`;
      });
      if (texts.length) chunk.code += `\n/*! Contains:\n\n${texts.sort().join('\n').replaceAll('*/', '* /')}*/\n`;
    }
  },
});
