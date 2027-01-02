// SPDX-License-Identifier: Apache-2.0
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { expect, it } from 'vitest';

const src = join(import.meta.dirname, '../src');

it('keeps nothing in the browser’s storage, which a host can empty at any time', () => {
  const files = readdirSync(src, { recursive: true, encoding: 'utf8' }).filter((f) => /\.tsx?$/.test(f));
  expect(files).toContain(join('time', 'index.ts'));
  const uses = files.filter((f) => /\b(localStorage|sessionStorage|indexedDB|caches|cookieStore)\b|\bdocument\s*\.\s*cookie\b/.test(readFileSync(join(src, f), 'utf8')));
  expect(uses).toEqual([]);
});
