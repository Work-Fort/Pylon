// SPDX-License-Identifier: Apache-2.0
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

/**
 * WorkFort keeps state in a service's database: browsers can clear theirs at any
 * time. The APIs are found by name, so also as a property of window, globalThis
 * or self, and in quotes. Comments count too, which keeps the rule simple.
 * internal/browser_storage_test.go has the same patterns for Pylon's own pages.
 */
const banned: Record<string, RegExp> = {
  localStorage: /\blocalStorage\b/,
  sessionStorage: /\bsessionStorage\b/,
  indexedDB: /\bindexedDB\b/,
  caches: /\bcaches\b/,
  'document.cookie': /\bdocument\s*(\?\.|\.)?\s*(\[\s*["'`])?\s*cookie\b|\{[^{}]*\bcookie\b[^{}]*\}\s*=\s*(\w+\s*\.\s*)*document\b/,
};
const used = (source: string) => Object.keys(banned).filter((name) => banned[name]!.test(source));

describe('the source', () => {
  // From the package's directory, where Vitest runs.
  const files = readdirSync('src', { recursive: true, encoding: 'utf8' }).filter((f) => /\.[cm]?[jt]sx?$/.test(f));

  it('is found', () => expect(files).toContain('remote.ts'));
  it.each(files)('has no browser storage in %s', (file) => {
    expect(used(readFileSync(join('src', file), 'utf8'))).toEqual([]);
  });
});

describe('the check of the source', () => {
  it.each([
    ['localStorage.setItem("a", "b")', 'localStorage'],
    ['window.localStorage', 'localStorage'],
    ['globalThis["sessionStorage"]', 'sessionStorage'],
    ['self.indexedDB.open("a")', 'indexedDB'],
    ['await caches.open("a")', 'caches'],
    ['const { caches: c } = window', 'caches'],
    ['document.cookie = "a=b"', 'document.cookie'],
    ['window.document?.cookie', 'document.cookie'],
    ["document['cookie']", 'document.cookie'],
    ['document\n  .cookie', 'document.cookie'],
    ['const { cookie } = window.document', 'document.cookie'],
  ])('finds %j', (source, name) => expect(used(source)).toEqual([name]));

  it.each(['request("POST", "cookie")', 'document.title = cookieName', 'const cached = cache.get("storage")', 'const { cookie } = options; document'])(
    'allows %j', (source) => expect(used(source)).toEqual([]),
  );
});

describe('the test environment', () => {
  const message = /browser storage is banned/;

  it.each(['localStorage', 'sessionStorage', 'indexedDB', 'caches'])('throws when %s is used', (name) => {
    for (const scope of [globalThis, window, self, document.defaultView!]) {
      expect(() => Reflect.get(scope, name)).toThrow(message);
    }
  });
  it('throws when a cookie is read or set', () => {
    expect(() => document.cookie).toThrow(message);
    expect(() => { document.cookie = 'a=b'; }).toThrow(message);
  });
});
