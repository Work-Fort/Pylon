// SPDX-License-Identifier: Apache-2.0
'use strict';

// This page runs twice. The first time it sets a cookie and saves a value, which
// it puts in its fragment. Then it reloads and looks whether both are still there.
const database = 'pylon-check';
const saved = location.hash.slice(1);

// A browser that blocks storage may never answer, but a busy computer can take
// seconds to create a database. Both runs fit in the time that a check has.
const patience = 20000;

function withTimeout(work, time) {
  return Promise.race([work, new Promise((_, reject) => {
    setTimeout(() => reject(new Error('timeout')), time);
  })]);
}

function finished(request) {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
    request.onblocked = () => reject(new Error('blocked'));
  });
}

async function openDatabase() {
  const opening = indexedDB.open(database, 1);
  opening.onupgradeneeded = () => opening.result.createObjectStore('values');
  return finished(opening);
}

async function save(value) {
  const db = await openDatabase();
  try {
    const change = db.transaction('values', 'readwrite');
    change.objectStore('values').put(value, 'value');
    await new Promise((resolve, reject) => {
      change.oncomplete = resolve;
      change.onabort = () => reject(change.error);
    });
  } finally {
    db.close();
  }
}

async function load() {
  const db = await openDatabase();
  try {
    return await finished(db.transaction('values').objectStore('values').get('value'));
  } finally {
    db.close();
  }
}

// Only Pylon can tell whether the cookie came back: scripts can't see it.
async function cookieReturns() {
  return (await request('GET', 'cookie', 409)).ok;
}

async function works(test, time = patience) {
  try {
    return await withTimeout(test(), time);
  } catch {
    return false;
  }
}

async function main() {
  const failed = [];
  if (!isSecureContext) failed.push('secure_context');

  if (!saved) {
    const value = Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');
    await request('POST', 'cookie');
    if (!await cookieReturns()) failed.push('cookie_dropped');
    if (!await works(async () => { await save(value); return true; })) failed.push('storage_unavailable');
    if (failed.length === 0) {
      history.replaceState(null, '', '#' + value);
      location.reload();
      return;
    }
  } else {
    if (!await cookieReturns()) failed.push('cookie_dropped');
    if (!await works(async () => await load() === saved)) failed.push('storage_unavailable');
  }

  // Leave nothing behind; if that fails, it does no harm.
  await works(async () => { await finished(indexedDB.deleteDatabase(database)); return true; }, 2000);
  if (failed.length > 0) {
    reportFailures(failed);
    // The page says what is wrong even if Pylon can't be told.
    await works(() => request('POST', 'failed?' + new URLSearchParams(failed.map((code) => ['reason', code]))));
    return;
  }
  const next = (await request('POST', 'passed')).headers.get('Location');
  if (next) {
    location.replace(next);
    return;
  }
  report('passed', 'This browser can open apps', 'This browser passed the check. You can close this page and open the app from WorkFort.');
}

main().catch(reportError);
