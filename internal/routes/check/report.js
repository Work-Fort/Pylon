// SPDX-License-Identifier: Apache-2.0
'use strict';

// What can fail, by its code in pylon.v1 BrowserCheck, in the words shown to people.
const reasons = {
  not_reached: "It can't reach Gateway at an address that ends in .localhost.",
  secure_context: "It doesn't treat .localhost addresses as secure.",
  cookie_dropped: 'It drops the secure cookie that keeps you signed in to an app. Safari does this at .localhost addresses.',
  storage_unavailable: "It doesn't keep an app's saved data (IndexedDB) when the page reloads.",
};

const byId = (id) => document.getElementById(id);

// The result attribute is for tests. Values: passed, failed, error.
function report(result, title, message) {
  document.body.dataset.result = result;
  document.title = title;
  byId('title').textContent = title;
  byId('message').textContent = message;
}

function reportFailures(failed) {
  report('failed', "This browser can't open apps", "This browser can't open apps on this computer safely, so the app was not started.");
  byId('failures').replaceChildren(...failed.map((name) => {
    const item = document.createElement('li');
    item.dataset.check = name;
    item.textContent = reasons[name];
    return item;
  }));
  byId('failures').hidden = false;
  byId('advice').textContent = 'Open the app again from WorkFort in Chrome, Edge or Firefox. If you have none of them, install one first.';
  byId('advice').hidden = false;
}

function reportError(error) {
  // Other errors have no message meant for people.
  report('error', "The browser couldn't be checked", error.constructor === Error && error.message
    ? error.message
    : "Gateway can't be reached. Open the app again from WorkFort.");
}

// request returns the answer of Pylon, or throws an Error with its message. A
// status in expected is returned too.
async function request(method, url, ...expected) {
  const response = await fetch(url, { method, signal: AbortSignal.timeout(10000) });
  if (response.ok || expected.includes(response.status)) return response;
  let message = '';
  try {
    message = (await response.json()).message;
  } catch {
    // Not an answer of Pylon's own.
  }
  throw new Error(message || 'This check has ended. Open the app again from WorkFort.');
}
