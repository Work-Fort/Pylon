// SPDX-License-Identifier: Apache-2.0
'use strict';

// Take the ticket out of the address bar before anything else runs.
const ticket = location.hash.slice(1);
history.replaceState(null, '', location.pathname);
// Another launch into this tab only changes the fragment.
addEventListener('hashchange', () => location.reload());

const byId = (id) => document.getElementById(id);

// Without a ticket this is a reload, which relies on the session cookie.
async function redeem() {
  const response = await fetch('redeem', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(ticket ? { ticket } : {}),
  });
  if (response.status === 428) {
    // On a single computer, Pylon checks the browser first, on a page of its own
    // that comes back here. The ticket is unused and stays out of that address.
    byId('message').textContent = 'Checking this browser.';
    location.replace(response.headers.get('Location'));
    return null;
  }
  const answer = await response.json();
  if (!response.ok) throw new Error(answer.message);
  return answer;
}

// The team of the app supplies these values: only ever show them as text.
function describe(app) {
  const title = app.title || 'App';
  document.title = title;
  byId('title').textContent = title;
  for (const control of app.controls || []) {
    const input = document.createElement('dt');
    const action = document.createElement('dd');
    input.textContent = control.input || '';
    action.textContent = control.action || '';
    byId('control-list').append(input, action);
    byId('controls').hidden = false;
  }
  return title;
}

function start(app, title) {
  // entry_point is literal text, not a URL. Dropping empty segments keeps it
  // from naming another host.
  const path = (app.entry_point || '').split('/').filter(Boolean).map(encodeURIComponent).join('/');
  const frame = document.createElement('iframe');
  frame.title = title;
  frame.allow = 'autoplay; fullscreen; gamepad';
  frame.src = '/' + path;
  byId('stage').replaceChildren(frame);
  frame.focus();
}

async function main() {
  let app;
  try {
    app = await redeem();
  } catch (error) {
    // A SyntaxError or TypeError has no message meant for people.
    byId('message').textContent = error.constructor === Error && error.message
      ? error.message
      : "The app can't be reached. Reload the page to try again.";
    return;
  }
  if (!app) return; // on the way to the check
  const title = describe(app);
  // Work that must finish before the app's own code runs goes here.
  start(app, title);
}

main();
