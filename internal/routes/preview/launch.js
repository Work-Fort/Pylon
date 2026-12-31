// SPDX-License-Identifier: Apache-2.0
'use strict';

// Take the ticket out of the address before anything else runs.
const ticket = location.hash.slice(1);
history.replaceState(null, '', location.pathname);

const parentOrigin = document.currentScript.dataset.parentOrigin;

// The page that shows the preview learns only the code, never the ticket.
function fail(code, message) {
  document.getElementById('message').textContent = message;
  if (parent !== window) parent.postMessage({ type: 'workfort.preview.failed', code }, parentOrigin);
}

async function main() {
  if (ticket) {
    const response = await fetch('redeem', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ticket }),
    });
    if (!response.ok) {
      const refusal = await response.json();
      fail(refusal.code, refusal.message);
      return;
    }
  }
  // Only Pylon can tell whether the cookie came back: scripts can't see it.
  // There is no other way in: without the cookie, the preview stays closed.
  const session = await fetch('session', { cache: 'no-store' });
  if (!session.ok) {
    const refusal = await session.json();
    fail(ticket && session.status === 401 ? 'cookie_dropped' : refusal.code, refusal.message);
    return;
  }
  location.replace('/');
}

main().catch(() => fail('unreachable', "The app can't be reached. Reload the page to try again."));
