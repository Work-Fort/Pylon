// SPDX-License-Identifier: Apache-2.0
'use strict';

async function main() {
  let page;
  try {
    page = (await request('POST', 'start')).headers.get('Location');
  } catch (error) {
    reportError(error);
    return;
  }
  // Ask first: a browser that can't find the address would show only its own
  // error page there.
  try {
    await request('GET', page + 'reach');
  } catch {
    reportFailures(['not_reached']);
    return;
  }
  location.replace(page);
}

main();
