# Browser check for apps on this computer

With [`--local-app-port`](local-auth.md#apps-on-this-computer), apps open at `http://<label>.localhost:<port>`. Not every
browser handles such addresses safely, so Pylon checks a browser before it opens an app there. If the browser fails,
the app doesn't start and the page says why. There is no weaker fallback. Forts don't have this check.

## How it works

1. The launch page sends its ticket. Pylon leaves the ticket unused and answers `428 browser_check_required`, with the
   address of a new check in `Location`.
2. The check page is at a random address, `http://pylon-check-<random>.localhost:<port>/.well-known/workfort/browser-check/`.
   The address and the page carry no ticket, user or app.
3. If the check passes, the browser returns to the launch page, and Pylon redeems the ticket.

| Tested | How |
|---|---|
| Address | The page loads from Pylon, over IPv6 or IPv4, whichever the browser picks. |
| Secure context | `isSecureContext` is true. |
| Cookie | Pylon sets a `__Host-`, `Secure`, `HttpOnly`, `SameSite=Strict` cookie and itself sees it come back, before and after a reload. |
| Saved data | A value in IndexedDB is still there after a reload. |

- A check ends when the browser passes or fails, and after 60 seconds at most, or with its ticket. Its address then answers `404`. It serves nothing but the
  check. No route can have a host that begins with `pylon-check-`.
- A browser with a live session for the app isn't checked again: it has just returned the same kind of cookie. After the
  session ends (`--app-session-ttl`), the next launch checks again.
- A failed check leaves the ticket unused until it expires. To use another browser, open the app again from WorkFort.

## Check without opening an app

Open `/.well-known/workfort/browser-check/` on Pylon's main address, for example
`http://127.0.0.1:16180/.well-known/workfort/browser-check/`. It needs no sign-in. Because it is on `127.0.0.1`, it can also
give the reason to a browser that doesn't find `.localhost` names at all. Such a browser shows only its own error page
for a launch URL. At least one app must have a route, because the app port is closed otherwise.

The result of this page is only shown in the browser. A program that needs it begins the check itself, as follows.

## Read the result from a program

A program on this computer, such as WorkFort's own app, can check a browser and read the result (`pylon.v1`
browser_check.proto). It needs the signed-in user's token; the browser needs nothing. Only with `--local-app-port`: other
Pylons answer `404`.

1. `POST /v1/browser-checks` with `{}` answers `201`:

   ```json
   {"check":{"id":"chk_3f9a","url":"http://pylon-check-3f9a1c07be52d846a0e17b6c94d2f358.localhost:8480/.well-known/workfort/browser-check/","state":"BROWSER_CHECK_STATE_PENDING","expires_at":"2026-12-17T08:31:00Z","created_at":"2026-12-17T08:30:00Z"}}
   ```

2. Open `url` in the browser to test.
3. Read `GET /v1/browser-checks/{id}`, for example every second, until `state` is one of the last three:

| `state` (`BROWSER_CHECK_STATE_…`) | Meaning |
|---|---|
| `PENDING` | The page hasn't loaded yet. |
| `RUNNING` | The page loaded and tests the browser. |
| `PASSED` | The browser can open apps. |
| `FAILED` | It can't; `failures` says why. |
| `EXPIRED` | No result in time: 15 seconds for the page to load, 60 seconds in all, both from the start. |

| In `failures` | Meaning |
|---|---|
| `secure_context` | The browser doesn't treat the address as secure. |
| `cookie_dropped` | The secure cookie didn't come back. Pylon sees this itself. With `EXPIRED` if the page then said nothing more. |
| `storage_unavailable` | IndexedDB failed, or lost the value over a reload. |
| `not_reached` | Only with `EXPIRED`: the page never loaded, for example because the browser finds no `.localhost` names. |

`failures` is empty with `EXPIRED` if the page loaded but never reported. More codes may be added.

- Pylon keeps a result for 10 minutes after the check ends, in memory only: after that, or a restart, it answers
  `404 not_found`.
- `409 no_apps`: no app has a route yet. `429 rate_limited`: 32 checks are running, including those of the start page.
- Passing opens and authorizes nothing. A launch still runs its own check, unless the browser has a live session for the app.

## Manual checklist

Do this once per browser and system, with a new browser profile, and add the result below.

1. Open the start page above. Expect "This browser can open apps".
2. Open an app from WorkFort. Expect a short check, then the app.
3. Reload the page. Expect the app, without a check.
4. Open the app again from WorkFort. Expect the app, without a check.
5. Open the app in a private window with a new launch. Expect a check, then the app.
6. Restart Pylon and reload. Expect the app.
7. **Safari:** expect step 1 to fail with a reason, and no app in step 2. On macOS 15 the reason is that it can't reach
   Pylon, and step 2 shows Safari's own error page. On macOS 26 it is the dropped cookie, in both steps.

### Results

"Probe" is an earlier test of the same browser features with a separate test page, not with this check.

| System | Browser | This check | Probe |
|---|---|---|---|
| Linux | Chromium 161 (headless) | Passed, automated test | not tested |
| Linux | Firefox 162 (headless) | Passed, automated test | Passed |
| Linux | Chrome 159, Edge 159 | not tested | Passed |
| Windows | Chrome 159, Edge 159, Firefox 162 | not tested | Passed |
| macOS 15 | Chrome 159, Edge 159, Firefox 162 | not tested | Passed |
| macOS 26 | Chrome 159, Edge 159, Firefox 162 | not tested | Passed |
| macOS 15 | Safari 27.2 | not tested | Failed: finds no `.localhost` names, and drops the cookie |
| macOS 26 | Safari 27.2 | not tested | Failed: drops the cookie |

## Automated tests

`mise run e2e` opens an app in Chromium or Chrome and in Firefox, and skips a browser that isn't installed. To name the
programs, set `PYLON_TEST_CHROMIUM` and `PYLON_TEST_FIREFOX`. One test removes the cookies from Pylon's answers, which is
what Safari on macOS 26 amounts to, and expects that the app doesn't start. Others read the result as a program does.
