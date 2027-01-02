# HTTP Status Code Contract

This document defines the HTTP status codes and API contract between services,
Pylon, and Scope. It is the single source of truth for this contract.

## Inbound: Services → Pylon

Pylon polls each service at `GET /ui/health` by default. The service catalog
lives in Pylon's database and is changed through the management API below.
YAML (`services:`) or `PYLON_SERVICES` (comma-separated
`<url>[|<probe_url>[|<health_path>[|<name>[|<seed_key>]]]]`) only seed an empty database;
on any other, Pylon logs one warning that they are ignored.

- If `probe_url` is set, Pylon probes `probe_url` internally while advertising
  `url` as `base_url` in `/api/services`.
- If `health_path` is set (or `probe_url` includes a non-root path such as
  `http://service:17000/v1/health`), Pylon polls that path instead of
  `/ui/health`. On non-`/ui/health` endpoints, `200`/`218` maps to
  `connected: true, ui: false`, and any other status (e.g. `503`) maps to
  `connected: false, ui: false`; optional `name`/`label`/`route`/`display`
  fields provide fallback catalog metadata when the endpoint does not return
  a UI manifest. An optional `commands_path` likewise provides a fallback
  `commands_path` (see below).

| Status | Meaning                          | Pylon interpretation          |
|--------|----------------------------------|-------------------------------|
| 200    | Service healthy, UI available    | `connected: true, ui: true`   |
| 267    | Service healthy, no UI yet       | `connected: true, ui: false`  |
| Other  | Unexpected state                 | `connected: false, ui: false` |
| N/A    | Unreachable / timeout            | `connected: false, ui: false` |

`GET /api/services` lists a connected service as `connected: false, ui: false`
only after 3 failed probes in a row; until then it keeps its last `connected`
and `ui`. A server that fails TLS certificate verification is listed that way
at once, and so is a service that never connected or whose `url`, `probe_url`,
`health_path` or `name` changed. One successful probe lists it as connected
again.

Both 200 and 267 responses must include a JSON body with the health
manifest:

```json
{
  "name": "string (required)",
  "label": "string (required)",
  "route": "string (required)",
  "setup_mode": false,
  "admin_only": false,
  "display": "nav",
  "ws_paths": [],
  "notification_path": null,
  "version": "v0.1.0",
  "ui_hash": "0123456789abcdef",
  "commands_path": "/api/commands",
  "notification_sounds": {
    "default": "/ui/sounds/ping.ogg",
    "mention": "/ui/sounds/mention.ogg"
  },
  "capabilities": ["workfort.policy.v1"],
  "capability_base_paths": {"workfort.policy.v1": "/api/v1/policy/shared"},
  "entity_prefixes": ["wi_"],
  "icon": "git-branch"
}
```

Optional `version` and `ui_hash` strings are forwarded directly into
`/api/services` entries (omitted when empty) and cached across disconnects.

Optional `commands_path` advertises where the service publishes its
declarative slash-command list. It is forwarded into `/api/services` entries
(omitted when empty) and cached across disconnects like `version`. When the
manifest omits it (for example a headless service on a custom `health_path`
that returns no full manifest), the service record's `commands_path` is used
instead; the manifest value always wins. It must be a safe same-service
relative path, at most 256 bytes:

- starts with `/` but not `//`; no scheme or host;
- no `?`, `#`, `\`, whitespace or control characters;
- no empty interior (`//`), `.` or `..` segments;
- no percent-encoded `.`, `/` or `\` (`%2e`, `%2f`, `%5c`, any case), no
  invalid percent escapes, and nothing that decodes to a `.`/`..` segment, a
  separator, NUL or a control character.

An invalid value from a manifest is dropped with a warning (the probe still
succeeds); `/api/services` never carries an invalid `commands_path`.

Optional `notification_sounds` maps a sound key to a same-service path for the
audio Scope plays for that kind of notification. It is forwarded into
`/api/services` entries (omitted when empty or when no valid entry remains)
and cached across disconnects like `commands_path`. There is no service-record
fallback. Pylon forwards paths only; it never fetches or caches audio.

- at most 8 entries; a manifest with more has the whole map dropped (not an
  arbitrary subset);
- keys match `^[a-z0-9_-]{1,32}$`;
- values (whitespace-trimmed) follow every `commands_path` rule above and
  additionally must be non-empty, start with `/ui/`, have at least one
  non-empty segment after it (`/ui/` alone is rejected) and must not end in
  `/`. Paths outside `/ui/` (for example `/v1/...`) are rejected.

Invalid keys or values are dropped individually with a warning; the probe
still succeeds and `/api/services` never carries an invalid entry.

Optional `capabilities` lists the shared contracts the service serves (for
example `workfort.policy.v1`), and `capability_base_paths` maps a capability to
the base path, relative to the service's base URL, where it is served. Both are
forwarded into `/api/services` entries (omitted when empty) and cached across
disconnects like `notification_sounds`. Pylon only relays them: it does not
interpret names or check that the two fields match, and there is no
service-record fallback.

- names and paths are whitespace-trimmed; empty capability names are dropped;
- base paths must be non-empty and follow every `commands_path` rule above; an
  invalid entry is dropped individually with a warning;
- at most 32 entries per field; a field with more is dropped whole with a
  warning, and the other field is kept.

None of these drops fails the probe. A wrong JSON type (for example a number in
`capabilities`) makes the whole manifest invalid, as for every other field
except `entity_prefixes` and `icon`.

Optional `entity_prefixes` lists the prefixes of the entity IDs the service
resolves (for example `wi_`), and `icon` is the symbolic key of its icon. Both
are forwarded into `/api/services` entries (omitted when empty) and cached
across disconnects like `capabilities`. There is no service-record fallback.

- prefixes match `^[a-z][a-z0-9]{0,30}_$`; invalid entries are dropped with a
  warning, and duplicates silently;
- a manifest with more than 32 distinct valid prefixes has the whole list
  dropped with a warning;
- only fort-wide services can claim prefixes: `/api/services` never carries
  those of a service hosted for a project;
- `icon` matches `^[a-z][a-z0-9-]{0,31}$`, so it is never markup, a path or a
  URL; an invalid value is dropped with a warning.

Neither field ever fails the probe: one with the wrong JSON type is dropped with
a warning and the rest of the manifest is used.

## Public Sign-In Discovery: Pylon → Scope

Scope calls `GET /api/discovery` (unauthenticated) with only the fort's base
URL to discover how users sign in via OIDC (PKCE):

| Status | Response body |
|--------|---------------|
| 200    | `{"fort": "example", "oidc": {"issuer_url": "https://id.example.com", "client_id": "scope-client-id", "scopes": ["openid", "profile", "email", "groups"]}}` |

`fort` is omitted if unconfigured. `scopes` defaults to
`["openid", "profile", "email", "groups"]`. With `--local-auth`, Pylon itself is
the issuer; see [local-auth.md](local-auth.md).

## Service Catalog: Pylon → Scope

Scope calls `GET /api/services` on Pylon with an OIDC bearer JWT (`id_token`
or JWT `access_token` issued by `oidc.issuer_url` with a non-empty `sub` and
matching `client_id` or configured audience). All `401` responses advertise
`WWW-Authenticate: Bearer`.

| Condition                     | Status | Response body                                                      |
|-------------------------------|--------|--------------------------------------------------------------------|
| No Authorization header       | 401    | `{"error": "authentication required", "discovery_url": "/api/discovery"}` |
| Invalid or wrong-scheme token | 401    | `{"error": "invalid token"}`                                       |
| Valid `Bearer <jwt>`          | 200    | `{"services": [...]}`                                              |

An entry with `project_id` is a hosted service. It is listed only while an
active route serves its endpoint, and its `base_url` is the URL of that route
(of several active ones the oldest with `ticket` access, else the oldest), such as
`https://wiki.example.com` or `http://wiki.example.com:8080/docs`. The address
of the endpoint itself is never listed. `name` is the ID of the route and
`route` is `/<route ID>`, so both are unique and stable. The name that the
service gives itself is in `label`. `route_id` is present only when the caller
can launch the service now with `POST /api/apps/launch`.

`certificate_renewal`, next to `services`, says how to renew the fort's CA
certificates. Every authenticated caller gets it, on both listeners, while it is
set. An operator, or a caller with the role `certificate_renewal`, sets it with
`PUT /api/admin/certificate-renewal`. Pylon ignores what
services say about it in their health answers, and `GET /api/discovery` doesn't
have it.

`maintenance_notices`, next to `services`, lists the announced maintenance that the
caller hasn't dismissed; see [Maintenance notices](#maintenance-notices).

## Shared UI: Pylon → Scope

Pylon's binary contains one bundle of shared WorkFort UI, built from
`web/shared-ui`. Its first surface is `access`: who may do what in each service.
Scope loads it for Connected Forts. For Embedded Forts the same source is the npm
package `@workfort/ui`. The contract is `workfort.pylon.v1`
`shared_ui.proto`.

Both endpoints are on both listeners and need the caller's sign-in, but no role.
No setting changes the bundle or adds files to it.

| Endpoint | Status | Meaning |
|----------|--------|---------|
| `GET /api/shared-ui/manifest` | 200 | `SharedUIManifest`: the build this Pylon has. `Cache-Control: no-store` |
| | 404 | This Pylon was built without the bundle, or the log says why it can't be used at startup |
| `GET /api/shared-ui/builds/{build_id}/{path}` | 200 | The file. `Cache-Control: private, max-age=31536000, immutable` and `X-Content-Type-Options: nosniff` |
| | 404 | `build_id` isn't exactly the build this Pylon has, or `path` isn't exactly one of its files |
| both | 401 | Not signed in |

- After an upgrade or a rollback the files of the earlier build are `404`, never
  those of another build. The entry is a single file, so a page that has loaded it
  needs nothing more from Pylon.
- Paths with `..`, an empty segment, a backslash or percent-encoding are `404`.
  Nothing here redirects, lists a directory or falls back to a page.
- A `404` has `Cache-Control: no-store`, since another build may have the file.
- Hosts of hosted apps get `404`, and pages of local apps `403`, as everywhere in
  Pylon's API.
- `entry_integrity` is the SHA-256 of the entry. `build_id` is the SHA-256 of what
  `sha256sum` prints for the files, sorted by path.
- `built_with_voidable_ui` and `built_with_voidable_theme` are the exact versions the
  bundle was built and tested with. Voidable, its theme and Lit aren't in it: it uses
  Scope's. Solid is in it.

## Fort Theme: Pylon → Scope

Scope calls `GET /api/theme` with the same authentication as
`GET /api/services` (OIDC bearer JWT on the public listener, client certificate
on the mutual TLS listener). It is the fort layer between Voidable's defaults
and each user's overrides. Pylon stores the object an operator set through
`PUT /api/admin/theme` and never interprets it; Scope validates it (for
example `{"theme": "void", "skin": null, "knobs": {"accent-hue": 250}}`).

| Condition | Status | Response body |
|-----------|--------|---------------|
| Unauthenticated | 401 | as for `/api/services` |
| No theme set | 204 | empty |
| Theme set | 200 | the stored JSON object, compact, exactly as stored |

## Fort icon

`GET /api/services` has `fort_icon` (`FortIconInfo` of `workfort.pylon.v1`) for every
authenticated caller, on both listeners, also while no icon is set. `can_edit` is true
if this caller may change the icon. `sha256`, `updated_at` and `sizes` are present only
while an icon is set. Pylon answers from memory. `GET /api/discovery` never says
anything about the icon. An answer leaves out a false `can_edit`, so
`"fort_icon": {}` means no icon and no permission to set one.

`/api/fort-icon` is outside `/api/admin/`, on both listeners:

| Route | Role | Success |
|-------|------|---------|
| `GET /api/fort-icon?size=N` | any authenticated caller | 200 `image/png`, or 304 if `If-None-Match` has the current `ETag` |
| `PUT /api/fort-icon` | `fort_icon` | 200 `FortIconInfo` |
| `DELETE /api/fort-icon` | `fort_icon` | 204 (also when none is set) |

| Condition | Status |
|-----------|--------|
| Unauthenticated, also with a matching `If-None-Match` | 401 |
| `PUT` or `DELETE` without the role | 403 |
| `GET` while no icon is set | 404 |
| `size` is missing, repeated or not 16, 24, 32, 48, 64, 128, 256 or 512 | 400 |
| `PUT` body over 2 MiB | 413 |
| `PUT` body isn't a picture that Pylon accepts | 400 |

- The body of `PUT` is the picture itself: a still PNG, JPEG or WebP, with sides of 16 to
  4096 pixels and at most 16,000,000 pixels. Pylon looks at the bytes and ignores
  `Content-Type`. It refuses SVG, animations, damaged pictures and files with anything
  after the picture. A refused upload changes nothing.
- Pylon crops the picture to a square around its center, scales it to every size and
  stores new PNGs, without the metadata of the upload. It doesn't apply the
  orientation in EXIF data, so rotate such photos before you upload them.
- Pictures have `Cache-Control: private, no-cache`, `X-Content-Type-Options: nosniff`,
  `Content-Security-Policy: default-src 'none'; sandbox` and the `ETag`
  `"<sha256>-<size>"`. Clients may add `&v=<sha256>` to the URL; Pylon ignores it.
- With several Pylons on one PostgreSQL database, the others serve a new icon at once
  but show its `sha256` in `GET /api/services` only after a restart.

## Launching apps: Scope → Pylon

Off while the [setting](#runtime-settings) `app_domain` is empty; the path is
then `404`. It needs `--combine-url` with `--combine-cert` and `--combine-key`, or
the setting is refused: Combine decides who may open a static bundle app, and
Pylon asks it before it issues a ticket. A [service](#services-on-ticket-routes) is
for the team that owns its project, and Combine isn't asked. A single computer uses `--local-app-port`
instead, with `http://<label>.localhost:<port>` in place of `https://<label>.<domain>`
and `app_domain` `localhost`; see [local-auth.md](local-auth.md#apps-on-this-computer).

The domain holds the origins of all apps, for example `apps.example`. Apps run
code that Pylon does not trust, so it must not equal, contain or be under the
host of the OIDC issuer or of any service `url` or `probe_url`, nor be on the
same site as one (the same registrable domain by the public suffix list, such as
`apps.example.com` and `fort.example.com`); otherwise it is refused. A service
added later is checked at the next start, which turns launching apps off if they
are related. Pylon's own listeners (API, mutual TLS
and metrics) answer `404` for every host under the domain.

`POST /api/apps/launch` takes `CreateAppLaunchRequest` and answers `200` with
`CreateAppLaunchResponse` (`workfort.pylon.v1`, `app_access.proto`). The user is
the subject of the sign-in; a user named in the body is ignored. Name the app
either with `route_id` alone, or with `project_id` and `app_id`, which stand for
the project's `ticket` route to that static bundle app. Without such a route the
answer is `no_access`. `digest` is optional: empty, or the digest of the route's
bundle, opens the live build. Any other digest opens a [test build](#test-builds).
`slot_id` is optional too: it names the one [app state](#app-state-browser--pylon--combine)
slot the app loads and writes. Without it the app has no app state. Naming a slot
gives no access to it: Combine checks on every call that it is the user's and of
the build, so a launch with a wrong slot succeeds and its app state calls get
`404 not_found`.

The launch URL is `/.well-known/workfort/app-launch/` on the route's own fixed
host, the same for every user and every build, with a ticket in its fragment.
The ticket works once, on that host, for 60 seconds. Pylon stores only its hash.
Never log the URL. All users of an app who share a browser share the app's
storage there.

Deprecated names keep working and log one warning:

| Deprecated | Use instead |
|------------|-------------|
| `--app-origin-domain` and `--games-domain`, with their environment variables and config keys | the [setting](#runtime-settings) `app_domain` |
| `POST /api/arcade/launch` with the bodies of `game_launch.proto` | `POST /api/apps/launch` |

The deprecated path opens the same launch page on the same host as the current
one, and treats `bundle_digest` as that path treats `digest`. `slot_id` is still
required but has no effect.

If both flags are given, a flag wins over the environment and the
config file, and then the current name over the deprecated one.

Errors are `AppAccessError`, except `401`, which is as for `/api/services`:

| Status | `code` | Meaning |
|--------|--------|---------|
| 400, 413 | `invalid_request` | Malformed or oversized body, missing ID, both ways of naming the app, invalid digest, too long `slot_id`, a digest or slot for a route to a service endpoint, or a route of your project whose access mode isn't `ticket` |
| 403 | `people_only` | The caller is a client certificate, or a token issued to an OIDC client instead of a person |
| 404 | `no_access` | No access, no such project, app or route, no `ticket` route for the app, or the route isn't being served. For a service, everyone outside the project's team, operators included, and everyone while the teams aren't known. Also any `digest` but the route's from a user who isn't a member of the project's team, whether that build exists or not |
| 409 | `build_not_available` | The build can't be opened any more. For a member of the project's team, also a `digest` that names no build of the app |
| 429 | `rate_limited` | More than 10 launches by this user within a minute |
| 500 | `internal` | Unexpected failure; the detail is logged |
| 502 | `upstream_unreachable` | A service Pylon needs can't be reached |

### Test builds

`digest` can name any build of the route's app that is in Combine, to try it on
the app's address before it is live. Nothing changes for anyone else.

- **Who:** members of the Hive team that owns the project, as of the last team
  sync. Operators get no exception, and neither do users whom Combine lets open
  the build for another reason. On a single computer it is the local user. For
  everyone else Pylon answers `no_access` without asking Combine, so the answer
  never shows whether a build exists.
- **Pin:** the build is pinned to the session that the ticket opens. The launch
  page, reloads, every file and the app state of that session use it, also after
  the route gets a new digest. Sessions without a pin follow the route.
- **End:** the pin ends with the session. Opening the app again in the same
  browser replaces the session for all of its tabs, so a launch without `digest`
  goes back to the live build.
- **No fallback:** Pylon checks the team membership on every request, and Combine
  its own rules. Once the user has left the team, or the build is removed, the
  session's requests are refused. It never moves to another build by itself.
- **Shared storage:** test builds and the live build share one origin, so each
  sees the browser storage and cookies the other left there.

## Requests forwarded on http routes: Pylon → upstream

Before Pylon forwards a request to a service endpoint, whatever the route's access
mode, it removes these headers the client sent:

- every header and trailer whose name starts with `X-WorkFort-`, in any case. These
  names are kept for telling an upstream who the caller is. Pylon doesn't set any
  yet, so a request from a route carries none.
- `Forwarded`, `X-Real-IP`, `Proxy-Authorization`, `Proxy-Authenticate` and every
  header and trailer whose name starts with `X-Forwarded-`, also spelt with
  underscores. Pylon sets `X-Forwarded-For` (the address that connected to it),
  `X-Forwarded-Host` and `X-Forwarded-Proto` itself.
- `Authorization`, as a header unless the route
  [forwards it](#forwarding-the-authorization-header), and as a trailer always.

`Accept`, the app's cookies and every `Set-Cookie` of an answer pass unchanged.

The same holds for WebSocket upgrades and for `https` routes. `tcp`, `tls` and `udp` routes pass bytes on unread, so an upstream behind one
must not trust `X-WorkFort-` headers.

### Forwarding the Authorization header

For an app that signs its callers in itself, `access.forward_authorization` passes
the client's `Authorization` header on unchanged. It is off by default. To Pylon the
token is opaque: never send a WorkFort credential to the host of such a route.

| Status | `RouteError` code | When creating, changing or enabling the route |
|--------|-------------------|---------|
| 422 | `invalid_route` | The route isn't an `http` listener, or an `https` listener that ends TLS, with `open` access and a `service_endpoint`. Never with `tls_mode` `passthrough` |
| 403 | `open_access_denied` | The caller isn't an operator |
| 403 | `forbidden` | `public_url` is empty, so Pylon can't keep the route off its own host (not with `--local-auth`) |
| 409 | `listener_conflict` | Another route uses the host, on any port or path, or it is the host of `public_url`, the issuer, a service or a ceremony origin, or is `app_domain` or above or below it. Also for another route that comes later |

Later changes can't get around this:

- Only operators can set a new address of an endpoint of source `operator`
  (`403 forbidden`).
- A service on the route's host gets `409`, and so does `public_url`. If `app_domain`
  moves there or `public_url` is emptied, the route becomes `failed` and isn't served.

Plain HTTP is allowed, but others on the network can then read the header. Pylon logs a
warning, each time it applies its routes, for every such route it serves on an `http` listener or
with an `http://` hop to the endpoint. A hop to `127.0.0.1` or `::1` doesn't count; names such as
`localhost` do, because Pylon doesn't know where they lead. To avoid it, use an `https`
listener, and an `https://` endpoint or `service_endpoint.protocol` `https`.

A request with more than one `Authorization` header gets `400` and never reaches the
service.

### Preserving the host

By default the service sees its own address as `Host`. With
`service_endpoint.preserve_host`, on `http` and `https` routes only (`422
invalid_route` otherwise), it gets the route's `match.host` as `Host` and
`X-Forwarded-Host`, with the listener's port unless that is 80 for `http` or 443 for
`https`. Pylon never copies it from the request. An `https` request whose SNI name and
`Host` differ gets `421`. Where Pylon connects, and which name it checks in the
endpoint's certificate, stay the same.

An older Pylon ignores both fields. Before sending traffic, check that
`GET /v1/routes/{id}` returns them; a field that is `false` is left out.

### Open connections on authenticated routes

Requests to an `authenticated` route get `401` without a valid bearer token, and `403`
when the caller isn't a member of the team that owns the project or doesn't hold the
route's `required_role_id`. Pylon checks the same again every 5 seconds while a request,
event stream or WebSocket is open. Its status has been sent by then, so when a check
fails Pylon closes the connections to the client and to the upstream, without a
WebSocket close frame. A new request then gets the `401` or `403`.

How long an open connection lasts after a change, in total:

| Change | At most |
|--------|---------|
| Removed from the Hive team, or role revoked, while Pylon reaches Hive | about 35 seconds: the Hive sync every 30 seconds, then the check |
| Hive unreachable, route with `required_role_id` | 15 minutes and 5 seconds after the last successful sync |
| Hive unreachable, route without a role | 24 hours and 5 seconds after the last successful sync |
| Bearer token expired | 5 seconds after its `exp` |

New requests accept a token for up to 30 seconds after its `exp`, to allow for clocks
that differ (not with `--local-auth`). A connection opened in that time ends at its first check.

### Pinning the service's TLS identity

Where Pylon opens TLS to the service, two fields of `service_endpoint` say which
certificate it accepts. They belong to the route, so moving the endpoint
(`PATCH /v1/endpoints/{id}`) never changes them.

- `tls_server_name`: the DNS name that the certificate must have. Pylon also sends it as
  the SNI name. Without it, the name is the host in the endpoint's address.
- `tls_ca_source`: `UPSTREAM_CA_SOURCE_INTERNAL` trusts only the CAs in
  `--route-upstream-ca-cert`, and needs a `tls_server_name`. The certificate must then have
  that exact name as a DNS name: a wildcard that matches it isn't enough. Unset and
  `UPSTREAM_CA_SOURCE_SYSTEM` trust only the system's CAs.

| Status | `RouteError` code | When creating, changing, enabling or deleting the route |
|--------|-------------------|---------|
| 422 | `invalid_route` | `tls_ca_source` is unknown, or `INTERNAL` without a `tls_server_name` |
| 422 | `invalid_route` | Either field is set, `SYSTEM` included, but Pylon doesn't open TLS to the service: `service_endpoint.protocol` must be `https` behind `http` and `https` listeners, and `tls` behind `tcp` and `tls` ones. Never with `tls_mode` `passthrough` |
| 422 | `invalid_route` | `tls_server_name` isn't a lowercase host name (a single label such as `ledger` is fine), or is an IP address, or has a wildcard, underscore, port or trailing dot |
| 422 | `invalid_route` | `INTERNAL`, but Pylon runs without `--route-upstream-ca-cert` |
| 403 | `forbidden` | The caller isn't an operator, and the stored or the new route has a `tls_server_name` or `INTERNAL`. Every update counts, also one that only renames or disables the route, and so does deleting it. A caller who may not see the route gets `404` |

A certificate that doesn't pass gets `502` on `http` and `https` routes, and closes the
connection on `tcp` and `tls` ones. Pylon never tries other CAs or plain text. If it
restarts without `--route-upstream-ca-cert`, routes with `INTERNAL` become `failed` and
aren't served. Pinned `http` and `https` routes connect directly to the endpoint, whatever
`HTTPS_PROXY` says, and share no connections with other routes. When the endpoint moves,
connections to the old address close once their requests are done.

An older Pylon ignores both fields and checks less than you asked for. Before sending
traffic, check that `GET /v1/routes/{id}` returns them from every Pylon that serves the
route; unset fields are left out.

## Opening apps on ticket routes: browser → Pylon

A route with access mode `ticket` has its own origin, `https://<label>.<domain>`,
under the domain above. Without the domain such routes are refused. On that
origin Pylon itself serves, and never forwards:

| Request | Answer |
|---------|--------|
| `GET /.well-known/workfort/app-launch/` | The launch page. It takes the ticket out of the URL fragment, redeems it, then shows the app in a frame |
| `POST /.well-known/workfort/app-launch/redeem` | `RedeemAppTicketRequest` → `200` `RedeemAppTicketResponse` (`workfort.pylon.v1`, `app_access.proto`). With an empty ticket (`{}`, a reload) it gives the same answer for the live session. `slot_id` is the app state slot of the session, empty without one |

On a single computer, a browser without a live session for the app must pass a
[check](browser-check.md) first. A redeem with a valid ticket then answers `428`
with the address of the check in `Location`, and sets the cookie
`__Host-pylon-app-check`. After the check, a redeem with an empty ticket and that
cookie redeems the ticket.

Redeeming sets the session cookie `__Host-pylon-app` (Secure, HttpOnly,
SameSite=Strict, no Domain), valid on that host and route for
`--app-session-ttl` (12 hours); sessions for a service [end earlier](#services-on-ticket-routes).
Pylon stores only its hash. Every other path goes
to the app, needs a live session, and reaches the app without that cookie.

For a static bundle, `GET` and `HEAD` of any other path stream that file of the
route's build, or of the session's [test build](#test-builds), from Combine (`/`
is the route's `index_path`, by default `index.html`). Project and app come from
the route, the digest from the route or the session's pin, and the user from the
session, never from the request. Combine checks the user's access on every
request; it learns of a removed team member at its next team sync, by default
within 30 seconds. Combine gets only the user's subject, the path and `Range`,
`If-Range` and `If-None-Match`; the browser gets only the content headers and
`ETag` back, with `200`, `206`, `304` or `416`. A download may take as long as it
needs, but ends when either side stalls for 60 seconds. `--bundle-dir` isn't used
for `ticket` routes.

Errors on the origin are `AppAccessError`:

| Status | `code` | Meaning |
|--------|--------|---------|
| 400, 413 | `invalid_request` | Malformed or oversized body, or more than one session cookie (another app under the domain may have planted one) |
| 401 | `session_expired` | No live session, or one for a service that wasn't used for an hour: open the app again |
| 403 | `ticket_invalid` | The ticket is unknown, expired, used, or for another host; never says which |
| 403 | `invalid_request` | A service worker script, a write or WebSocket upgrade whose `Origin` isn't exactly this host, or a `GET` or `HEAD` that [another origin caused](#requests-from-other-origins) |
| 404 | `no_access` | No access, or no such app, build or file. Also every request of a session for a service or a test build once its user has left the project's team. Paths with dot segments, encoded separators or backslashes get a plain 404 |
| 405 | `invalid_request` | Wrong method on a path of Pylon's own or on a file |
| 409 | `build_not_available` | The build can't be served any more. Only redeeming and reloading answer this; files of a removed build answer `no_access` |
| 416 | `invalid_request` | The file doesn't have the requested range |
| 428 | `browser_check_required` | Single computer only: the browser must pass the check at `Location` first; the ticket stays usable |
| 500 | `internal` | Unexpected failure; the detail is logged |
| 502 | `upstream_unreachable` | Combine can't be reached or refuses Pylon itself; the ticket stays usable, and the detail is logged |

Every answer has `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`,
`Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-origin` and a
content security policy that allows
WebAssembly and connections only to the app's own origin. The launch page can't
be framed at all; the app can be framed only by its own origin, because the
launch page shows it in a frame. A policy the app sends itself applies as well.

### Requests from other origins

All hosts under the app domain are one site, so `SameSite=Strict` doesn't keep a page
of one app from sending requests with the user's cookie for another. On every ticket
route, Pylon therefore refuses with `403 invalid_request`:

- requests other than `GET`, `HEAD` and `OPTIONS`, and WebSocket upgrades, unless
  `Origin` is exactly this host;
- `GET` and `HEAD` whose `Sec-Fetch-Site` is anything but `same-origin` or `none`,
  except for opening a page in a tab (`Sec-Fetch-Mode: navigate` with
  `Sec-Fetch-Dest: document`). So links from elsewhere work, while frames, images,
  scripts and `fetch` don't. Browsers that don't send `Sec-Fetch-Site` pass.

A link can still open any page of an app, so a `GET` must not change anything.

### Services on ticket routes

A `ticket` route to a service endpoint opens a project's service in a browser tab.

- **Who:** members of the Hive team that owns the project, by OIDC subject, as on
  `authenticated` routes. Operators get no exception. Everyone else gets `no_access`,
  and so does everyone while Pylon doesn't know the teams: before the first team sync,
  and once Hive hasn't confirmed them for 24 hours.
- **When:** at the launch, when the ticket is redeemed, and on every request. Open
  WebSockets, event streams and downloads are checked every 5 seconds, and close when
  the user has left the team or the session has ended.
- **Session:** it ends after 1 hour without use, and 12 hours after the launch at the
  latest, or after `--app-session-ttl` if that is shorter. Every request counts as use,
  also one that a page sends by itself. An open WebSocket counts only while the browser
  sends text or binary messages: pings, pongs and messages from the service don't.
  Other long responses count only when they start. A restart of Pylon changes nothing,
  except that up to the last minute of use may be forgotten.
- **What the service must do:** serve a normal web page at `/`, which the launch page
  shows in a frame of the same origin. So it must not forbid that itself, with
  `frame-ancestors 'none'` or `X-Frame-Options: DENY`. A UI made only to be loaded into
  Scope doesn't work. Its own cookies should have the `__Host-` prefix, because other
  apps under the domain can set cookies for it otherwise.
- **What the service sees:** neither the ticket nor Pylon's cookies, nor
  `Authorization` or [identity headers](#requests-forwarded-on-http-routes-pylon--upstream)
  that the client sent. It doesn't learn who the user is.

### Browser check: browser → Pylon

Only on a single computer; see [browser-check.md](browser-check.md). Requests and
answers have no body, except the pages and errors (`AppAccessError`). Paths are
below `/.well-known/workfort/browser-check/`. On Pylon's main listener, without
sign-in:

| Request | Answer |
|---------|--------|
| `GET` (the path itself) | The start page |
| `POST start` | `201` with the check page's address in `Location`; `403 invalid_request` from another origin, `409 no_apps` while no app is served, `429 rate_limited` above 32 checks at a time |

At the address of an open check, on the app port:

| Request | Answer |
|---------|--------|
| `GET` (the path itself) | The check page |
| `GET reach` | `204`, readable from any origin |
| `POST cookie` | `204`, sets the test cookie `__Host-pylon-check` |
| `GET cookie` | `204` if the cookie came back, or `409 cookie_dropped` |
| `POST passed` | `204`, with the launch page in `Location` if a launch began the check; `409 cookie_dropped` without the cookie |
| `POST failed?reason=` | `204`, ends the check. `reason`, once or more: `secure_context`, `storage_unavailable` or `cookie_dropped`, which counts only if Pylon saw it. `400 invalid_request` for any other, or if none counts |

A check that has ended answers `404`.

### Browser check results: signed-in person → Pylon

`POST /v1/browser-checks` and `GET /v1/browser-checks/{id}` (`pylon.v1` browser_check.proto), on Pylon's main listener;
see [browser-check.md](browser-check.md#read-the-result-from-a-program). Errors are `AppAccessError`.

| Status | Code | When |
|--------|------|------|
| 200, 201 | | The check |
| 400 | `invalid_request` | The body isn't valid JSON for the request; no body is fine |
| 401 | | No valid token |
| 403 | `people_only` | The caller isn't a signed-in person |
| 404 | `not_found` | No check with this ID, or its result is no longer kept |
| 404 | (plain text) | This Pylon doesn't serve apps on a single computer |
| 409 | `no_apps` | No app is served yet |
| 429 | `rate_limited` | 32 checks are running |

### App state: browser → Pylon → Combine

`/.well-known/workfort/app-state/` is reserved on every ticket route's origin and
never reaches the app. For static bundles, Pylon passes the calls of
`RuntimeAppStateService` (`workfort.combine.v1`, `app_state_runtime.proto`) on to
Combine (`--combine-url`), and no others:

| Request below the prefix | Body → answer |
|--------------------------|---------------|
| `POST load` | `LoadAppStateRequest` → `LoadAppStateResponse` |
| `GET snapshots/{snapshot_id}/files/{sha256}` | → the raw bytes |
| `POST writes` | `BeginAppStateWriteRequest` → `BeginAppStateWriteResponse` |
| `PUT writes/{write_id}/files/{sha256}` | the raw bytes → `UploadAppStateFileResponse` |
| `POST writes/{write_id}/complete` | `CompleteAppStateWriteRequest` → `CompleteAppStateWriteResponse` |

Pylon fills in `grant` from what it stored at launch: user, project, app, build,
slot and host. A part of it that the page sends must be the same, or the answer is
`404 not_found`. `POST writes` and `POST writes/{write_id}/complete` must send
`grant.slot_id`, the `slot_id` that the page got when it redeemed its ticket; other
calls and parts may leave it out. All tabs share the session cookie, so opening the
app with another slot moves every open tab to the new session, and this keeps the
writes of an older tab out of the new slot. An upload belongs to the write that was
begun with the slot.

Every request needs a live session and an `Origin` of exactly this host. Browsers
send no `Origin` with a `GET` to the same origin; `Sec-Fetch-Site: same-origin`
is accepted instead.

Combine's answers and `AppStateError` refusals (such as `409 stale_revision` with
the kept snapshot, `507 over_quota` and `429 too_many_requests`) arrive unchanged,
with `Retry-After`. Pylon never repeats a request; to retry, send it again with
the same `idempotency_key`. Pylon itself answers:

| Status | `code` | Meaning |
|--------|--------|---------|
| 400 | `invalid_request` | Malformed body, or more than one session cookie |
| 401 | `session_expired` | No live session: open the app again |
| 403 | `invalid_request` | The request isn't from exactly this origin |
| 404 | `not_found` | The app was opened without a slot or is a service, app state is off in Combine, the route serves another build now, the request names another grant, a write names no slot, or there is no such call |
| 405 | `invalid_request` | Wrong method |
| 413 | `too_large` | More than 256 files or 32 MiB in one write |
| 429 | `too_many_requests` | More than 600 requests at once, or 10 a second after that, for one user, slot and build; see `retry_after_seconds` |
| 500 | `internal` | Unexpected failure; the detail is logged |
| 502 | `upstream_unreachable` | Combine can't be reached, refuses Pylon itself, or gave an answer Pylon doesn't know; the detail is logged |

## Live Design previews: Sharkfin and viewers → Pylon

`workfort.pylon.v1` `preview.proto`. Errors are `AppAccessError`, except `401` and the
`403` of `/v1/preview-targets`, which are `AdminError`.

| Request | Status | Code | When |
|---------|--------|------|------|
| `POST /v1/preview-targets` | 201 | | Registered |
| | 400 | `invalid_request` | Not exactly one target, an unknown endpoint, or one that isn't `http` or `https`, or a VM or endpoint name that isn't a plain path segment |
| `DELETE /v1/preview-targets/{preview_ref}` | 204 | | Deleted, with its previews |
| | 404 | `not_found` | Unknown |
| both | 403 | | Neither a service of the fort nor an operator |
| `POST /v1/previews` | 201 | | Opened |
| | 400 | `invalid_request` | A field that the request doesn't have, no `preview_ref`, or a `parent_origin` that isn't an origin |
| | 403 | `people_only` | Not a signed-in person |
| | 403 | `no_access` | Sharkfin says no, doesn't answer, or isn't configured |
| | 403 | `invalid_request` | `parent_origin` isn't the origin of the fort |
| | 404 | `not_found` | Unknown `preview_ref` |
| | 409 | `preview_unavailable` | `parent_origin` without an app domain |
| `DELETE /v1/previews/{id}` | 204 | | Deleted |
| | 403 | `no_access` | Neither its viewer nor a service of the fort |
| | 404 | `not_found` | Unknown or ended |
| `/v1/previews/{id}/proxy/...` | any | | The target's answer |
| | 400 | `invalid_request` | A path with dot segments, encoded slashes or backslashes |
| | 403 | `no_access` | Not its viewer, or no longer allowed to see it |
| | 403 | `invalid_request` | A browser opens the address as a page, or for a service worker |
| | 404 | `no_access` | Unknown or ended |
| | 502 | `upstream_unreachable` | The target can't be reached |

At a preview's own host, `POST /.well-known/workfort/preview-launch/redeem` answers `200`,
or `403` `ticket_invalid` for a ticket that is used, expired or of another preview.
`GET /.well-known/workfort/preview-launch/session` answers `204` if the browser sent the
preview's cookie back and `401` otherwise. If the launch page can't open the preview, it
sends its parent the message `{"type": "workfort.preview.failed", "code": "..."}`, with the
code of the refusal, `cookie_dropped` or `unreachable`. Every other request needs the
cookie (`401` `session_expired`).

A browser may open the launch page in a frame or, for example after `cookie_dropped`, in a
tab of its own with a new `launch_url`. The preview's other pages open in a frame, or in a
tab from the preview itself or by the user, such as on a reload. Everything else gets `403`
`invalid_request`: requests and navigation from another preview, links from another site to
those other pages, and `object` and `embed`. Every answer has
`Cross-Origin-Opener-Policy: same-origin`, so a tab has no `window.opener`.

## Pylon health

Scope (or any monitoring tool) can check Pylon itself at
`GET /v1/health` (unauthenticated, on both the public and the mutual TLS
listener). The body is `PylonHealth` (`workfort.pylon.v1`, `health.proto`),
without empty fields: `services` without `connected` means that none is
connected. It uses the same contract as Flow and Hive:

| Status | Meaning |
|--------|---------|
| 200    | Healthy: every check is `ok` |
| 218    | Degraded: at least one check is a `warning`, none an `error` |
| 503    | Unhealthy: at least one check is an `error` |

```json
{
  "status": "healthy",
  "version": "v1.2.3",
  "checks": [
    {"name": "database", "severity": "ok"},
    {"name": "prober", "severity": "ok", "message": "last poll 4s ago"},
    {"name": "hive_directory", "severity": "ok", "message": "last sync 12s ago"},
    {"name": "combine", "severity": "ok", "message": "not called yet"}
  ],
  "services": {"total": 5, "connected": 4}
}
```

| Check | `ok` | Not ok |
|-------|------|--------|
| `database` | The registry database answers a query within 2s | `error` (`"ping failed"`; the detail is logged) |
| `prober` | The last full poll of all services completed within 2 × poll interval + probe timeout (3 × poll interval when the probe timeout is 0), or the first poll is still within that window | `warning`: the poll loop is stalled |
| `hive_directory` (only with `--hive-url`) | The last sync of Hive's team directory succeeded, and is less than 24 hours old | `warning`: the sync is failing, but the last copy still counts (for the roles that routes require, only for 15 minutes). `error`: no sync has succeeded yet, or the copy is stale (24 hours), so nobody has project access through Hive |
| `hive_principals` (only with an `agent` [issuer policy](#issuer-policies-of-client-certificates)) | The last sync of Hive's principals succeeded, and is less than 15 minutes old | `warning`: the sync is failing, but the last copy still counts. `error`: no sync has succeeded yet, or the copy is stale (15 minutes), so the mutual TLS listener refuses every agent |
| `mtls_crl:<name>` (one for each [issuer policy](#issuer-policies-of-client-certificates) with a revocation list) | The last refresh of the list succeeded, and the list is current | `warning`: a source of the list is failing, but the list in use still counts. `error`: there is no list yet, or it is stale (past its `NextUpdate` or `crl_max_age`) or its signer isn't in `ca_file` any more, so every certificate of this issuer is refused |
| `combine` (only with `--combine-url`) | The most recent call to Combine succeeded, or there was none yet (`"not called yet"`) | `warning`: the most recent call failed. Not an `error`: Combine only serves launched apps, and the result stays until the next call |

Pylon syncs with Hive every 30 seconds. `/v1/health` is `503` from the start
until the first sync succeeds, which usually takes less than a second.

The same goes for `hive_principals` and `mtls_crl:<name>`, where revocation lists are
read every `crl_refresh_interval`. Both checks exist only with
`--mtls-issuer-policy-file` and the mutual TLS listener. `<name>` is the `name` of the
policy, so it is visible without authentication. The message of a list also has its
`NextUpdate`. One `error` makes all of Pylon `503`, although the public listener and
other issuers still work.

The `combine` check never calls Combine itself. It reports the last call that
Pylon made to open an app, serve a file or pass on app state, so a `warning`
stays until the next call succeeds. Combine refusing a user or a request of an
app is not a failure, but Combine refusing Pylon itself is. Calls that the
browser gave up don't count.

The messages of these checks give the age of the result and the kind of the
failure, such as `timeout`, `unreachable` or `status 403`, but no addresses. The
detail is in the log.

`version` is the running Pylon release (`dev` for builds without a release
version) and is omitted when no version is configured. `services` only counts
the probed services: a service that is down never makes Pylon itself degraded
or unhealthy. Watch it through `pylon_service_up` instead.

## Pylon metrics

`GET /metrics` serves Prometheus metrics on a separate plain-HTTP listener,
off by default. Enable it with `--metrics-addr` (environment
`PYLON_METRICS_ADDR`), for example `--metrics-addr 127.0.0.1:9464`. It has no
TLS and no authentication, so bind it to a loopback or VPN-only address. That
listener serves only `/metrics` (anything else is `404`); the public and
mutual TLS listeners do not serve it. Startup fails if the address cannot be
bound.

| Metric | Type | Meaning |
|--------|------|---------|
| `pylon_service_up{service}` | gauge | 1 when the last probe of the service connected, else 0, also while `GET /api/services` still lists it as connected. Removed services disappear. |
| `pylon_probe_duration_seconds` | histogram | Duration of each background probe (polls and `?wait=true` writes; not `POST /api/admin/services/probe`) |
| `pylon_probe_errors_total{service}` | counter | Probes that failed: unreachable, unexpected status or invalid manifest |
| `pylon_poll_last_completed_timestamp_seconds` | gauge | Unix time the last full poll completed; 0 before the first |
| `pylon_database_up` | gauge | 1 when the registry database answered a ping at scrape time, else 0 |
| `pylon_hive_directory_last_sync_timestamp_seconds` | gauge | Unix time Hive last confirmed the team directory; 0 before the first successful sync. Only with `--hive-url` |
| `pylon_hive_directory_sync_errors_total` | counter | Syncs of the Hive team directory that failed. Only with `--hive-url` |
| `pylon_hive_principal_sync_last_success_timestamp_seconds` | gauge | Unix time Hive last confirmed which agents are active; 0 before the first successful sync. This and the next two only with an `agent` issuer policy |
| `pylon_hive_principal_sync_fresh` | gauge | 1 while that copy counts (15 minutes), else 0: every agent is refused |
| `pylon_hive_principal_sync_failures_total` | counter | Syncs of Hive's principals that failed |
| `pylon_mtls_crl_last_success_timestamp_seconds{issuer}` | gauge | Unix time a source last had the current revocation list of the issuer policy; 0 before the first. This and the next three only for issuer policies with a list |
| `pylon_mtls_crl_next_update_timestamp_seconds{issuer}` | gauge | Unix time the list in use expires (`NextUpdate`); 0 without one. `crl_max_age` can make it stale sooner |
| `pylon_mtls_crl_fresh{issuer}` | gauge | 1 while the list counts, else 0: every certificate of the issuer is refused |
| `pylon_mtls_crl_failures_total{issuer}` | counter | Refreshes in which a source of the list failed, also when the other source worked |
| `pylon_route_certificate_expiry_seconds{route_id,project_id}` | gauge | Seconds until the certificate of an enabled route expires; negative once it has. Only with `--route-secret-file` |
| `pylon_build_info{version}` | gauge | Always 1, labelled with the running release |

`service` is the advertised service name, or the service record ID when the
service has none yet; a name shared by several records gets `#<id>` appended
for all but the first. `issuer` is the `name` of the issuer policy, or `issuers[<index>]`
without one; a repeated name gets `#2`, `#3` and so on. The standard `go_*` and `process_*` metrics are also
exported.

## Runtime store

Services, settings, the fort theme, policy and everything else that Pylon keeps
are stored in one database:

- SQLite, by default: `--db-path` / `--db` (`PYLON_DB_PATH`), default
  `<XDG_STATE_HOME>/pylon/pylon.db`. Pylon creates the file and its directory.
  Keep that path on persistent storage.
- PostgreSQL, with `--database-url` (`PYLON_DATABASE_URL`), a `postgres://` or
  `postgresql://` URL of an existing database. Pylon creates and migrates the
  tables at each start, and never logs the password.

Both give the same answers and status codes. Pylon refuses to start with both,
with an invalid URL, with an unreachable database, or with `--database-url` and
`--local-auth`, whose single-host installs use SQLite only.

The first start against a new database seeds it from the startup
configuration: the `services` list, `--poll-interval`, `--probe-timeout`, and an
`operator` grant for `group:agent-operations`. Later starts ignore those values,
so deleting every service does not bring the seeded ones back.

### Runtime settings

`GET /api/admin/settings` answers `Settings` and `PATCH` takes
`PatchSettingsRequest` (`workfort.pylon.v1`, `settings.proto`), as does
`pylon settings get` and `pylon settings set <key> <value>`. A change applies
without a restart.

| Setting | Deprecated flag that imports it once |
|---------|--------------------------------------|
| `fort_name` | `--fort-name` |
| `poll_interval`, `probe_timeout` | none: the flags only seed an empty database |
| `route_private_addresses` | `--route-private-addrs` |
| `app_domain` | `--app-origin-domain`, `--games-domain` |
| `public_url` | none |

At a start, the value of a deprecated flag is copied into the database only if
that setting was never set there. After that the flag is ignored. Pylon logs one
warning for each such setting that is still given at startup.

When `route_private_addresses` or `app_domain` changes, the stored routes are
checked again. A route that no longer fits, such as one on an address that isn't
approved any more, stops serving and becomes `failed` with the reason.

`public_url` is where people and clients reach Pylon: an absolute `https` URL
without path (not even `/`), query, fragment or credentials, such as
`https://fort.example`; a port is allowed. Clients send users' tokens there, so
Pylon protects its host on every port like that of a service (see
[Roles](#roles)), and `app_domain` can't be on the same site.

While `public_url` is empty, Pylon doesn't know its own address, so it logs a
warning at every start and:

- `app_domain` can't be set (`400`), and its deprecated flag isn't imported.
- Only operators can add or enable a route, or change its listener or
  upstream (`403`). Others can still rename, disable and delete routes.
- No [ceremony origin](#ceremony-origins) can be registered (`409`).
- Stored routes and a stored `app_domain` keep working.

`public_url` can't be removed while `app_domain` is set (`400`) or a ceremony origin is
registered (`409`). It can't be set or
changed while enabled routes are on its address (`409`, with their IDs): disable or
delete them first. A `--local-auth` install doesn't need `public_url`, and none of the
limits for an empty one apply there.

### Update notices

`GET` and `PATCH /api/admin/update-notices` (`workfort.pylon.v1`,
`update_notices.proto`) are for operators. The notices are off until an operator
sets `update_notices_enabled`. They are independent of usage telemetry: neither
switch needs or changes the other.

Without `--release-feed-url`, both routes answer `404`, and at its start Pylon turns
the notices off and forgets what the last check found. The notices are on only for the
URL that was configured when an operator turned them on: if Pylon starts with another
one, it does the same, and an operator has to turn them on again. That is also so if
the old URL comes back, and once after the upgrade from v0.54.0 or older, which didn't
store the URL. A feed that can't be reached changes nothing. See also
[Destination](#destination).

| Field | Meaning |
|-------|---------|
| `update_notices_enabled` | Missing: off. `PATCH` takes only this and, optionally, to turn the notices on, `expected_destination_revision`; `{}` changes nothing |
| `destination_origin`, `destination_revision` | The feed that is configured; see [Destination](#destination) |
| `last_checked_at` | When the last check completed. Missing: never by this version of Pylon |
| `latest_available_version` | Newest published version, whether or not it is newer than this one |
| `security_advisory_url` | `https` URL of an advisory that affects this version of Pylon. Missing: the last check found none. Always missing in development builds, whose version can't be compared |

While the notices are on, Pylon reads the feed at `--release-feed-url`
(`PYLON_RELEASE_FEED_URL`) at once and then every 24 hours. It tries a failed check
again after 1 minute, and then after twice as long each time, up to 6 hours. A failed
check changes no field. Turning the notices off cancels a running check, and keeps
what the last one found. While they are off, Pylon sends nothing, not even a DNS
lookup. The flag is empty by default, and then Pylon never checks.

A check is a plain `GET` that says nothing about the fort or its version; Pylon
compares versions itself. Pylon follows up to 5 redirects, but only within
`destination_origin`: a redirect to another scheme, host or port, or with credentials,
is a failed check. The feed must be at most 1 MiB:

```json
{
  "latest_version": "v1.2.3",
  "advisories": [
    {"url": "https://example.com/advisories/1", "introduced_in": "v1.1.0", "fixed_in": "v1.2.1"}
  ]
}
```

`latest_version` is required: 1 to 64 ASCII letters, digits, `.` and `-`. Advisories
are most important first, and Pylon shows the first that affects its version. Without
`introduced_in`, an advisory affects every version before `fixed_in`; without
`fixed_in`, every later one. Pylon skips an advisory whose `url` isn't `https` or whose
versions aren't semantic versions, and ignores unknown keys.

### Destination

Update notices and usage telemetry are each turned on for one destination, which the
flags `--release-feed-url` and `--telemetry-url` configure. Both settings show it:

| Field | Meaning |
|-------|---------|
| `destination_origin` | `https://host` or `https://host:port`, with a lowercase host and without the default port 443. Never the path, query string or credentials of the URL |
| `destination_revision` | Opaque and random. Stands for the whole URL and for the time it was configured |

Pylon compares the whole URL at its start, also the path and query string. With the
same one, it keeps the revision and the opt-in, also if the destination can't be
reached. With another one, or without one, it turns the feature off, and the next URL
gets a new revision. That is also so if an earlier URL comes back. The two features
have separate revisions.

To turn a feature on, `PATCH` may repeat the revision that the operator saw, as
`expected_destination_revision`. Pylon then turns it on only if that is still the
current one. Without it, Pylon turns the feature on for whichever URL is configured:

| `PATCH` | Answer |
|---------|--------|
| Turns on (also if it is on already), with the current revision | `200` |
| Turns on (also if it is on already), without a revision | `200` |
| Turns on, with an empty revision | `400` |
| Turns on, with another revision | `409`: the destination changed since the settings were loaded |
| Turns off, or `{}`, without a revision | `200`, also from a page that is out of date |
| Turns off or changes nothing, with a revision, even an empty one | `400` |

`400` and `409` change nothing and send nothing. A request that is invalid and also has
an old revision gets `400`. After a `409`, load the settings again, show the new origin,
and wait for the operator to confirm it; never retry by itself.

### Usage telemetry

`GET` and `PATCH /api/admin/telemetry` (`workfort.pylon.v1`, `telemetry.proto`) are for
operators. Telemetry is off until an operator turns it on, and independent of the
update notices.

Without `--telemetry-url`, both routes answer `404`, and at its start Pylon deletes the
install ID, the consent and what was last sent. The consent is only for the URL that was
configured when an operator gave it: if Pylon starts with another one, it does the same,
and sends nothing until an operator agrees again. That is also so if the old URL comes
back, and once after the upgrade from v0.54.0, which didn't store the URL. A receiver
that can't be reached changes nothing. The settings show the receiver's
`destination_origin` and `destination_revision`, which are never in a report; see
[Destination](#destination).

| `PATCH` body | Effect |
|--------------|--------|
| `{"enabled": true, "consent_version": N}` while off, optionally with `"expected_destination_revision": "..."` | Turns telemetry on with a new `install_id`. `N` must be `available_consent_version` |
| the same while on | Nothing if `N` is the stored version. If it is a newer `available_consent_version`: keeps `install_id`, sets a new `consented_at` and discards a report that waits for another try |
| `{"enabled": false}` | Turns telemetry off, and deletes the install ID, the consent and what was last sent |
| `{}` | Nothing |

Anything else is refused with `400` and changes nothing: `enabled: true` with a missing,
zero or other `consent_version`, and a `consent_version` without `enabled: true`. The
optional revision is refused with `400` or `409` as in [Destination](#destination).

While telemetry is off, Pylon asks no other service, sends nothing, not even a DNS
lookup, and `preview` is a made-up example (`preview_is_example`). While it is on,
`preview` is the report as it would be sent now, so `GET` and `PATCH` ask Hive, Sharkfin
and Flow, for up to 5 seconds. Turning it off returns after all of that has ended.

The report has only ranges, versions, the names of connected WorkFort services and the
random `install_id`. Pylon leaves out what it can't get, for example because a service
isn't configured, refuses or fails; it never writes zero instead. It needs these flags:

| Flag | For |
|------|-----|
| `--telemetry-url` | `https` URL that gets the report. Empty by default, and then Pylon never sends one and the routes answer `404` |
| `--hive-url` with its certificates | `configured_agents` |
| `--sharkfin-url`, `--sharkfin-cert`, `--sharkfin-key`, `--sharkfin-ca-cert` | `chat_people_sending`, `chat_agents_sending` |
| `--flow-url`, `--flow-cert`, `--flow-key`, `--flow-ca-cert` | `flow_items_created`, `flow_items_worked_on`, `flow_step_changes` |
| `--release-bundle-version` | `bundle_version`. Only the official release bundle sets it |

Pylon's identity needs `usage:read` for the whole fort in Hive, Sharkfin and Flow.

The first report goes out a week after `consented_at`, and then one every week, with a
`POST` of the same JSON as `preview`. A `2xx` answer means received; redirects aren't
followed. Pylon tries a failed one again after 1 minute, and then after twice as long
each time, up to 6 hours. It never sends a second report in the same ISO week, also
after a restart.

## Listeners and authentication

| Listener | Enabled by | Authentication |
|----------|------------|----------------|
| Public HTTP (`--bind`, `--port`) | always | OIDC bearer JWT, except `/v1/health`, `/api/discovery` and, with `--local-auth`, the [sign-in endpoints](local-auth.md) |
| Mutual TLS | `--mtls-addr`, or `--mtls-port` on `--bind` | Client certificate chaining to `--mtls-ca-cert` (alias `--mtls-client-ca`), except `/v1/health`; or [issuer policies](#issuer-policies-of-client-certificates), without exception |
| Metrics (plain HTTP) | `--metrics-addr` / `PYLON_METRICS_ADDR` (empty disables) | None; serves only `GET /metrics` |

The mutual TLS listener also needs `--mtls-cert` and `--mtls-key`; renewed
files are picked up without a restart. It requires TLS 1.2 or later and a
client certificate on every connection, including health checks. With
`--mtls-san-suffix .agents.example.com`, the caller is the single DNS label
before that suffix (`ci.agents.example.com` is `ci`); without it, the
certificate common name. A certificate with no usable identity gets `401`
(without `WWW-Authenticate`).

### Issuer policies of client certificates

`--mtls-issuer-policy-file` (`PYLON_MTLS_ISSUER_POLICY_FILE`) replaces `--mtls-ca-cert`
and `--mtls-san-suffix`. Its format is in the `pylon-daemon` skill. Each policy
binds one issuing CA to a SAN suffix, to a class of callers (`agent`, `service` or
`operator`) and to the CA's revocation list. A certificate must match exactly one.

Pylon checks at the handshake, and all of it again for every request, `/v1/health`
included, before any handler or role. So a refusal also reaches open HTTP/1.1 and
HTTP/2 connections, and `--bootstrap-admin` and grants can't undo it.

| Caller | New connection | Request on an open connection |
|--------|----------------|-------------------------------|
| Certificate that matches no policy or several: another issuer, also under the same root, no `clientAuth` usage, a wildcard or no usable name | handshake fails | `401` |
| Revoked certificate, by issuer and serial number. A renewed one with another serial number passes | handshake fails | `401` |
| Any certificate of an issuer whose configured revocation list is missing, invalid or stale | handshake fails | `401` |
| `agent` that isn't explicitly active in Hive (disabled, without a state or not listed), or whose state Hive hasn't confirmed for 15 minutes; all its certificates | `403` | `403` |
| `service` or `operator` that isn't in the `allowed_identities` of its policy | `403` | `403` |

The bodies are `{"error": "..."}`, and the `401` has no `WWW-Authenticate`.

With any `class: agent` policy, the `--hive-cert` identity must have Hive's global
`directory:read` capability (`team: "*"`). Without it, Hive (v0.134.0 and later) answers
`GET /v1/directory/principals` with `200` and an empty list. Pylon then refuses every
agent certificate with `403`, even though the sync itself succeeds and the
`hive_principals` health check stays `ok`.

A list is stale after its `NextUpdate`, or once it was issued longer ago than
`crl_max_age`. A new list counts after at most `crl_refresh_interval` (1 minute by
default) and 10 seconds for the download, and a change in Hive after at most 40
seconds. A request in progress may take up to 30 seconds more. If the source can't
be reached, the last copy counts until it is stale.

Pylon reads a changed `ca_file` again without a restart, at the next handshake or
request. While the CA moves to a new intermediate certificate, the file holds the old
and the new one (at most 4), and certificates that either signed pass. Once the old
one is removed, its certificates get the refusals above, also on open connections. If
the new file is invalid or can't be read, the last valid certificates stay in use and
the log has a warning. A revocation list counts only while its signer is in `ca_file`.

`service` and `operator` callers don't depend on Hive, and each issuer only on its
own list. An `operator` identity from its own CA therefore still works while Hive
doesn't answer.

### Endpoint sources

`--endpoint-sources` (`PYLON_ENDPOINT_SOURCES`, config key `endpoint-sources`) lets
certificates write endpoints without a role. It takes comma-separated `<name>=<source>`
pairs, such as `service-starport=starport`, where the name is the identity above. On
the mutual TLS listener, that caller may create, read, change and delete the
`/v1/endpoints` entries of its own source, and nothing else by this option:

- Creating an entry of another source, also `nexus` or `operator`, gets `403`. So does
  changing one that the caller can see through a project; others are `404`.
- `POST /v1/webhooks/nexus` gets `403`, unless the source is `nexus`.
- Routes, settings and policy still need their project or role.

The source `operator` is refused: only the `operator` role gives it. Pylon doesn't
start with that, a malformed pair, or a name that is listed twice or is also in
`--nexus-identities`, whose names have the source `nexus`.

## Roles

| Role | Allows | Held by |
|------|--------|---------|
| any authenticated caller | `GET /api/services`, `GET /api/theme`, `GET /api/fort-icon`, `GET /api/catalog-sources`, `GET /api/shared-ui/*` | everyone who passes authentication |
| `fort_icon` | plus `PUT` and `DELETE /api/fort-icon`, and nothing else: all of `/api/admin/*` answers `403`, also the older `/api/admin/endpoints`, where other project members reach the endpoints of their projects. `/v1/endpoints` isn't affected | `fort_icon` grants |
| `certificate_renewal` | plus `GET` and `PUT /api/admin/certificate-renewal`, and nothing else: its `DELETE`, the rest of `/api/admin/*` (also `/api/admin/endpoints`, as for `fort_icon`) and changing the fort icon answer `403`. `/v1/endpoints` isn't affected | `certificate_renewal` grants |
| `maintenance_notice` | plus `PUT /api/admin/maintenance-notices/{id}`, with a payload signed by a trusted key. Who has this role and no other is a dedicated sender and gets `403` for everything else that needs authentication, also for reading; see [Maintenance notices](#maintenance-notices) | `maintenance_notice` grants, and the certificates in `--maintenance-notice-senders`, which have exactly this role whatever grants and groups say |
| `operator` | plus all of `/api/admin/*` and `/v1/*` for every project, except for changing who has `super_admin`: `open` routes, routes on the addresses of services, the sign-in provider and Pylon itself, host names and certificates, and `/api/admin/policy/*` for `operator`, `fort_icon`, `certificate_renewal` and `maintenance_notice` grants and for groups without `super_admin` | `operator` grants |
| `super_admin` | plus granting and revoking `super_admin`, also through the members of a group that has it. Nothing else needs this role | `super_admin` grants, and the user of a `--local-auth` install |

A principal is a `user` (OIDC username, or `sub:<subject>`), an `mtls`
certificate name, or a `group`. `user` and `mtls` never match each other.
Groups come from the OIDC `groups` claim and from memberships stored in Pylon;
certificate callers have only the latter, so an operator must add an agent
to `agent-operations` before it can manage services.

Clients send users' tokens to the addresses of services, so only operators
decide where they lead. Anyone else gets `403` for changing a service, and for adding, enabling or redirecting a route on the
address of a service, the sign-in provider or Pylon itself (`public_url`)
(*Routes on the addresses of services* in the `pylon-daemon` skill).

An operator gets `403` for creating or deleting a `super_admin` grant, and for adding
or removing a member of a group that has one. The same goes for a group that is in
`bootstrap_admins`.

`--bootstrap-admin` takes a comma-separated list of `<username>` (or
`user:<username>`), `sub:<id>`, `mtls:<name>` or `group:<name>`. It is a one-time
bootstrap: the first start imports every entry as a `super_admin` grant, and from
then on super admins are managed only through `/api/admin/policy/*`. Later starts
ignore the option, also when it changed, and log a deprecation warning, so remove
it after the first start. A database from a version where these entries were
permanent gets them as grants on its first start after the upgrade: keep the
option for that start. A database without any `super_admin` grant that never had
an import can still be bootstrapped later.

Except on a `--local-auth` install, whose user is always super admin, deleting a
`super_admin` grant, or a member of a group that has one, is refused with `409`
unless an effective super admin remains: a `user` or `mtls` grant, or a grant to
a group with at least one member stored in Pylon. Pylon cannot see who holds a
group through the OIDC `groups` claim, so such a group does not count.

`bootstrap_admins` in the grant listing holds only super admins without a grant:
the user of a `--local-auth` install. It is empty otherwise.

## Ceremony origins

A ceremony origin is an isolated `https` origin on which people use a hardware key.
Every authenticated caller of `GET /api/services`, on both listeners, gets the current
ones as `ceremony_origins`, read from the database at each request. Pylon ignores
what services say about them in their health answers, and `GET /api/discovery`
doesn't have them.

Only operators read and write `/api/admin/ceremony-origins`. The
bodies are those of `workfort.pylon.v1` `ceremony_origin.proto`. Errors, except
`401`, are `CeremonyOriginError`:

| Status | `code` | Meaning |
|--------|--------|---------|
| 400 | `invalid_ceremony_origin` | Malformed JSON, an unknown key, or a bad `id`, `origin` or `rp_id` (then `field` names it). The message never repeats the request |
| 403 | `forbidden` | Not an operator |
| 404 | `not_found` | No ceremony origin with this ID |
| 409 | `ceremony_origin_exists` | The ID is taken |
| 409 | `origin_conflict` | Something else uses the host, on any port |
| 409 | `public_url_required` | `public_url` is empty, so Pylon can't keep the origin away from the app shell. With `--local-auth` it knows the app shell's address without it |
| 409 | `stale_revision` | `expected_revision` of a `PUT` or `DELETE` is missing, zero or not the current one, or the `DELETE` has no body. Nothing changes |

The other way round, a change of `public_url`, `app_domain` or a service that would
take the host of a ceremony origin gets `409` with `{"error": "..."}`, and an HTTP or
HTTPS route `409` with the `RouteError` code `listener_conflict`.

## Maintenance notices

A maintenance notice tells everyone who is signed in about planned work on the fort.
The bodies are those of `workfort.pylon.v1` `maintenance_notices.proto`.

| Route | Answers |
|-------|---------|
| `PUT /api/admin/maintenance-notices/{id}` | Publishes or revokes. 200 what is stored now, also when the same payload is sent again; 400 for an invalid payload; 403 without the role `maintenance_notice` (or a higher one), or if the key, the signature or the fort isn't trusted; 404 without `--maintenance-notice-keys`; 409 for a revision below the highest one that Pylon accepted for this issuer and ID, or for another payload with the same revision; 429 if 10 notices are active already; 503 without `--maintenance-notice-fort-id` |
| `GET /api/maintenance-notices` | 200 `{"notices": [...]}`, with `Cache-Control: private, no-cache`: every notice that is neither expired, revoked nor dismissed by the caller, also before its `starts_at` |
| `POST /api/maintenance-notices/{id}/dismiss` | 204; hides this revision from the caller alone, who is the subject of the token at its OIDC issuer, or the name in the client certificate. 404 if no active notice has this `issuer`, ID and `revision` |

There is no `DELETE`: a signed revocation with a higher revision removes a notice. Anything
but 200 on the `PUT` changes nothing. Pylon keeps the highest revision for good, also after
the notice expired and after a change of keys, so an old signed payload can't come back.

`GET /api/services` has the same notices as `maintenance_notices`; `GET /api/discovery`
never has them.

A caller whose only role is `maintenance_notice` can use only the `PUT`. Every other route
on both listeners answers `403`, also those that any authenticated caller may read, except
for the routes that need no authentication.

## Management API

Errors are `{"error": "..."}`. The other bodies are `workfort.pylon.v1` types
(`service_admin.proto`, `settings.proto`, `update_notices.proto`, `telemetry.proto`,
`policy_admin.proto`, `endpoint_admin.proto`, `catalog_source.proto`) or, for the certificate renewal descriptor, a `workfort.common.v1` type (`certificate_renewal_descriptor.proto`), except the theme, which Pylon stores as it is. An answer
leaves out empty fields: a missing string is `""`, a missing boolean `false`, a
missing number `0` and a missing list `[]`. Only the probe result writes them. A
request with a key that Pylon doesn't know is refused with `400`.

| Route | Success |
|-------|---------|
| `GET /api/admin/services` | 200 `{"services": [...]}` |
| `POST /api/admin/services` | 201 record (optional `?wait=true`) |
| `POST /api/admin/services/probe` | 200 probe result (see below) |
| `GET /api/admin/services/{id}` | 200 record |
| `PUT /api/admin/services/{id}` | 200 record (replaces all fields; optional `?wait=true`) |
| `DELETE /api/admin/services/{id}` | 204 |
| `GET /api/admin/settings` | 200 `Settings` |
| `PATCH /api/admin/settings` | 200 `Settings`; 400 and 409 change nothing |
| `GET /api/admin/update-notices`, `PATCH /api/admin/update-notices` | 200 `{"settings": {...}}`; 400 for an invalid request and 409 for an old `expected_destination_revision`, which change nothing; 404 without `--release-feed-url`; see [Update notices](#update-notices) |
| `GET /api/admin/telemetry`, `PATCH /api/admin/telemetry` | 200 `{"settings": {...}}`; 400 for an invalid request and 409 for an old `expected_destination_revision`, which change nothing; 404 without `--telemetry-url`; see [Usage telemetry](#usage-telemetry) |
| `GET /api/admin/theme` | 200 stored theme object, or 204 when none is set |
| `PUT /api/admin/theme` | 200 stored theme object |
| `DELETE /api/admin/theme` | 204 (also when none is set) |
| `GET /api/fort-icon`, `PUT /api/fort-icon`, `DELETE /api/fort-icon` | see [Fort icon](#fort-icon) |
| `GET /api/admin/ceremony-origins`, `GET /api/admin/ceremony-origins/{id}` | 200; see [Ceremony origins](#ceremony-origins) |
| `POST /api/admin/ceremony-origins` | 201 |
| `PUT /api/admin/ceremony-origins/{id}`, `DELETE /api/admin/ceremony-origins/{id}` | 200 |
| `GET /api/catalog-sources` | 200 `{"catalog_sources": [...]}`; any authenticated caller, on both listeners |
| `GET /api/admin/catalog-sources` | 200, the same list |
| `POST /api/admin/catalog-sources` | 201 source (`name`, `url`); 409 if another source has the `url` |
| `GET /api/admin/catalog-sources/{id}` | 200 source |
| `PATCH /api/admin/catalog-sources/{id}` | 200 source after the change; an absent field is unchanged; 400 and 409 change nothing |
| `DELETE /api/admin/catalog-sources/{id}` | 204 |
| `GET /api/admin/certificate-renewal` | 200 `CertificateRenewalDescriptor`; 404 when none is set. The role `certificate_renewal` is enough |
| `PUT /api/admin/certificate-renewal` | 200 `CertificateRenewalDescriptor` as stored (replaces all of it); 400 changes nothing. The role `certificate_renewal` is enough |
| `DELETE /api/admin/certificate-renewal` | 204; 404 when none is set. Needs `operator` |
| `PUT /api/admin/maintenance-notices/{id}` | 200; see [Maintenance notices](#maintenance-notices) |
| `GET /api/admin/policy/grants` | 200 `{"grants": [...], "bootstrap_admins": [...]}` |
| `POST /api/admin/policy/grants` | 201 grant (`principal_type`, `principal`, `role`: `operator`, `super_admin`, `fort_icon`, `certificate_renewal` or `maintenance_notice`); 403 for an operator if `role` is `super_admin` |
| `DELETE /api/admin/policy/grants/{id}` | 204; 403 for an operator if its role is `super_admin` |
| `GET /api/admin/policy/groups` | 200 `{"members": [...]}` |
| `POST /api/admin/policy/groups/{group}/members` | 201 member (`principal_type`, `principal`); 403 for an operator if the group has `super_admin` |
| `DELETE /api/admin/policy/groups/{group}/members/{principal}` | 204 (optional `?principal_type=`); 403 for an operator if the group has `super_admin` |

A service record takes `name`, `url`, `probe_url`, `health_path`, `label`,
`route`, `display` and `commands_path`. Only `url` is required; `url` and
`probe_url` must be absolute http(s) URLs without credentials, and a non-empty
`commands_path` must pass the safe relative-path rules above (otherwise `400`).
With `--local-app-port`, a `url` or `probe_url` on `localhost` or a host under it
is also `400` and nothing is written, because apps have their addresses there and
the next start would fail: use `127.0.0.1`.
Changes apply without a restart.

By default `POST /api/admin/services` and `PUT /api/admin/services/{id}` answer
as soon as the record is written and the service is probed by the next
background poll. With `?wait=true` (any value accepted by Go's
`strconv.ParseBool`; anything else is `400` and nothing is written), Pylon
probes the written service once before answering, so it is already listed by
`GET /api/services`. The response is the same record. A service that cannot be
reached is still created or updated and is listed with `connected: false` and
its fallback `name`/`label`/`route`/`display`.

`POST /api/admin/services/probe` is a stateless pre-flight check: it probes a
prospective service once, exactly as the poller would, and writes nothing. The
body takes `url`, `probe_url` and `health_path` (at least one of `url` or
`probe_url`; both validated like a service record):

```json
{"url": "https://app.example.com", "probe_url": "", "health_path": ""}
```

It answers `200` whatever the probe outcome:

```json
{
  "probe_url": "https://app.example.com/ui/health",
  "connected": true,
  "ui": true,
  "status_code": 200,
  "manifest": {"name": "app", "label": "App", "route": "/app", "display": "nav", "...": "..."},
  "error": "unexpected HTTP status 404 (expected 200 or 267)"
}
```

`probe_url` is the URL actually requested. `status_code` is omitted when no
HTTP response was received. `manifest` is present only when one was decoded:
a valid `/ui/health` manifest on `200`/`267`, or a manifest with a `name` from a
custom `health_path`. `error` is omitted on a healthy probe and otherwise
describes the transport error, unexpected status or invalid manifest. A
manifest without WebSocket paths has `"ws_paths": []`.

`PUT /api/admin/theme` takes a single JSON object of at most 16 KiB and stores
it as compact JSON without checking its fields. The theme is set only through
this API; no startup flag or seed sets it.

| Status | Meaning |
|--------|---------|
| 400 | Invalid body, unknown field, URL, duration, principal or role; `app_domain` without `public_url`; a theme that is not a single JSON object |
| 401 | Unauthenticated |
| 403 | Authenticated without the required role |
| 404 | No such record |
| 409 | Duplicate service `url` or `name`, duplicate grant or membership, last effective super admin, or a `public_url` with enabled routes on its address |
| 413 | Theme larger than 16 KiB |
