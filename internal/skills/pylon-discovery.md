---
name: pylon-discovery
description: Find a fort's services through Pylon: GET /api/discovery (public sign-in config) and GET /api/services (authenticated service listing with ServiceEntry fields, commands_path, notification_sounds, entity_prefixes and icon, the ceremony_origins for hardware keys, certificate_renewal for renewing the CA certificates, fort_icon for the fort's custom icon, maintenance_notices for announced maintenance, and the oidc_audience and oidc_jwks_url for checking tokens).
---

# Pylon Service Discovery

Pylon is a fort's service registry. It probes every registered service's health endpoint on a fixed interval and
serves the cached result. Clients (Scope, CLIs, agents) ask Pylon where services are instead of hard-coding URLs.

Pylon listens on `127.0.0.1:18000` by default (`--bind`, `--port`). Every response is JSON.

## 1. `GET /api/discovery` (public)

No authentication. Sent with `Access-Control-Allow-Origin: *` and `Cache-Control: no-store`. Tells a client how to
sign in before it has a token:

```json
{
  "fort": "My Fort",
  "oidc": {
    "issuer_url": "https://idp.example.com/realms/fort",
    "client_id": "workfort-app",
    "scopes": ["openid", "profile", "email", "groups"]
  }
}
```

| Field | Meaning |
|---|---|
| `fort` | Display name of the fort (live `fort_name` setting); omitted when empty. |
| `oidc.issuer_url` | OIDC issuer (`--oidc-issuer`, or Pylon itself with `--local-auth`). |
| `oidc.client_id` | Public client ID (`--oidc-client-id`; `workfort-app` with `--local-auth`). Empty: the fort offers no OIDC sign-in. |
| `oidc.scopes` | Scopes to request (`--oidc-scopes`; `openid`, `profile`, `offline_access` with `--local-auth`). `[]` without a client ID. |

A daemon with `--oidc-audiences` but no `--oidc-client-id` only validates tokens. `oidc` is still there, but offers no
sign-in; get a token from the issuer in another way:

```json
{"oidc": {"issuer_url": "https://passport.example.com", "client_id": "", "scopes": []}}
```

The audience and the JWKS URL are never here. Authenticated callers get them from `GET /api/services` (`oidc_audience`,
`oidc_jwks_url`).

On the mTLS listener this route also needs a client certificate (only `/v1/health` is exempt there).

## 2. `GET /api/services` (any authenticated caller)

Send `Authorization: Bearer <JWT>` on the main listener, or a client certificate on the mTLS listener. Any valid
caller may read the listing; no role is needed. Only a caller whose single role is `maintenance_notice` gets `403`: it may
send maintenance notices and nothing else. Services hosted for a project are listed only for callers who can access
that project, and for operators. Without a token the answer is `401` with
`{"error":"authentication required","discovery_url":"/api/discovery"}` and `WWW-Authenticate: Bearer`; a bad token
gets `401 {"error":"invalid token"}`.

```sh
curl -fsS -H "Authorization: Bearer $TOKEN" http://127.0.0.1:18000/api/services | jq '.services[] | {name, base_url, connected}'
```

The body is `{"services": [ServiceEntry, ...], "ceremony_origins": [CeremonyOrigin, ...], "certificate_renewal": CertificateRenewalDescriptor, "fort_icon": FortIconInfo, "maintenance_notices": [MaintenanceNotice, ...], "preview_origin_pattern": "https://*.apps.example", "oidc_audience": "https://fort.example.com", "oidc_jwks_url": "https://idp.example.com/jwks"}`. The services are in
registration order, served from cache (no probe per request). `preview_origin_pattern` is the CSP `frame-src` source for the
origins of Live Design previews, from Pylon's own settings; it is omitted when there are none, and `GET /api/discovery`
doesn't have it.

`oidc_audience` and `oidc_jwks_url` are what a service on this fort needs, with `oidc.issuer_url` from
`GET /api/discovery`, to check the fort's tokens. Every authenticated caller gets them, on both listeners:

| Field | Type | Meaning |
|---|---|---|
| `oidc_audience` | string? | The primary JWT audience: the first entry of `--oidc-audiences`, else `--oidc-client-id`. With `--local-auth`, the audience chosen by `local-init`. |
| `oidc_jwks_url` | string? | `http(s)://` URL of the keys: `--oidc-jwks-url`, else the `jwks_uri` Pylon last fetched the issuer's keys from. With `--local-auth`, `<issuer>/.well-known/jwks.json`. |

- `oidc_jwks_url` is omitted when the URL has a user name or password in it, and while Pylon hasn't reached the issuer
  since it started and runs on the keys it stored earlier. Handle its absence.
- With `--local-auth` the issuer is a loopback address, so containers usually can't fetch keys from `oidc_jwks_url`; they need
  Pylon's address on the container network (`pylon skills show pylon-local`).
- Both come from Pylon's own configuration and token validator, never from a service's health answer. Pylon makes no
  request to the issuer to answer, and `GET /api/discovery` doesn't have them.

### ServiceEntry

| Field | Type | Meaning |
|---|---|---|
| `name` | string | Service name from its manifest, else the registered fallback name. For a hosted service, the ID of the Pylon route that serves it (`rte_...`). |
| `label` | string | Display label; manifest, else registered label, else registered name. For a hosted service: the label or name in its manifest, else the display name of the route, else the name of the endpoint. |
| `route` | string | Scope route; manifest, else registered route, else `/<name>`. For a hosted service always `/<route ID>`. |
| `base_url` | string | The **advertised** URL clients should call (the registered `url`, never the internal probe URL). For a hosted service, the URL of a Pylon route to it: scheme, host, port unless it is the default, and path prefix unless it is `/`. |
| `ui` | bool | `true` when `/ui/health` answered `200` (service ships a UI); `false` for `267` or custom health paths. |
| `connected` | bool | Pylon's probes reach the service and get an accepted answer. Turns `false` only after 3 failed probes in a row; see the notes. |
| `setup_mode` | bool | Service reports it still needs first-time setup. |
| `admin_only` | bool | Only admins should see the service in navigation. |
| `display` | string | Navigation placement, default `nav`. |
| `ws_paths` | string[] | WebSocket paths the service exposes. |
| `notification_path` | string? | Optional notification stream path; omitted when unset. |
| `version` | string? | Service version from its manifest. |
| `ui_hash` | string? | Hash of the UI bundle, for cache busting. |
| `commands_path` | string? | Same-service path of the service's command catalog (e.g. `/api/commands`). Resolve it against `base_url`. |
| `notification_sounds` | map? | Up to 8 `key -> /ui/...` paths of notification sounds, relative to `base_url`. |
| `entity_prefixes` | string[]? | Up to 32 prefixes of the entity IDs the service resolves (e.g. `wi_`). Never present for a hosted service. |
| `icon` | string? | Symbolic key of the service's icon (e.g. `git-branch`), never markup or a URL. Show a generic icon when it is absent or unknown. |
| `project_id` | string? | Hive project of a hosted service; omitted for a fort-wide one. |
| `route_id` | string? | ID of the route that opens a hosted service in its own browser tab. Only present when the caller can launch it now; never for a fort-wide service. |

Notes:

- A hosted service is listed only while an active route serves its endpoint; with several, `name`, `route` and `base_url`
  describe the oldest `ticket` route, else the oldest of the others. It never shows the endpoint's own address. The route checks access: an `authenticated` one needs the user's
  bearer token. Pylon passes the path prefix on to the service.
- To open a hosted service, send its `route_id` as `{"route_id":"rte_..."}` to `POST /api/apps/launch` and open the
  `launch_url` from the answer in a new tab. Launch again each time: the link works once, within 60 seconds.
- `route_id` is set by Pylon, never by the service, and depends on who asks. It is there only for a signed-in person in
  the project's team, and only while a `ticket` route to the service is active. Operators see the hosted services of
  every project, but get a `route_id` only for those of their own teams. Agents with a certificate and OIDC clients
  signed in as themselves never get one. Without a `route_id` the caller can't open the service this way; don't use
  `name` instead.
- `name` and `route` of a hosted service stay the same while the same route serves it, whatever its manifest says. Two
  projects can both host a `dashboard`: tell them apart by `name`, and show `label`. One with the `name` or `route` of a
  fort-wide service is left out.
- A connected service keeps `connected: true` and its `ui` value through 1 or 2 failed probes in a row (timeout, refused
  connection, bad status on a custom health path). The third turns both `false`: 20-30s at the default `poll_interval`.
  So a call to a service listed as connected can still fail; handle that error. One successful probe resets the count
  and lists the service as connected again.
- There is no such grace when the server's TLS certificate fails verification (wrong host name, unknown CA, expired):
  `connected` and `ui` turn `false` on the first failure. Nor for a service that never connected, or after its `url`,
  `probe_url`, `health_path` or `name` changed or it was removed or disabled: it starts over with no cached state.
- The metrics `pylon_service_up` and `pylon_probe_errors_total` and the `services.connected` count in `/v1/health` have
  no grace: they show the first failed probe, so they can disagree with `connected` here.
- When a service goes down, Pylon keeps serving the **last good manifest** fields with `connected: false`, so names
  and routes stay stable.
- `commands_path` comes from the manifest, else from the registered fallback; any value failing validation is dropped
  (it must start with `/`, not `//`, at most 256 bytes, no query, fragment, backslash, whitespace, control characters,
  `.`/`..`/empty segments or percent-encoded `.`, `/`, `\`).
- `notification_sounds` keys are 1-32 characters of `[a-z0-9_-]`; values must start with `/ui/`, follow the
  `commands_path` path rules and not end in `/`. Invalid entries are dropped one by one; more than 8 entries drops the
  whole map. Pylon forwards paths only and never fetches audio.
- `entity_prefixes` match `^[a-z][a-z0-9]{0,30}_$`, without duplicates; invalid ones are dropped, and more than 32 distinct
  ones drops the whole list. `icon` matches `^[a-z][a-z0-9-]{0,31}$`, else it is dropped.
- To find the service for an entity ID, use `entity_prefixes`. Two services may claim the same prefix, and Pylon lists
  both: skip the lookup then, also when one of them is not connected.
- Fields are omitted, never `null`, when empty (`omitempty`), except `ws_paths` which may be `null`.

### CeremonyOrigin

The isolated origins on which people use a hardware key, by ID, for every caller. `ceremony_origins` is omitted when there
are none. Pylon reads them from its database at every request, never from a service's health answer, and
`GET /api/discovery` doesn't have them. Operators register them (`pylon skills show pylon-admin`, section 6).

| Field | Type | Meaning |
|---|---|---|
| `id` | string | Stable ID. |
| `origin` | string | `https://<host>[:<port>]`. The host serves nothing else. |
| `rp_id` | string | WebAuthn RP ID: exactly the host in `origin`. When verifying a key's answer, compare the origin too. |
| `revision` | string | An integer. It changes with every update and is never used again, also not for a new registration with the same `id`. |
| `created_at`, `updated_at` | string | RFC 3339 times. |

Keep `id` and `revision` with whatever you bind to a ceremony origin. If the origin is gone or has another revision at the
time of use, refuse.

### CertificateRenewalDescriptor

How to renew the fort's CA certificates with a hardware key, for every caller. `certificate_renewal` is omitted when no
operator has set it. Pylon reads it from its database at every request, never from a service's health answer, and
`GET /api/discovery` doesn't have it. Operators set it (`pylon skills show pylon-admin`, section 10).

| Field | Type | Meaning |
|---|---|---|
| `fort` | string | Name of the fort. |
| `api` | string | Base URL of the issuer's API. Never follow a redirect with the token. |
| `issuer` | string | Name of the certificate issuer. |
| `identity_issuer`, `client_id`, `redirect_uri`, `audience`, `scopes` | string, `scopes` string[] | How to get the token for the renewal. `redirect_uri` is on loopback. |
| `signing_keys` | object[] | Hardware keys that may sign: `key_id`, `label`, `serial` (a number), `slot` (PIV, in hex) and `issuer_cert_der`. |
| `profiles` | object[] | CAs that can be renewed: `name`, `current_cert_der` and optionally `max_validity_secs` (an integer in a string). |

The `_der` fields are base64 of an X.509 certificate in DER. The descriptor is no trust anchor: check `fort` and
`identity_issuer` against the selected fort, and every certificate against the root CA you already trust, before you ask for
a token or a PIN. The full rules are in `workfort/common/v1/certificate_renewal_descriptor.proto`.

### FortIconInfo

The fort's custom icon. `fort_icon` is always there, also while no icon is set; only an older Pylon omits it.
`GET /api/discovery` doesn't have it.

| Field | Type | Meaning |
|---|---|---|
| `can_edit` | bool? | This caller may change the icon. Omitted when false. |
| `sha256` | string? | Identifies the icon. Omitted when none is set: then show your default. |
| `updated_at` | string? | When it was set (RFC 3339). |
| `sizes` | number[]? | Widths in pixels: 16, 24, 32, 48, 64, 128, 256 and 512. |

Get a square PNG with the same sign-in from `GET /api/fort-icon?size=64&v=<sha256>`. Revalidate it with `If-None-Match`.
To change it, see `pylon skills show pylon-admin`, section 11.

### MaintenanceNotice

Maintenance that the fort's operators announced. `maintenance_notices` has the notices that are active and that this caller
hasn't dismissed, and is omitted when there are none. `GET /api/maintenance-notices` answers the same list as
`{"notices": [...]}`. `GET /api/discovery` never has it.

| Field | Type | Meaning |
|---|---|---|
| `id`, `issuer`, `revision` | string | Together they name this version of the notice. `revision` is an integer. |
| `kind` | string | `MAINTENANCE_NOTICE_KIND_...`, such as `..._SCHEDULED_ROLLOUT`. Accept values you don't know. |
| `severity` | string | `MAINTENANCE_NOTICE_SEVERITY_...`, such as `..._INFO`. |
| `title`, `body` | string | Plain text, never HTML or Markdown. `body` may have newlines. |
| `starts_at`, `ends_at` | string? | When the work is (RFC 3339). A notice shows before `starts_at` too. |
| `published_at`, `expires_at` | string | Stop showing it at `expires_at`, also without a new answer. |

To hide a notice for this user, send `POST /api/maintenance-notices/<id>/dismiss` with
`{"issuer": "<issuer>", "revision": "<revision>"}`. It answers `204`, or `404` if that revision isn't active any more: then
get the list again. A later revision shows again. Operators send notices (`pylon skills show pylon-admin`, section 12).

## 3. Typical client flow

1. `GET /api/discovery` and sign in with the advertised issuer, client ID and scopes.
2. `GET /api/services` with the token.
3. Pick a service by `name`, check `connected`, and call `base_url` (+ `commands_path` etc.).

A Go client is published as `github.com/Work-Fort/Pylon/client/go`.

See also: `pylon skills show pylon-ui-health` (what services must serve), `pylon-admin` (registering services).
