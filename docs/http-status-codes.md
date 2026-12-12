# HTTP Status Code Contract

This document defines the HTTP status codes and API contract between services,
Pylon, and Scope. It is the single source of truth for this contract.

## Inbound: Services → Pylon

Pylon polls each service at `GET /ui/health` by default. Services can be
configured in YAML (`services:`) or `PYLON_SERVICES` (comma-separated
`<url>[|<probe_url>[|<health_path>[|<name>]]]`).

- If `probe_url` is set, Pylon probes `probe_url` internally while advertising
  `url` as `base_url` in `/api/services`.
- If `health_path` is set (or `probe_url` includes a non-root path such as
  `http://service:17000/v1/health`), Pylon polls that path instead of
  `/ui/health`. On non-`/ui/health` endpoints, `200`/`218` maps to
  `connected: true, ui: false`, and any other status (e.g. `503`) maps to
  `connected: false, ui: false`; optional `name`/`label`/`route`/`display`
  fields provide fallback catalog metadata when the endpoint does not return
  a UI manifest.

| Status | Meaning                          | Pylon interpretation          |
|--------|----------------------------------|-------------------------------|
| 200    | Service healthy, UI available    | `connected: true, ui: true`   |
| 267    | Service healthy, no UI yet       | `connected: true, ui: false`  |
| Other  | Unexpected state                 | `connected: false, ui: false` |
| N/A    | Unreachable / timeout            | `connected: false, ui: false` |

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
  "ui_hash": "0123456789abcdef"
}
```

Optional `version` and `ui_hash` strings are forwarded directly into
`/api/services` entries (omitted when empty) and cached across disconnects.

## Public Sign-In Discovery: Pylon → Scope

Scope calls `GET /api/discovery` (unauthenticated) with only the fort's base
URL to discover how users sign in via OIDC (PKCE):

| Status | Response body |
|--------|---------------|
| 200    | `{"fort": "example", "oidc": {"issuer_url": "https://id.example.com", "client_id": "scope-client-id", "scopes": ["openid", "profile", "email", "groups"]}}` |

`fort` is omitted if unconfigured. `scopes` defaults to
`["openid", "profile", "email", "groups"]`.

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

## Pylon health

Scope (or any monitoring tool) can check Pylon itself at
`GET /v1/health` (unauthenticated):

| Status | Meaning |
|--------|---------|
| 200    | Healthy |
