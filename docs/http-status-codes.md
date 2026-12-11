# HTTP Status Code Contract

This document defines the HTTP status codes and API contract between services,
Pylon, and Scope. It is the single source of truth for this contract.

## Inbound: Services → Pylon

Pylon polls each service at `GET /ui/health`. When configured with both an
advertised `url` and an internal `probe_url`, Pylon polls `probe_url/ui/health`
and returns `url` as `base_url` in `/api/services`.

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
  "notification_path": null
}
```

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
