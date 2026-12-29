---
name: pylon-ui-health
description: Implement the service side of Pylon probing: GET /ui/health returning a workfort.common.v1.ServiceManifest (Work-Fort/Proto), status codes 200/267, custom health paths, and field rules.
---

# The `/ui/health` Contract (service side)

Every WorkFort service that Pylon lists must answer Pylon's probe. Pylon polls each registered service every
`poll_interval` (default `10s`) with a per-probe deadline of `probe_timeout` (default `5s`).

## 1. Which URL Pylon probes

Per registered service, Pylon probes `probe_url` (container-network address) if set, else `url`:

- No path (or `/`) and no `health_path`: Pylon requests `<url>/ui/health`.
- A `health_path` is appended to the probe URL; a probe URL may also carry a full path.
- Paths ending in `/ui/health` follow the **manifest contract** (section 2); any other path is a **custom health
  path** (section 4).

The request is `GET` with `Cache-Control: no-cache`, no authentication. HTTPS probes trust the system roots plus
`--probe-ca-cert` (default `--oidc-ca-cert`).

## 2. Manifest contract

Answer `GET /ui/health` without authentication:

| Status | Meaning to Pylon |
|---|---|
| `200` | Up, and the service ships a UI (`ui: true`). |
| `267` | Up, headless: no UI (`ui: false`). |
| anything else | Reached but unhealthy: `connected: true` with a probe error; counted as a probe error in metrics. |

A transport error or timeout is a failed probe. A connected service is listed with `connected: false` after 3 of them in a
row, or at once if its TLS certificate fails verification; one that never connected is `connected: false` from the start.

The body is a `workfort.common.v1.ServiceManifest` in ProtoJSON, defined in `github.com/Work-Fort/Proto`
(`gen/go/workfort/common/v1`). Unknown fields are ignored; the body is capped at 1 MiB. Use the Proto package's
types and `wire` marshaller rather than hand-written JSON so field names stay in sync.

```json
{
  "name": "hive",
  "label": "Hive",
  "route": "/hive",
  "setup_mode": false,
  "admin_only": false,
  "display": "nav",
  "ws_paths": ["/ws"],
  "notification_path": "/api/notifications",
  "version": "v1.2.3",
  "ui_hash": "3f2a9c",
  "commands_path": "/api/commands",
  "notification_sounds": {"mention": "/ui/sounds/mention.ogg"},
  "capabilities": ["workfort.policy.v1"],
  "capability_base_paths": {"workfort.policy.v1": "/api/v1/policy/shared"},
  "entity_prefixes": ["mem_"],
  "icon": "book"
}
```

| Field | Rules |
|---|---|
| `name` | Stable service name; the key clients look up. |
| `label`, `route` | Display label and Scope route. |
| `display` | Navigation placement; empty becomes `nav`. |
| `setup_mode`, `admin_only` | Booleans forwarded as-is. |
| `ws_paths` | WebSocket paths. |
| `notification_path` | Optional; omit when not offered. |
| `version`, `ui_hash` | Optional, forwarded as-is. |
| `commands_path` | Optional same-service relative path: starts with `/` (not `//`), at most 256 bytes, no query, fragment, backslash, whitespace or control characters, no empty/`.`/`..` segments, no percent-encoded `.`, `/` or `\`. Invalid values are dropped (logged), the probe still succeeds. |
| `notification_sounds` | Optional map, at most 8 entries. Keys: 1-32 chars of `[a-z0-9_-]`. Values: start with `/ui/`, at least one segment after it, no trailing `/`, plus the `commands_path` rules. Invalid entries are dropped individually; more than 8 drops the whole map. |
| `capabilities` | Optional list of shared contracts the service serves (e.g. `workfort.policy.v1`), at most 32. Trimmed; empty names are dropped; more than 32 drops the whole list. |
| `capability_base_paths` | Optional map of capability name to the base path serving it, at most 32 entries. Non-empty paths following the `commands_path` rules. Invalid entries are dropped individually; more than 32 drops the whole map. |
| `entity_prefixes` | Optional list of the prefixes of the entity IDs the service resolves (e.g. `wi_`), at most 32 distinct ones, each matching `^[a-z][a-z0-9]{0,30}_$`. Not trimmed. Duplicates and invalid entries are dropped; more than 32 distinct valid ones drops the whole list. Only fort-wide services can claim prefixes: Pylon never lists those of a service hosted for a project. |
| `icon` | Optional symbolic icon key (e.g. `git-branch`) matching `^[a-z][a-z0-9-]{0,31}$`; never markup, a path or a URL. An invalid value is dropped. |

A manifest that does not decode gives `connected: true` with an `invalid manifest` probe error. The exceptions are
`entity_prefixes` and `icon`: one with the wrong JSON type is dropped (logged) and the rest of the manifest is used.

## 3. Stability

If a later probe returns no manifest (service down, bad body), Pylon keeps advertising the last manifest it got,
also while `connected` is `false`. Changing `url`, `probe_url`, `health_path` or `name` of a registration discards
the cached manifest and connection state.

## 4. Custom health paths

For services without a UI manifest (registered with a `health_path` not ending in `/ui/health`):

- `200` or `218` (degraded) means up; any other status is a failed probe, which counts towards the 3 in a row that
  give `connected: false`.
- `ui` is always `false`.
- A manifest in the body is optional and decoded best-effort; it counts only if it has a `name`.
- Fallback `name`, `label`, `route`, `display` and `commands_path` from the registration fill the gaps.

## 5. Check your service the way Pylon does

```sh
curl -sS -o /dev/null -w '%{http_code}\n' http://localhost:8080/ui/health   # expect 200 or 267
```

An operator can dry-run a probe without registering anything: `POST /api/admin/services/probe` (see
`pylon skills show pylon-admin`).
