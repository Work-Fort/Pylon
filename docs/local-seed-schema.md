# Local Mode Seed Schema (`workfort.local-seed/v1`)

Status: **locked v1** (#scope#4324, #scope#4327, #scope#4328). Owner: Pylon.
Context: `docs/local-mode-design.md` in the Scope repo (Bootstrap contract, dependency rows 2–4).

## Delivery

`pylon local-init --seed-out /seed/` runs once. It writes one file per consumer to
`/seed/<consumer>/seed.json` (`sharkfin`, `hive`, `flow`, `combine`, `scope`). Each consumer directory is the
temporary named volume `workfort-seed-<consumer>`. The orchestrator mounts **only** that volume, read-only, at
`/seed` in the consumer's container, so **each service parses `/seed/seed.json`**.

Pylon doesn't write a seed for itself. `local-init` writes Pylon's signing key, the local user, the admin grant
and the service registry directly into Pylon's own DB (`workfort-pylon-data`).

After every service reports healthy, the orchestrator deletes all `workfort-seed-*` volumes.

## Import rules (all services)

1. **First start only.** Import the seed in one transaction if the DB has no policy yet. If the DB is already
   initialized, ignore the seed and log `seed ignored: already initialized`. Re-init means new volumes.
2. **Version gate.** Reject any `schema` other than `workfort.local-seed/v1`. Within v1, ignore unknown fields.
   Additions are backward compatible; anything breaking becomes `v2`.
3. **`service` must equal your own name.** Refuse to start on a mismatch.
4. **Keys are plaintext in the seed only.** Hash and store them with your normal key path, and never log them.
   The seed volume is read-only and gets deleted. Don't copy the file anywhere.
5. **Refuse to start without policy in local mode** (#scope#4314). In local mode, a service that has neither an
   initialized policy nor a valid seed exits non-zero with a clear error. It must never start in an open or
   unauthenticated state.

## Schema

```json
{
  "schema": "workfort.local-seed/v1",
  "service": "sharkfin",
  "generated_at": "2026-12-14T00:00:00Z",

  "oidc": {
    "issuer": "http://127.0.0.1:16180",
    "jwks_url": "http://pylon:16180/.well-known/jwks.json",
    "audience": "workfort-local",
    "client_id": "workfort-app"
  },

  "human": {
    "sub": "6f1c…-uuid",
    "username": "localuser",
    "display_name": "Local User",
    "role": "super_admin"
  },

  "identities": [
    {
      "username": "flow",
      "type": "service",
      "display_name": "Flow",
      "role": "admin",
      "keys": ["sfk_<64-hex>"]
    }
  ],

  "worker_policy": {
    "principal_prefix": "local-worker-",
    "role": "local-worker"
  },

  "peer_keys": {},

  "config": {}
}
```

### Fields

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | Always `workfort.local-seed/v1`. |
| `service` | string | The consumer this file is for. |
| `generated_at` | RFC 3339 | When `local-init` ran. Informational only. |
| `oidc.issuer` | URL | The **expected** `iss` (host-published Pylon URL). Never fetch discovery from it. |
| `oidc.jwks_url` | URL | Where to fetch JWKS on the container network. Maps to each service's explicit JWKS-URL setting (row 3). |
| `oidc.audience` | string | Accepted `aud`. Always `workfort-local`. |
| `oidc.client_id` | string | Public client ID (Scope's flow). Services usually don't need it. |
| `human` | object | The single local OIDC user. Grant `role` to the identity whose token `sub` equals `human.sub`. Match on `sub`, not username. |
| `identities[]` | array | Non-human principals to create, each with zero or more caller-supplied keys in **this service's** key format. |
| `identities[].type` | `service` \| `agent` | Maps to the service's identity type. |
| `identities[].role` | string | One of the **portable roles** below, which the service maps to its own built-in role. |
| `identities[].keys[]` | string | Plaintext keys in the service's **native** format (see Key formats), always encoding 32 random bytes. The service hashes and stores them. |
| `worker_policy` | object | Any principal whose username starts with `principal_prefix` gets `role` (see below). |
| `peer_keys` | map | **Outbound** credentials this service uses to call other services, as `service name → plaintext key`. Only Flow gets entries in v1. Store them as secrets. |
| `config` | object | Service-specific settings. Opaque to the schema and empty in v1. |

### Portable roles

The seed uses these names. Each service maps them to its own built-in roles and permissions. Pylon doesn't know
or encode other services' permission lists.

| Seed role | Meaning |
|---|---|
| `super_admin` | Full control, including policy. Only `human` gets it. |
| `admin` | Service administration, including **minting and revoking agent keys** for non-super-admin identities. Flow's identity gets it. |
| `local-worker` | The standard agent permission set: whatever cluster agents get by default on that service. |

### Worker policy (#scope#4309)

Flow mints worker identities named `local-worker-<wi>` at run time through each service's admin mint API. Workers
must get `local-worker` permissions without an extra field on mint. A service meets this in one of two ways:

- its 0047 matcher supports a **prefix principal** (`local-worker-*`) bound to `local-worker`, or
- its mint path assigns `local-worker` whenever the username starts with `principal_prefix`.

Either way is fine. Each service lead confirms which one their service uses.

## What each consumer receives (v1)

| Consumer | `identities` | `peer_keys` | Notes |
|---|---|---|---|
| `sharkfin` | `flow` (`admin`, 1 × `sfk_`) | — | Flow mints `local-worker-*` keys via `POST /api/v1/admin/identities/{username}/keys`. |
| `hive` | `flow` (`admin`, 1 × `hvk_`) | — | |
| `combine` | `flow` (`admin`, 1 × `cbk_`) | — | |
| `flow` | — | `sharkfin`: `sfk_…`, `hive`: `hvk_…`, `combine`: `cbk_…` | The same plaintext keys seeded into each peer's `flow` identity. Flow's worker `flk_` keys are minted by Flow itself. |
| `scope` | — | — | Only `oidc` and `human`. Scope signs in through OIDC and stores no service keys. |

Every service file (not `scope`) includes `oidc`, `human` and `worker_policy`.

## Key formats

`local-init` generates every key in the consuming service's native format, from 32 bytes of CSPRNG output.

| Service | Native format `local-init` emits | Importer accepts | Stored as | Source |
|---|---|---|---|---|
| Sharkfin | `sfk_` + 64 lowercase hex (68 chars) | same | SHA-256 hex | #scope#4283 |
| Hive | `hvk_` + 64 **lowercase** hex (68 chars) | `hvk_` + 64 hex | SHA-256 lowercase hex | #scope#4328 |
| Flow | `flk_` + 64 lowercase hex (68 chars) | same | SHA-256, key ID `flk_<12-hex>` | #scope#4263 |
| Combine | `cbk_` + 43 unpadded base64url chars (47 chars) | `cbk_` + ≥43 `[A-Za-z0-9_-]` | SHA-256 | #scope#4327 |

## Worker policy and role mapping (per service)

| Service | `worker_policy` mechanism | `admin` (Flow) maps to | `local-worker` maps to |
|---|---|---|---|
| Combine | prefix principal (`local-worker-*`) | `policy:admin`, limited to key mint/revoke | repo read/write |
| Hive | prefix principal (`local-worker-*`) | grant including `agent:manage` | standard agent set |
| Sharkfin | to confirm | `manage_roles` (key mint/revoke) | standard agent set |
| Flow | to confirm | — (Flow is the minter) | standard agent set |

The exact capabilities live in each service's own docs. This table only records the mapping each lead has agreed.

## Pylon `local-init` flags (row 2, for reference)

```sh
pylon local-init \
  --db /data/pylon.db \
  --seed-out /seed/ \
  --issuer http://127.0.0.1:16180 \
  --jwks-url http://pylon:16180/.well-known/jwks.json \
  --user-name "$USER" --user-display-name "Local User" \
  --services sharkfin,hive,flow,combine
```

The ports and hostnames above are the local-mode defaults from the design doc. The orchestrator passes the frozen
port block.
