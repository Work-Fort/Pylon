# Local Mode Seed Schema (`workfort.local-seed/v1`)

Status: **locked v1** (#scope#4324, #scope#4327, #scope#4328; revised for #scope#4329). Owner: Pylon.
Context: `docs/local-mode-design.md` in the Scope repo (Bootstrap contract, dependency rows 2–4).

## Delivery

`pylon local-init --seed-out /seed/` runs once. It writes one file per consumer to `/seed/<consumer>/seed.json`
(`sharkfin`, `hive`, `flow`, `combine` and `scope`; `--auth-keeper` adds `auth-keeper`, and `--login-keeper` adds
`login-keeper`). Each consumer directory is the temporary named volume `workfort-seed-<consumer>`. The orchestrator mounts **only** that volume, read-only, at
`/seed` in the consumer's container, so **each service parses `/seed/seed.json`**.

Pylon doesn't write a seed for itself. `local-init` writes Pylon's signing key, the local user, the admin grant
and the service registry directly into Pylon's own DB (`workfort-pylon-data`), and with `--app-gateway` also
[Pylon's key for Combine](#pylon-to-combine-optional).

**File permissions:** every `seed.json` is mode `0400`, owned by the consumer image's runtime UID/GID. The orchestrator
passes these to `local-init` (`--owner <consumer>=<uid>:<gid>`) from the stack manifest. The consumer directory is
`0500`, also owned by that UID/GID. A service refuses to import a seed that is group- or world-readable.

After every service reports healthy, the orchestrator deletes all `workfort-seed-*` volumes.

## Import rules (all services)

1. **First start only.** Import the seed in one transaction if the DB has no policy yet. If the DB is already
   initialized, ignore the seed and log `seed ignored: already initialized`. Re-init means new volumes. The only
   exception is an [update seed](#update-seed) for Combine.
2. **Version gate.** Reject any `schema` other than `workfort.local-seed/v1`. Within v1, ignore unknown fields.
   Additions are backward compatible; anything breaking becomes `v2`.
3. **`service` must equal your own name.** Refuse to start on a mismatch.
4. **Keys are plaintext in the seed only.** Hash and store them with your normal key path, and never log them.
   The seed volume is read-only and gets deleted. Don't copy the file anywhere. The exception is
   `oidc.client_secret`: Scope needs the plaintext, so it keeps it in secret storage that agent workers can't read.
   A second exception is `peers.flow` in Hive's seed: Hive may save it in its own data volume, readable only by Hive,
   because it needs the plaintext key after the seed volume is gone.
   A third exception is `peers.hive.key` in a keeper's seed (`auth-keeper` or `login-keeper`): the orchestrator copies it
   once into that keeper's private state volume, see [Auth keeper](#auth-keeper-optional) and
   [Login keeper](#login-keeper-optional).
   Pylon also keeps its own key for Combine in plaintext, in its database and not in a seed of its own.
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
    "jwks_url": "http://pylon:18000/.well-known/jwks.json",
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

  "peers": {},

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
| `oidc.jwks_url` | URL | Where to fetch JWKS on the container network, using Pylon's **container** port (not the host-published port in `issuer`). Maps to each service's explicit JWKS-URL setting (row 3). |
| `oidc.audience` | string | Accepted `aud`. Always `workfort-local`. |
| `oidc.client_id` | string | Client ID (Scope's flow). Services usually don't need it. |
| `oidc.client_secret` | string | **Only in `scope`'s seed.** Plaintext secret the app sends to Pylon's token endpoint: 43 unpadded base64url characters (32 random bytes). Whoever has it can sign in as `human`. See [local-auth.md](local-auth.md#client-secret). |
| `update` | bool | **Only in an [update seed](#update-seed) for Combine**, and always `true` there. A first-start seed doesn't have it. |
| `human` | object | The single local OIDC user. Grant `role` to the identity whose token `sub` equals `human.sub`. Match on `sub`, not username. |
| `identities[]` | array | Non-human principals to create, each with zero or more caller-supplied keys in **this service's** key format. |
| `identities[].type` | `service` \| `agent` | Maps to the service's identity type. |
| `identities[].role` | string | One of the **portable roles** below, which the service maps to its own built-in role. |
| `identities[].keys[]` | string | Plaintext keys in the service's **native** format (see Key formats), always encoding 32 random bytes. The service hashes and stores them. |
| `worker_policy` | object | Any principal whose username starts with `principal_prefix` gets `role` (see below). |
| `peers` | map | **Outbound** access this service uses to call other services, keyed by service name. Flow gets an entry for each peer it mints keys on. Hive gets one for `flow`, if `--peer-url flow=` is given. Each keeper gets one for `hive`. |
| `peers.<svc>.base_url` | URL | Container-network base for the uniform `/v1/api-keys` client: `http://hive:<port>`, `http://combine:<port>/api`, `http://sharkfin:<port>/api`. In Hive's seed: Flow's runtime API, `http://flow:<port>`. In a keeper's seed: the same Hive URL as in Flow's. |
| `peers.<svc>.admin_key` | string | **Only in `flow`'s seed.** Plaintext admin key, the same one seeded into that peer's `flow` identity. Store it as a secret. |
| `peers.<svc>.worker_scopes` | string[] | **Only in `flow`'s seed.** **Non-empty** scopes Flow sends when minting `local-worker-*` keys on that peer. Owned by the peer's lead. Flow refuses to mint if the list is empty (#scope#4311). |
| `peers.flow.key` | string | **Only in `hive`'s seed**, and optional. Plaintext `flk_` key, the same one seeded into Flow's `hive` identity. Hive sends it to `POST /v1/runtime/agents/{id}/start` and `/stop`. It is not an admin key. Store it as a secret. |
| `peers.hive.key` | string | **Only in the seed of `auth-keeper` and of `login-keeper`.** Plaintext `hvk_` key, the same one seeded into Hive's identity of that keeper (each keeper has its own key). It is not an admin key. |
| `config` | object | Service-specific settings. Opaque to the schema and empty in v1. |

### Portable roles

The seed uses these names. Each service maps them to its own built-in roles and permissions. Pylon doesn't know
or encode other services' permission lists.

| Seed role | Meaning |
|---|---|
| `super_admin` | Full control, including policy. Only `human` gets it. |
| `admin` | Service administration, including **minting and revoking agent keys** for non-super-admin identities. Flow's identity gets it. |
| `agent-runtime` | Starting and stopping agent runtimes on Flow, and nothing else. Only Hive's identity in Flow's seed gets it, if `--peer-url flow=` is given. |
| `auth-keeper` | Keeping local provider accounts signed in. Hive limits it to `account:keep`. Only the auth keeper's identity in Hive's seed gets it, if `--auth-keeper` is given, and the login keeper's, if `--login-keeper` is given. |
| `app-gateway` | Serving hosted web apps to users. Combine decides what it allows: `bundle:read` and `bundle:act-for-user`. Only Pylon's identity in Combine's seed gets it, if `--app-gateway` is given. Combine also accepts the deprecated name `arcade-gateway`, which Pylon never writes. |
| `local-worker` | The standard agent permission set: whatever cluster agents get by default on that service. |

### Worker policy (#scope#4309)

Flow mints worker identities named `local-worker-<wi>` at run time through each service's admin mint API. Workers
must get `local-worker` permissions without an extra field on mint. A service meets this in one of two ways:

- its 0047 matcher supports a **prefix principal** (`local-worker-*`) bound to `local-worker`, or
- its mint path assigns `local-worker` whenever the username starts with `principal_prefix`.

Either way is fine. Each service lead confirms which one their service uses.

## What each consumer receives (v1)

| Consumer | `identities` | `peers` | Notes |
|---|---|---|---|
| `sharkfin` | `flow` (`admin`, 1 × `sfk_`) | — | Flow mints `local-worker-wi-<id>` keys through the uniform `POST /v1/api-keys` (#scope#4321). |
| `hive` | `flow` (`admin`, 1 × `hvk_`); `auth-keeper` (`auth-keeper`, 1 × `hvk_`), optional; `login-keeper` (`auth-keeper`, 1 × `hvk_`), optional | `flow`: `{base_url, key}`, optional | See [Hive to Flow](#hive-to-flow-optional), [Auth keeper](#auth-keeper-optional) and [Login keeper](#login-keeper-optional). |
| `combine` | `flow` (`admin`, 1 × `cbk_`); `pylon` (`app-gateway`, 1 × `cbk_`), optional | — | See [Pylon to Combine](#pylon-to-combine-optional). |
| `flow` | `hive` (`agent-runtime`, 1 × `flk_`), optional | `sharkfin`, `hive`, `combine`, each `{base_url, admin_key, worker_scopes}` | `admin_key` is the same plaintext key seeded into that peer's `flow` identity. Flow mints its own worker `flk_` keys. |
| `scope` | — | — | Only `oidc`, with `client_secret`, and `human`. Scope signs in through OIDC and stores no service keys. |
| `auth-keeper` | — | `hive`: `{base_url, key}` | Optional file, see [Auth keeper](#auth-keeper-optional). No `client_secret`. |
| `login-keeper` | — | `hive`: `{base_url, key}` | Optional file, see [Login keeper](#login-keeper-optional). No `client_secret`. |

Every service file (not `scope`, `auth-keeper` or `login-keeper`) includes `oidc`, `human` and `worker_policy`. Worker identities are named with
hyphens only: `local-worker-wi-<id>` (#scope#4321).

### Hive to Flow (optional)

Hive starts and stops agent runtimes through Flow's `POST /v1/runtime/agents/{id}/start` and `/stop`. With `--peer-url flow=<url>`,
`local-init` generates one `flk_` key for this and writes it to two seeds and nowhere else:

```json
"identities": [
  {"username": "hive", "type": "service", "display_name": "Hive", "role": "agent-runtime", "keys": ["flk_<64-hex>"]}
]
```

in Flow's seed, and in Hive's:

```json
"peers": {"flow": {"base_url": "http://flow:<port>", "key": "flk_<64-hex>"}}
```

Without the flag, Flow's `identities` and Hive's `peers` stay empty.

Give the flag only with Flow `v0.90.0` or later: Flow `v0.89.0` and older reject the whole seed because of the
unknown role and don't start. An older Hive ignores `peers.flow`. Pin the Flow, Hive and Pylon versions together.

### Auth keeper (optional)

The local auth keeper calls Hive with a key of its own. With `--auth-keeper`, `local-init` generates one `hvk_` key and
writes it to two seeds and nowhere else. Hive's `identities` get, after the `flow` identity if there is one:

```json
{"username": "auth-keeper", "type": "service", "display_name": "Auth keeper", "role": "auth-keeper", "keys": ["hvk_<64-hex>"]}
```

and `/seed/auth-keeper/seed.json` has `"service": "auth-keeper"` and:

```json
"peers": {"hive": {"base_url": "http://hive:<port>", "key": "hvk_<64-hex>"}}
```

`base_url` is the value of `--peer-url hive=`. The file has the same owner rules and modes as the others. Its
`identities` is empty, and it has no `worker_policy` and no `client_secret`. Without the flag there is no such file, and
Hive's seed doesn't change.

**Hive version:** Hive `v0.60.0` or later is required. `v0.59.0` and older (including `v0.58.0`) refuse a seed with the
role `auth-keeper` and don't start. From Hive `v0.60.0` and Flow `v0.90.0` on, both skip an identity with an unknown
role and log a warning.

**Handling the key:** the keeper has no database to import the seed into. The orchestrator copies the key once into the
keeper's private state volume, as a file with mode `0600` that the keeper's user can read, and passes its path as
`HIVE_TOKEN_FILE`. It must never put the key into the share that agents mount. Then it deletes the seed volume as usual.

### Login keeper (optional)

The local login keeper (Claude and Antigravity sign-in) also calls Hive with a key of its own. With
`--login-keeper`, `local-init` generates one `hvk_` key, different from the auth keeper's, and writes it to two seeds
and nowhere else. Hive's `identities` get, after the `auth-keeper` identity if there is one:

```json
{"username": "login-keeper", "type": "service", "display_name": "Login keeper", "role": "auth-keeper", "keys": ["hvk_<64-hex>"]}
```

and `/seed/login-keeper/seed.json` has `"service": "login-keeper"` and the same `peers.hive` shape as the auth keeper's
seed (`base_url` is the value of `--peer-url hive=`, plus `key`). Owner rules and modes are the same as for the other
files. `--login-keeper` is independent of `--auth-keeper`: either, both or neither can be given. Without the flag there
is no such file, and Hive's seed doesn't change.

**Orchestrator:** set `HIVE_DEFAULT_LOGIN_KEEPER=login-keeper` on Hive, exactly the seeded username. Hive `v0.70.0` and
older ignore that setting. The key is handled as the auth keeper's: copy it once into the login keeper's private state
volume, never into the share that agents mount, then delete the seed volume as usual. The rules apply to each keeper
separately.

**Hive version:** Hive `v0.60.0` or later is required, as for `--auth-keeper`.

### Pylon to Combine (optional)

A single-host install has no client certificate with which Pylon could sign in to Combine. With `--app-gateway`,
`local-init` generates one `cbk_` key for this, different from Flow's admin key, and writes it to two places and
nowhere else:

- Pylon's own database, with the value of `--peer-url combine=` as the base URL. Pylon sends the key to Combine, so it
  is stored in plaintext, like the signing key. No API returns it, and it is never logged.
- Combine's seed, whose `identities` get, after the `flow` identity if there is one:

```json
{"username": "pylon", "type": "service", "display_name": "Pylon", "role": "app-gateway", "keys": ["cbk_<43-base64url>"]}
```

Without the flag there is no such key, and Combine's seed doesn't change. `--arcade` is a deprecated alias of
`--app-gateway`.

**Combine version:** Combine `v0.54.0` or later is required. On a new install, `v0.53.0` and older refuse a seed with
the role `app-gateway` and don't start. On an existing one they ignore the update seed, so Pylon's key doesn't work until
Combine is updated and started with the update seed.

#### Update seed

An install that was set up without the flag gets the key later. On an initialized database, `local-init --app-gateway`
adds the key to Pylon's database if there is none, and changes nothing else there: the user, sign-in secret, signing key,
grants and services stay as they are. Then it writes `/seed/combine/seed.json`, and no file for anyone else:

```json
{
  "schema": "workfort.local-seed/v1",
  "service": "combine",
  "update": true,
  "generated_at": "2026-12-23T00:00:00Z",
  "identities": [
    {"username": "pylon", "type": "service", "display_name": "Pylon", "role": "app-gateway", "keys": ["cbk_<43-base64url>"]}
  ]
}
```

**Import rule (Combine only):**

- If Combine is initialized, it adds the `pylon` identity, or replaces the key that an earlier seed gave it, and ignores
  every other field.
- It applies each key once. The same key in a newer file does nothing, so a key that the owner removed stays removed.
- If Combine is not initialized, it refuses an update seed and doesn't start.

**Orchestrator:**

1. Stop Pylon and Combine. Run the new Pylon's `local-init --app-gateway` as root with the usual flags and an **empty**
   seed volume for Combine.
2. Start Combine with that volume mounted at `/seed`.
3. Delete the volume once Combine is healthy.

The key is saved before the file is written, and every run writes the saved key. If a run was interrupted, run it again.

If the seed directory still holds Combine's seed of the first setup, `local-init` never replaces it, because Combine may
not have imported it yet. If that seed already has Pylon's key, the run changes nothing and exits 0. Otherwise it fails
and saves no key.

### `worker_scopes` (v1 values)

| Peer | `base_url` | `worker_scopes` | Source |
|---|---|---|---|
| Combine | `http://combine:<port>/api` | `repo:read`, `repo:write`, `pr:read`, `pr:write`, `issue:read`, `issue:write` | #scope#4331 |
| Hive | `http://hive:<port>` | `role:read`, `memory:read`, `memory:write`, `task:read`, `task:write` | #scope#4333 |
| Sharkfin | `http://sharkfin:<port>/api` | `agent-build` (key scopes map to Sharkfin groups) | #scope#4346 |

Each peer seeds a policy rule for `local-worker-*` with the same capabilities, so the key scopes and the policy agree.
`local-init` takes these lists from the stack manifest (`--worker-scopes <svc>=<a,b,…>`), so a lead can change them
without touching Pylon or Flow code.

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
| Sharkfin | prefix principal (`local-worker-*` member of `group:agent-build`) (#scope#4346) | `group:admin` (`manage_roles`; can't mint `admin`/`super_admin`) | built-in `agent` role via `group:agent-build` |
| Flow | prefix principal (`local-worker-*`) (#scope#4340) | — (Flow is the minter) | `project:read`, `template:read`, `instance:read`, `work_item:read`, `work_item:write`, `vocabulary:read` |

Flow maps `agent-runtime` (Hive) to `runtime:agents:write` only, and Hive maps `auth-keeper` to `account:keep` only.
Combine maps `app-gateway` (Pylon) to `bundle:read` and `bundle:act-for-user` only. The other services don't get these
roles.

The exact capabilities live in each service's own docs. This table only records the mapping each lead has agreed.

## Pylon `local-init` flags

```sh
pylon local-init \
  --db /data/pylon.db \
  --seed-out /seed/ \
  --issuer http://127.0.0.1:16180 \
  --jwks-url http://pylon:18000/.well-known/jwks.json \
  --user-name "$USER" --user-display-name "Local User" \
  --services sharkfin,hive,flow,combine \
  --service-url sharkfin=http://127.0.0.1:<port> --service-url hive=http://127.0.0.1:<port> \
  --service-url flow=http://127.0.0.1:<port> --service-url combine=http://127.0.0.1:<port> \
  --probe-url sharkfin=http://sharkfin:<port> --probe-url hive=http://hive:<port> \
  --probe-url flow=http://flow:<port> --probe-url combine=http://combine:<port> \
  --peer-url hive=http://hive:<port> \
  --peer-url combine=http://combine:<port>/api \
  --peer-url sharkfin=http://sharkfin:<port>/api \
  --peer-url flow=http://flow:<port> \
  --worker-scopes combine=repo:read,repo:write,pr:read,pr:write,issue:read,issue:write \
  --worker-scopes hive=role:read,memory:read,memory:write,task:read,task:write \
  --worker-scopes sharkfin=agent-build \
  --owner pylon=<uid>:<gid> \
  --owner sharkfin=<uid>:<gid> --owner hive=<uid>:<gid> --owner flow=<uid>:<gid> \
  --owner combine=<uid>:<gid> --owner scope=<uid>:<gid>
```

`--issuer` and `--service-url` use the frozen **host-published** ports. `--jwks-url`, `--probe-url` and `--peer-url`
use **container** ports on `workfort-local`. The orchestrator fills all of them, plus the UID/GIDs and scopes, from
the stack manifest.

| Flag | Give one for | Meaning |
|---|---|---|
| `--service-url` | each of `--services` | The URL Pylon advertises as `base_url`. No two services may share one. |
| `--probe-url` | each of `--services` | The URL Pylon probes, as in `probe_url` of the service catalog. It is not derived from `--peer-url`. |
| `--peer-url` | each of `--services` except `flow` | `peers.<svc>.base_url` in Flow's seed. |
| `--peer-url flow=<url>` | optional | `peers.flow.base_url` in Hive's seed; also creates the [key for it](#hive-to-flow-optional). Needs both `hive` and `flow` in `--services`. It takes no `--worker-scopes`. |
| `--worker-scopes` | each of `--services` except `flow` | `peers.<svc>.worker_scopes` in Flow's seed. Must not be empty. |
| `--owner` | `pylon`, `scope` and each of `--services`; also `auth-keeper` with `--auth-keeper`, and `login-keeper` with `--login-keeper` | Numeric UID and GID that the files are handed to. |
| `--auth-keeper` | optional, no value | Creates the [auth keeper's key and seed](#auth-keeper-optional). Needs `hive` in `--services` and `--owner auth-keeper=<uid>:<gid>`. Without it, that `--owner` is an error. |
| `--login-keeper` | optional, no value | Creates the [login keeper's key and seed](#login-keeper-optional), with or without `--auth-keeper`. Needs `hive` in `--services` and `--owner login-keeper=<uid>:<gid>`. Without it, that `--owner` is an error. |
| `--app-gateway` | optional, no value | Creates [Pylon's key for Combine](#pylon-to-combine-optional), also on an [existing install](#update-seed). Needs `combine` in `--services`, and so `--peer-url combine=`. `--arcade` is a deprecated alias. |

`--services` takes `sharkfin`, `hive`, `flow` and `combine`. Scope isn't listed there, but always gets a seed. An
unknown service, a duplicate or a missing entry is an error, and nothing is written.

`--issuer` must be `http(s)://<host>[:<port>]` with a loopback host and neither a path nor a trailing slash, as
`pylon daemon --local-auth` requires ([local-auth.md](local-auth.md)). `local-init` refuses anything else.

### Run it as root

Giving files to another UID needs root, but Pylon's image runs as UID 10001. Start the one-shot container with user
`0:0` and the engine's default capabilities. If a file can't be handed over, `local-init` exits non-zero without
initializing the database.

`--owner pylon=<uid>:<gid>` hands over the database file, its `-wal` and `-shm` files and **the directory that holds
them**, so give the database a directory of its own. Without this, the daemon could not open a database created by root.

`local-init` logs to stderr, and doesn't read the config file or create Pylon's config and state directories.

### Username

`human.username` is `--user-name` converted to `[a-z][a-z0-9-]*`, at most 63 characters, because not every service
accepts names such as `john.doe` (`john-doe`) or `DOMAIN\john` (`domain-john`). If nothing is left, it is `local-user`.
Service names, including `flow`, the names `auth-keeper` and `login-keeper`, and names that start with `local-worker-` get the prefix
`user-`. All seeds have the same username. Without `--user-display-name`, `human.display_name` is `--user-name` as
given.

### Reruns

The seed files are flushed to disk first and the database is committed last.

- If a run was interrupted before the commit, the next run starts over and replaces the seed files.
- If the database is initialized, a run changes nothing, logs `already initialized` and exits 0. With `--app-gateway` it
  adds the key if it is missing and writes an [update seed](#update-seed).
- If the database was set up by a daemon instead of `local-init`, the run fails and changes nothing.
