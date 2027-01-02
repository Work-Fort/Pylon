---
name: pylon-daemon
description: Run and operate pylon daemon: flags, PYLON_* env and YAML config, OIDC vs --local-auth, mTLS listener, --db, --metrics-addr, GET /v1/health (200/218/503) and Prometheus metric names.
---

# Running `pylon daemon`

## 1. Configuration sources

Precedence: command-line flag > `PYLON_*` environment variable > YAML config file > default.

- Env names: `PYLON_` + upper-cased flag with `-` replaced by `_` (`--mtls-ca-cert` -> `PYLON_MTLS_CA_CERT`).
- Config file: `--config <file>`, else `$XDG_CONFIG_HOME/pylon/config.yaml` (`~/.config/pylon/config.yaml`) if it exists.
  Keys are the flag names (`oidc-issuer: ...`). A value of the wrong type fails startup with an error naming the key.
- Logs: JSON to `$XDG_STATE_HOME/pylon/debug.log` (`~/.local/state/pylon/debug.log`) unless `--log-stderr`.
  `-l/--log-level`: `disabled`, `debug` (default), `info`, `warn`, `error`.

## 2. Flags

| Flag | Default | Meaning |
|---|---|---|
| `--bind` | `127.0.0.1` | Bind address of the main (bearer) listener. |
| `--port` | `18000` | Main listener port. |
| `--fort-name` | | Deprecated one-time import of the `fort_name` setting (see section 3). |
| `--public-url` | | First value of the `public_url` setting, an `https` origin such as `https://fort.example.com` (seed only). |
| `--oidc-issuer` | | OIDC issuer URL; required unless `--local-auth`. |
| `--oidc-jwks-url` | | `http(s)://` URL to fetch the JWKS from directly (`PYLON_OIDC_JWKS_URL`). Pylon then never reads `/.well-known/openid-configuration` of the issuer, not even when this URL fails. Authenticated callers see it as `oidc_jwks_url` in `GET /api/services`, unless it has a user name or password in it; `GET /api/discovery` never has it. Empty: found through the issuer's OIDC discovery. |
| `--oidc-client-id` | | Public client ID advertised to Scope, also an accepted JWT audience. Required unless `--oidc-audiences` (see below) or `--local-auth` is set. |
| `--oidc-audiences` | | Accepted JWT audiences (CSV), in addition to `--oidc-client-id` if that is set. |
| `--oidc-scopes` | `openid,profile,email,groups` | Scopes advertised in discovery; not without `--oidc-client-id`. |
| `--oidc-ca-cert` | | PEM CA bundle for OIDC discovery/JWKS. |
| `--probe-ca-cert` | `--oidc-ca-cert` | PEM CA bundle for HTTPS service probes. |
| `--jwks-cache-file` | | File to keep the fetched JWKS in, besides the database, which always keeps them so that Pylon can start while the issuer is down. Read before the database. Not with `--database-url`. |
| `--poll-interval` | `10s` | Service polling interval (seed only). |
| `--probe-timeout` | `5s` | Per-probe timeout (seed only). |
| `--metrics-addr` | | Plain-HTTP address for `GET /metrics`, e.g. `127.0.0.1:9464`; empty disables. |
| `--release-feed-url` | | `https://` URL of the published release and security feed. Read once a day, and only while an operator has update notices on (`pylon skills show pylon-admin`, section 3). Empty: Pylon never checks, and `/api/admin/update-notices` answers `404`. Starting without it or with another URL turns the notices off until an operator turns them on again. |
| `--telemetry-url` | | `https://` URL that gets a usage report once a week, only while an operator has usage telemetry on (`pylon skills show pylon-admin`, section 3). Empty: Pylon never sends one, and `/api/admin/telemetry` answers `404`. Starting without it or with another URL deletes the consent, so an operator has to agree again. |
| `--release-bundle-version` | | Version of the official WorkFort release bundle, for usage reports. Only that bundle sets it. |
| `--local-auth` | `false` | Pylon is the OIDC provider of a single-host install (`pylon skills show pylon-local`). |
| `--local-app-port` | `0` | With `--local-auth`: port that serves `ticket` routes at `http://<label>.localhost`, on `--bind` and, if that is `127.0.0.1`, also on `::1`. Uses the key of `local-init --app-gateway` for Combine, and stays off without it. Not with `--app-origin-domain` or `--combine-*`. 0 disables. |
| `--local-app-public-port` | `--local-app-port` | Port at which browsers reach `--local-app-port`, if something forwards it. |
| `--db-path` / `--db` | `$XDG_STATE_HOME/pylon/pylon.db` | SQLite database path. Pylon creates the file and its directory. |
| `--database-url` | | `postgres://` or `postgresql://` URL of a PostgreSQL database to use instead of SQLite (see section 3). Not with `--db-path` or `--local-auth`. Prefer `PYLON_DATABASE_URL` if it holds a password: other users can see command lines. |
| `--bootstrap-admin` | | One-time bootstrap: CSV of super admins that the first start imports as grants: `[user:]<username>`, `sub:<id>`, `mtls:<name>`, `group:<name>`. Ignored with a warning afterwards; see `pylon skills show pylon-admin`. |
| `--mtls-port` | `0` | mTLS listener port on `--bind` (0 disables). |
| `--mtls-addr` | | mTLS listen address, overriding `--bind`/`--mtls-port`. |
| `--mtls-cert`, `--mtls-key` | | PEM server certificate and key (reloaded when the files change). |
| `--mtls-ca-cert` / `--mtls-client-ca` | | CA bundle client certificates must chain to. |
| `--mtls-san-suffix` | | Identify callers by DNS SAN `<name><suffix>` (e.g. `.agents.example.com`); default: certificate CN. |
| `--mtls-issuer-policy-file` | | YAML or JSON file with the accepted issuers of client certificates, each with its class of callers and its revocation list (see *Issuer policies*). Replaces `--mtls-ca-cert` and `--mtls-san-suffix`; Pylon doesn't start with both. Read at startup only, except for the content of each `ca_file`. |
| `--app-origin-domain` | | Deprecated one-time import of the `app_domain` setting (see section 3), as is its older alias `--games-domain`. The setting is the domain for the origins of launched apps and of `ticket` routes; empty disables. Must be unrelated to every other host of the fort, and on another site: `apps.example.com` next to `fort.example.com` is refused. Pylon's own listeners answer 404 for hosts under it. Needs `--combine-url`. |
| `--app-session-ttl` | `12h` | How long a browser may use an app opened through a `ticket` route before it has to be opened again. For a service endpoint at most 12 hours, and only 1 hour without use. |
| `--route-private-addrs` | | Deprecated one-time import of the `route_private_addresses` setting (see section 3), as a comma-separated list: the approved private IP addresses route listeners may bind besides loopback. Public addresses are refused. |
| `--route-network-policies` | | Deprecated: a one-time import of network access policies, as `ref=cidr\|cidr,ref2=cidr` (a bare IP is one address). Copied into the database if it never held a policy; after that the flag is ignored, with a warning, and operators manage policies with `/v1/network-policies` (see Routes). TCP, TLS and UDP routes name a policy in `access.policy_ref`; a route naming one that isn't in the database is `failed`. |
| `--route-secret-file` | | File with the secrets for getting route certificates (see *Route certificates*). Empty: Pylon gets none, and routes that need one stay `pending`. |
| `--route-challenge-addrs` | | Comma-separated `ip:port` addresses, loopback or in `--route-private-addrs`, where Pylon always answers the internal CA's `tls-alpn-01` check; normally port 443 of the address that route names resolve to. |
| `--route-acme-ca-cert` | | CA bundle for the ACME servers, added to the system roots. |
| `--route-upstream-ca-cert` | | CA bundle for the services behind routes with `tls_ca_source` `UPSTREAM_CA_SOURCE_INTERNAL`, and for nothing else. Never mixed with the system roots. Pylon doesn't start if the file is missing or has no certificate. It is read at startup only. Empty: such routes are refused, and stored ones are `failed`. |
| `--route-cert-dir` | | Directory of `<host>.crt` and `<host>.key` files, only for HTTPS and TLS `terminate` routes stored before routes had a `certificate` field. They can be updated without adding one as long as their host stays the same. A renewed pair is used from the next handshake, without a restart; open connections stay. Without a certificate those routes stay `pending`, and a first certificate is picked up at the next route change or restart. |
| `--bundle-dir` | | Static bundles for routes, as `<project_id>/<app_id>/<digest>.tar`; empty refuses static bundle routes. Not used for `ticket` routes, which use `--combine-url`. |
| `--hive-url` | | Hive `https://` URL. Pylon syncs its team directory every 30s to know who belongs to a project and which roles people hold. Without it only operators manage routes and nobody passes `authenticated` ones, except the `--local-auth` user. |
| `--hive-cert`, `--hive-key` | | PEM client certificate and key presented to Hive; required with `--hive-url`. Grant the identity `team:read` in Hive, `usage:read` for usage telemetry, and global `directory:read` (`team: "*"`) for `class: agent` issuer policies (see Issuer policies). |
| `--hive-ca-cert` | | CA bundle for Hive, added to the system roots. |
| `--sharkfin-url`, `--flow-url` | | `https://` URLs of Sharkfin and Flow. Pylon asks them, and Hive, for usage ranges, only while an operator has usage telemetry on. Empty: reports leave those ranges out. Pylon also asks Sharkfin who may see a Live Design preview; without `--sharkfin-url` nobody may, except the `--local-auth` user. |
| `--sharkfin-cert`, `--sharkfin-key`, `--flow-cert`, `--flow-key` | | PEM client certificates and keys presented to them; required with the URL. Grant the identity `usage:read` for the whole fort in Sharkfin and Flow, and in Hive for `--hive-url`. |
| `--sharkfin-ca-cert`, `--flow-ca-cert` | | CA bundles for them, added to the system roots. |
| `--nexus-urls` | | Comma-separated Nexus `https://` URLs, one per node. Pylon lists their VMs at the start, every minute and after each event, and registers the VMs' endpoints (see Endpoints). |
| `--nexus-cert`, `--nexus-key` | | PEM client certificate and key presented to Nexus (read for every new connection); required with `--nexus-urls`. Nexus must allow the identity `GET /v1/vms`, and for Live Design previews `/v1/vms/{id}/endpoints/{name}/proxy/`. |
| `--nexus-ca-cert` | | CA bundle for Nexus, added to the system roots. |
| `--nexus-identities` | | Comma-separated names in Nexus's client certificates, read as for `--mtls-san-suffix`. They may write endpoints with source `nexus` and send events, only on the mTLS listener. A startup option on purpose: the API can't widen it. |
| `--nexus-webhook-secret-file` | | File with the signing secret (`whsec_...`) of Nexus's webhook subscription, read for every event. Without it Pylon takes no events and relies on the listing. Needs `--nexus-identities`, or a name with the source `nexus` in `--endpoint-sources`. |
| `--endpoint-sources` | | Comma-separated `<name>=<source>` pairs, such as `service-starport=starport` (`PYLON_ENDPOINT_SOURCES`). The client certificate with that name, read as for `--mtls-san-suffix`, may write the endpoints of that one source, only on the mTLS listener, and needs no role for it. Several names may share a source. Pylon doesn't start with a malformed pair, a name listed twice or also in `--nexus-identities`, or the source `operator`, which only the `operator` role gives. `nexus` works as in `--nexus-identities`. A startup option for the same reason. |
| `--maintenance-notice-fort-id` | | ID of this fort in signed maintenance notices (`PYLON_MAINTENANCE_NOTICE_FORT_ID`). Pylon accepts only notices for this ID. Empty: it refuses all of them. |
| `--maintenance-notice-keys` | | Comma-separated public keys trusted to sign maintenance notices, as `<key_id>\|<issuer>\|<Ed25519 public key in base64>` (`PYLON_MAINTENANCE_NOTICE_KEYS`). With `\|allow_wildcard` at the end, the key may also sign notices for every fort (`fort_id` `*`). Empty: nobody can publish a notice, not even an operator. Pylon doesn't start with a malformed key or a key ID listed twice. A startup option, so that no role can change whom the fort trusts. How to sign and send: `pylon skills show pylon-admin`, section 12. |
| `--maintenance-notice-senders` | | Comma-separated client certificates, as `mtls:<name>`, that may send signed maintenance notices from the first start on, without a grant (`PYLON_MAINTENANCE_NOTICE_SENDERS`; in Go, `MaintenanceNoticeSenders` of `pkg/embed.Config`, as a list). The name is read as for `--mtls-san-suffix`, and the certificate works only on the mTLS listener. It can do nothing else: every other route that needs authentication answers `403`. Grants and group memberships can neither widen nor remove that; only a start without the entry does. Pylon doesn't start with an entry that is empty, listed twice, also in `--bootstrap-admin`, not an `mtls:` name, or has a `*` or invisible characters, with a name that isn't lowercase or has a dot if names come from a SAN, or without `--maintenance-notice-fort-id` and `--maintenance-notice-keys`. |
| `--combine-url` | | Combine `https://` URL, without `/api`. Combine decides who may open an app and serves the files of static bundles on `ticket` routes, and keeps their app state if it is switched on there. Required for the `app_domain` setting. |
| `--combine-cert`, `--combine-key` | | PEM client certificate and key presented to Combine (read for every new connection); required with `--combine-url`. Grant the identity `bundle:read` and `bundle:act-for-user` in Combine. |
| `--combine-ca-cert` | | CA bundle for Combine, added to the system roots. |

`--local-auth` cannot be combined with `--oidc-issuer`, `--oidc-jwks-url`, `--oidc-client-id` or `--database-url`. Durations must be positive Go durations.

Validation-only mode: with `--oidc-audiences` and without `--oidc-client-id`, Pylon checks tokens as always (signature,
`exp`, `iss` equal to `--oidc-issuer`, `sub`, and `aud` in `--oidc-audiences`), but `GET /api/discovery` has an empty
`client_id` and no scopes, so clients offer no OIDC sign-in. Use it with `--oidc-jwks-url` for an issuer that only
publishes its keys.

## 3. Seeding and the database

Pylon keeps its state in one database, SQLite or PostgreSQL:

- **SQLite** is the default. Keep `--db-path` on persistent storage, such as a mounted volume that the daemon's user can write.
- **PostgreSQL** needs `--database-url` (`PYLON_DATABASE_URL`, config key `database-url`):

  ```sh
  PYLON_DATABASE_URL='postgres://pylon:PASSWORD@db.example.com:5432/pylon?sslmode=verify-full'
  ```

  The database must exist, and the user must be allowed to create tables in it. Percent-encode special characters in the
  password. Pylon logs only the host, port and database name. All state is then in PostgreSQL, so
  `--jwks-cache-file` is refused. The daemon still creates its config and state directories, and writes its log there
  unless `--log-stderr` is set.

Pylon doesn't start if both `--database-url` and `--db-path` (or `--db`) are given, in whatever way, if the URL isn't
valid, or if the database can't be reached: it never falls back to SQLite. At each start it applies the schema
migrations that the database lacks. Instances that share a PostgreSQL database wait for each other then, and for each
other's writes. Nothing copies a SQLite database to PostgreSQL. Single-host installs (`--local-auth`, `local-init`,
`local-secret`) use SQLite only.

Either database also keeps the last JWKS fetched from the OIDC issuer, so that Pylon can start while the issuer is down.
Without stored keys for that issuer and `--oidc-jwks-url`, such a start fails.

The first start on an empty database seeds it from the startup configuration: services, `poll-interval`,
`probe-timeout`, `public-url`, and an `operator` grant for group `agent-operations`. **Later starts ignore those values**; change them
through the management API (`pylon skills show pylon-admin`). If startup services are still given, Pylon logs one warning
that they are ignored.

The runtime settings live in the database and change live, without a restart, with `pylon settings set <key> <value>` or
`PATCH /api/admin/settings`. These flags (also as environment variable or config key) are deprecated one-time imports:

| Flag | Setting |
|---|---|
| `--fort-name` | `fort_name` |
| `--route-private-addrs` | `route_private_addresses` |
| `--app-origin-domain`, `--games-domain` | `app_domain` |

At a start, Pylon copies the flag's value into the database only if that setting was never set there. After that it
ignores the flag, also when the setting was emptied. Each start with such a flag logs one warning per setting that
names the setting and the API: remove the flag. While the setting `public_url` is empty, `app_domain` isn't imported, and
the warning says so (not with `--local-auth`).

Pylon can't find out its own public address. Give it to the first start with `--public-url` (`PYLON_PUBLIC_URL`; a value
that isn't an `https` origin fails that start), or let an operator set it later:
`pylon settings set public_url https://fort.example.com`. Until then, Pylon logs a warning at every start, only operators
can add or enable routes, and `app_domain` can't be set (`pylon skills show pylon-admin`, section 3).

An import that isn't valid fails the start. A stored `app_domain` that no longer fits the startup options (no
`--combine-url`, or related to `public_url`, the issuer or a service) doesn't: launching apps is off, with an error in the log, until
the setting or the options change.

Startup services come from the `services:` list in YAML (`url`, `probe_url`, `health_path`, `name`, `label`, `route`,
`display`, `commands_path`) or from `PYLON_SERVICES`, a CSV of `<url>[|<probe_url>[|<health_path>[|<name>[|<seed_key>]]]]`.

### After a restore at another host name

A restored database still has the addresses of the fort it was dumped from, and starts ignore the new ones in
`PYLON_SERVICES` and `PYLON_PUBLIC_URL`. Run `pylon reconcile-restore` once, after restoring the database and **before
the daemon starts**, with the daemon's environment:

```sh
docker compose run --rm pylon reconcile-restore --dry-run   # shows changes and conflicts, writes nothing
docker compose run --rm pylon reconcile-restore
```

| Flag | Default | Meaning |
|---|---|---|
| `--db-path`, `--database-url` | `PYLON_DB_PATH`, `PYLON_DATABASE_URL` | The restored database, which must exist. The flag of one beats the environment of the other. |
| `--services` | `PYLON_SERVICES`, or `services` in YAML | Services with their new addresses. Each needs a seed key or a name. |
| `--public-url` | `PYLON_PUBLIC_URL` | New `public_url`. Without one, the setting stays. |
| `--oidc-issuer` | `PYLON_OIDC_ISSUER` | Issuer the daemon will start with. Only checked: it is never stored. |
| `--dry-run` | | Write nothing, not even a schema migration. |
| `--map`, `--old-public-url` | | For older databases, see below. |

The first start stores with each service its **seed key** and the addresses it was given. The key is the fifth field of
`PYLON_SERVICES` (`seed_key` in YAML), or else the name, and must stay the same in every environment of the fort. By it,
the command finds the service again, also after an operator renamed it.

- **What changes**: `url` and `probe_url` of those services, and `public_url` if the first start set it. IDs,
  `health_path`, names, services that operators added, grants, themes, routes and all else stay. A given service that is
  not in the catalog is not added; the output notes it.
- **Conflicts**: an address that is neither the seeded nor the new one was changed since, and is not overwritten. The
  result must also pass the rules for hosts: ceremony origins, `app_domain`, routes that forward `Authorization`, and
  enabled routes on the new `public_url`, for all services and the issuer. Otherwise the command lists every conflict,
  writes nothing and exits with 1, also with `--dry-run`. All changes are one transaction.
- **Again**: a second run finds the new addresses, prints `Nothing to change.` and exits with 0.

To get past a conflict, choose an address that fits, or leave a changed service out of `--services`: it keeps its address.

A database seeded by a Pylon that didn't store seed keys, or a service seeded without key and name, says nothing about
where a service came from, and a matching name or host proves nothing. Look up the IDs (the conflicts list them), verify
them, and pass the stored addresses along; the command checks that they are still the same:

```sh
pylon reconcile-restore --old-public-url https://old.example.com \
  --map 'flow=svc_0123456789abcdef|https://old.example.com/flow|http://flow.internal.example.com:8080'
```

`--map` is `<seed_key>=<service_id>|<old_url>[|<old_probe_url>]`, once for each service. After that, the database has the
seed keys, and later restores need neither flag.

## 4. Listeners

- **Main**: `--bind:--port`. Bearer JWT on everything except `GET /v1/health`, `GET /api/discovery` and the
  `--local-auth` OIDC endpoints.
- **mTLS** (optional): same API, authenticated by client certificate; only `GET /v1/health` is exempt. The caller's
  identity is `mtls:<name>` for grants. Setting certificate flags without `--mtls-port`/`--mtls-addr` only logs a warning.
  With `--mtls-issuer-policy-file`, also `GET /v1/health` needs a certificate that passes all checks.
- **Metrics** (optional): `--metrics-addr`, unauthenticated, serves only `GET /metrics`. Keep it on loopback or a
  private network. A bad address fails startup.

### Shared UI

The binary contains the WorkFort UI that Scope shows for this fort, at first the access editor. Signed-in callers get it
on the main and mTLS listeners; there is nothing to configure.

- `GET /api/shared-ui/manifest` says which build it is (`build_id`) and which `@voidable/ui` and `@voidable/theme` it was
  built with. Scope refuses a build made with a newer Voidable than its own: update Scope then.
- `GET /api/shared-ui/builds/{build_id}/{path}` serves its files, only for exactly that `build_id`.
- `404` for the manifest means that Pylon was built without the bundle (log: `built without the shared UI`) or that the
  bundle is broken (log: `shared UI is not available`). Only the shared surfaces are missing then. `mise run build:dev`
  and `mise run build:release` always include it; a plain `go build` includes it after `mise run build:shared-ui`.

### Issuer policies

`--mtls-ca-cert` accepts every certificate under a CA until it expires. `--mtls-issuer-policy-file` accepts only the
issuers it lists, and blocks revoked certificates and disabled agents:

```yaml
issuers:
  - name: agents                      # for the log, /v1/health (public) and metrics
    ca_file: /etc/pylon/agents-ca.crt # the one CA that signs these certificates itself, not the root above it; reloaded
    san_suffix: .agents.example.com   # the DNS SAN <id>.agents.example.com names the caller
    class: agent
    crl_url: https://ca.example.com/agents.crl
    crl_ca_file: /etc/pylon/root.crt  # for crl_url, added to the system roots
    crl_refresh_interval: 1m          # default
    crl_max_age: 24h                  # default: only the list's NextUpdate counts
  - name: operators
    ca_file: /etc/pylon/operators-ca.crt
    san_suffix: .operators.example.com
    class: operator
    allowed_identities: [recovery]
    crl_file: /etc/pylon/operators.crl
```

- **Certificate**: signed directly by a certificate in the `ca_file` of exactly one policy, with the `clientAuth` usage, no wildcard name, and one
  `<id><san_suffix>` name. A CA next to a listed one under the same root doesn't count. A certificate that matches no
  policy, or several, is refused.
- **Class `agent`**: Hive must list `<id>` as an agent with `AGENT_ACCESS_STATE_ACTIVE`. Everything else is refused: disabled,
  no state (an older Hive), not listed, or no answer from Hive for 15 minutes. Needs `--hive-url`; Pylon syncs
  `GET /v1/directory/principals` every 30s. An agent is never treated as a service instead.
  The `--hive-cert` identity must have Hive's **global** `directory:read` capability (`team: "*"`). Without it, Hive (v0.134.0
  and later) answers `200` with an empty list, so Pylon refuses **every** agent certificate with `403`, while the sync
  succeeds and `hive_principals` stays `ok`.
- **Classes `service` and `operator`**: `<id>` must be in `allowed_identities`. They don't depend on Hive, so give
  the people who repair the fort an `operator` identity from a CA of its own.
- **Revocation list** (`crl_url`, `crl_file` or both, DER or PEM): a full RFC 5280 list signed by a certificate in `ca_file`. With both,
  the newest valid one counts. While there is no valid list, or it is past its `NextUpdate` or `crl_max_age` (since it
  was issued), **all** certificates of that issuer are refused. An older list never replaces a newer one. Without
  `crl_url` and `crl_file` revocation isn't checked, and the start logs a warning.
- Pylon checks at the handshake and again for **every request**, before any role: `--bootstrap-admin` and grants never let a
  refused caller in. Grants name `mtls:<id>` whatever the class, so use an ID in one class only.
- To move to another CA, list the old and the new one with the same suffix, and remove the old one later. This needs a restart.
  For a new certificate of the same CA, change its `ca_file` instead (*Rotate an intermediate*).
- An unknown key, an unreadable `ca_file` or two entries with the same CA and suffix stop the start. A missing list doesn't.

#### Rotate an intermediate

Pylon notices a changed `ca_file` at the next handshake or request, without a restart. The file holds 1 to 4 PEM
certificates, all of the **same** CA: every certificate that one of them signed directly passes the policy. Never add the root
or the CA of another policy.

1. Before the new intermediate signs anything, write the old and the new one to `ca_file`:
   `cat old.crt new.crt > ca.tmp && mv ca.tmp agents-ca.crt`. Certificates of both pass.
2. Let the CA sign its revocation list with the new key. The list must cover the certificates of both intermediates, as that of
   one CA with one database does. The numbers may start at 1 again, but the list must not be issued before the one in use.
   What the old key's list revoked stays revoked while the old intermediate is in the file.
3. When the certificates of the old intermediate are renewed and Pylon has the new list, write only the new one to `ca_file`.
   The old certificates are refused at once, also on open connections. A list that the old key signed no longer counts
   then: without one from the new key, **all** certificates of the policy are refused.

Replace the file with a rename, as above. If it is missing, cut off or invalid, the last valid certificates stay in use
and the log warns `issuer CA reload failed`; so deleting the file blocks nobody. At startup such a file stops Pylon. If two
policies with the same suffix come to share a CA, its certificates match both and are refused; a restart fails then.

How long a caller can still send requests, also on open connections (those in progress may take 30s more):

| Change | Blocked after at most |
|---|---|
| Certificate revoked | the CA's time to publish the list, plus `crl_refresh_interval`, plus 10s for the download |
| Revoked, but Pylon can't get the new list | the held list's `NextUpdate`, or `crl_max_age` if sooner |
| Intermediate removed from `ca_file` | the next request |
| Agent disabled in Hive | 40s: 30 until the next sync, 10 for the answer |
| Agent disabled, but Hive doesn't answer Pylon | 15 minutes after the last successful sync |

Failing syncs are logged when they start and then every 15 minutes. `GET /v1/health` reports them as `hive_principals`
and `mtls_crl:<name>`, first as `warning` and as `error` once callers are refused. To get an alert in time, watch
`pylon_hive_principal_sync_failures_total`, `pylon_mtls_crl_failures_total` and
`pylon_mtls_crl_next_update_timestamp_seconds - time()`.

## 5. `GET /v1/health`

Unauthenticated, `Cache-Control: no-store`, computed per request:

| Status | Code | When |
|---|---|---|
| `healthy` | `200` | All checks ok. |
| `degraded` | `218` | A check is `warning`. |
| `unhealthy` | `503` | A check is `error`. |

```json
{
  "status": "healthy",
  "version": "v0.12.0",
  "checks": [
    {"name": "database", "severity": "ok"},
    {"name": "prober", "severity": "ok", "message": "last poll 3s ago"},
    {"name": "hive_directory", "severity": "ok", "message": "last sync 12s ago"},
    {"name": "combine", "severity": "ok", "message": "not called yet"}
  ],
  "services": {"total": 4, "connected": 4}
}
```

- `database`: SQLite or PostgreSQL ping within 2s; failure is `error` (message `ping failed`, detail only in the log).
- `prober`: `warning` when no poll completed for longer than `2 x poll_interval + probe_timeout`.
- `hive_directory` (only with `--hive-url`): `warning` while the team sync fails but the last copy is under 24h old
  (routes with `access.required_role_id` already answer 403 after 15 minutes);
  `error` before the first successful sync (so `503` right after the start) or once the copy is stale.
- `hive_principals` (only with an `agent` issuer policy): `warning` while the sync of agent states fails but the last copy
  is under 15 minutes old; `error` before the first successful sync or once stale, when every agent certificate is refused.
- `mtls_crl:<name>` (one for each issuer policy with a revocation list): `warning` while a source fails but the list in use
  still counts; `error` when there is no list, it is stale or its signer left `ca_file`, and every certificate of that issuer is refused. The message has the
  list's `NextUpdate`. Neither check exists without the mTLS listener, because nothing syncs then.
- `combine` (only with `--combine-url`): result of the most recent call Pylon made to Combine; `ok` with `not called yet`
  before any. A failed call is `warning` (degraded, not `503`) until a later one succeeds. The check itself never calls Combine.
- Empty fields are left out: no `connected` in `services` means `0`.
- `services.connected` counts the services whose last probe connected, without the 3-probe grace of `GET /api/services`.
- `services` is informational: registered services being down **never** affects Pylon's own status.

Use `/v1/health` for container healthchecks and readiness; accept `200` and `218` as live.

## 6. Prometheus metrics

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `pylon_build_info` | gauge | `version` | Always 1. |
| `pylon_service_up` | gauge | `service` | Last probe connected (1) or not (0). Raw: 0 from the first failed probe, while `GET /api/services` keeps `connected: true` until the third in a row. |
| `pylon_database_up` | gauge | | Database answered a ping (1) or not (0). |
| `pylon_poll_last_completed_timestamp_seconds` | gauge | | Unix time the last full poll completed; 0 before the first. |
| `pylon_hive_directory_last_sync_timestamp_seconds` | gauge | | Unix time of the last successful Hive team sync; 0 before the first. Only with `--hive-url`. |
| `pylon_hive_directory_sync_errors_total` | counter | | Failed Hive team syncs. Only with `--hive-url`. |
| `pylon_hive_principal_sync_last_success_timestamp_seconds` | gauge | | Unix time of the last successful sync of agent states; 0 before the first. The `pylon_hive_principal_*` metrics exist only with an `agent` issuer policy. |
| `pylon_hive_principal_sync_fresh` | gauge | | The copy counts (1), or every agent certificate is refused (0). |
| `pylon_hive_principal_sync_failures_total` | counter | | Failed syncs of agent states. |
| `pylon_mtls_crl_last_success_timestamp_seconds` | gauge | `issuer` | Unix time a source last had the current revocation list; 0 before the first. The `pylon_mtls_crl_*` metrics exist only for issuer policies with a list. |
| `pylon_mtls_crl_next_update_timestamp_seconds` | gauge | `issuer` | Unix time the list in use expires (`NextUpdate`); 0 without one. `crl_max_age` can make it stale sooner. |
| `pylon_mtls_crl_fresh` | gauge | `issuer` | The list counts (1), or every certificate of the issuer is refused (0). |
| `pylon_mtls_crl_failures_total` | counter | `issuer` | Refreshes in which a source failed, also when the other one worked. |
| `pylon_route_certificate_expiry_seconds` | gauge | `route_id`, `project_id` | Seconds left until the certificate of an enabled route expires, not a Unix time: compare it with a duration, for example `< 86400` for less than a day. Negative once it has expired. Routes without a certificate have no series. Only with `--route-secret-file`. |
| `pylon_probe_duration_seconds` | histogram | | Duration of service probes. |
| `pylon_probe_errors_total` | counter | `service` | Failed probes (unreachable, bad status, invalid manifest). Counts every failure, also those `GET /api/services` doesn't show. |

Go runtime (`go_*`) and process (`process_*`) collectors are included. `service` is the advertised name, else the
registration ID. `issuer` is the `name` of the issuer policy, else `issuers[<index>]`; a repeated name gets `#2`, `#3`.

## 7. Examples

```sh
pylon daemon --oidc-issuer https://idp.example.com/realms/fort --oidc-client-id workfort-app \
  --bind 0.0.0.0 --db /data/pylon.db --bootstrap-admin group:fort-admins --metrics-addr 127.0.0.1:9464
# Only validate tokens of an issuer without OIDC discovery:
pylon daemon --oidc-issuer https://passport.example.com --oidc-jwks-url https://passport.example.com/v1/jwks \
  --oidc-audiences https://fort.example.com --db /data/pylon.db
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18000/v1/health
```

## Routes

`/v1/routes` implements `pylon.v1` route.proto. Effective members of the Hive team that owns a project manage that project's routes and list its endpoints; operators manage all routes, and only operators manage TCP, TLS and UDP routes, or open a new listener. Members add HTTP/HTTPS routes only on an address and port that an enabled route already uses (403 `forbidden` otherwise), so an operator route comes first. `open` access needs `operator`. A route the caller may not manage answers 404. Routes name upstreams only by ID: the ID of an entry in the endpoint registry (see Endpoints). Overlapping listeners on the same transport are refused (`listener_conflict`), and so are routes on Pylon's own API, mTLS and metrics ports and HTTP, HTTPS and TLS routes on a host another project already uses (any port). An update that only disables or renames a route always works, also when its address, endpoint or host is no longer available to it. Request paths with dot segments or encoded slashes or backslashes get 400 before any route matches (404 on the host of a `ticket` route). HTTPS routes speak HTTP/1.1, and the `Host` header must be the SNI name (421 otherwise). Behind HTTP and HTTPS routes, Pylon speaks TLS to the endpoint when `service_endpoint.protocol` is `https` or the endpoint's URL is `https://`, and plain HTTP otherwise. The endpoint's certificate must then be trusted by Pylon's host and valid for the host in the endpoint's URL (502 otherwise), unless an operator pins another name or the internal CAs on the route with `tls_server_name` (a single label such as `ledger` works too) and `tls_ca_source` (`pylon skills show pylon-admin`, section 3). The protocol doesn't change the port: an `http://` URL without one stays on port 80. Endpoints behind TCP and TLS routes use `tcp://` or `tls://` URLs, behind UDP routes `udp://`. Every TCP or TLS connection and every UDP datagram must come from a network of the route's policy before Pylon contacts the endpoint; others are dropped. A TLS route picks its route by SNI (which never authenticates) and ends TLS with the host's certificate (see *Route certificates*). `listener.tls_mode` `terminate` is the default when unset; only `passthrough` hands the client's TLS stream to the endpoint unread. Behind `terminate`, an unset `service_endpoint.protocol` sends the plain stream; Pylon speaks TLS to the endpoint only when that protocol is `tls` or the endpoint's URL is `tls://`. TCP keeps half-closed streams open in the other direction. Each UDP client address gets its own flow and upstream socket; flows expire after 60 seconds without a datagram (at most 4096 per listener). Removing or changing a raw route closes its connections and flows at once. Changing a network policy closes only those it no longer allows; removing it closes them all and the routes naming it become `failed`.

`access.required_role_id` on an `authenticated` route asks for a Hive role on top of the project: callers without it get 403. It takes the exact ID of the role (`rl_...`), never its name, and holding a child role doesn't count as holding its parent. Pylon reads the roles from the team directory it syncs from Hive every 30 seconds, so a granted or revoked role takes effect with the next sync; Hive must be new enough to list `role_ids` there. Only people hold roles: agents and OIDC clients signed in as themselves always get 403. Everybody gets 403 before the first sync after a start, once Hive hasn't confirmed the copy for 15 minutes (project membership lasts 24 hours), and without `--hive-url`, also with `--local-auth`. It is refused with any other access mode. `admin_only` in a service's manifest protects nothing; it only hides the menu entry.

### Routes on the addresses of services

Clients send users' tokens to the `url` of a service in the catalog (`/api/admin/services`). So only operators decide where a route on the address of a service leads. The sign-in provider (`--oidc-issuer`) and Pylon's own address (the setting `public_url`) count as services here. Project members get 403 `forbidden` for:

- adding or enabling a route on the host of a service's `url` or `probe_url`, whatever its port and path, or moving a route there
- adding or enabling a TCP route on the port of such a URL, unless its host is an IP address that the route doesn't listen on
- changing the listener or upstream of such a route

They can still rename, disable and delete these routes, and change their access. Only operators give an endpoint of source `operator` a new address. Endpoints that Nexus reports follow their VMs.

While `public_url` is empty, any route could be on Pylon's own address. So everyone but operators gets 403 `forbidden` for adding or enabling any route, or changing its listener or upstream, except with `--local-auth`. Setting `public_url` is refused with 409 while enabled routes are on its address.

A route with `access.forward_authorization` passes users' tokens on too, so only operators can set it. It may use an HTTP listener or a plain `http://` endpoint; Pylon then logs a warning that the header travels in plain text (`pylon skills show pylon-admin`, section 3).

Nobody, not even an operator, can put an HTTP or HTTPS route on the host of a ceremony origin (409 `listener_conflict`; `pylon skills show pylon-admin`, section 6). The daemon doesn't start with an `--oidc-issuer` on such a host, or with `--local-app-port` while one is registered under `localhost`.

## Endpoints

`/v1/endpoints` implements `pylon.v1` endpoint.proto: the running services that routes may name, each for one project. An entry belongs to its `source`, and only that source creates, updates and deletes it: operators for `operator`, the certificates of `--nexus-identities` for `nexus`, and those of `--endpoint-sources` for the source given there. A source sees and changes only its own entries, unless its certificate also has a role or project. Members of a project see its entries; to others they are 404 `not_found`.

| Call | Who | Notes |
|---|---|---|
| `POST /v1/endpoints` | source | `{"endpoint":{"source","source_ref","name","project_id","protocol","address":{"host","port"},"roles","state"}}`. 409 `endpoint_exists` if source, source_ref and name are taken. |
| `GET /v1/endpoints?project_id=&source=&source_ref=&limit=&page_token=` | members, operators, source | Newest first. |
| `GET /v1/endpoints/{id}` | members, operators, source | |
| `PATCH /v1/endpoints/{id}` | source | New protocol, address, roles and state; needs the current `base_revision`. |
| `PUT /v1/endpoints/{id}/disabled` | operators | `{"disabled":true}`, for entries of any source. The source can't undo it. |
| `DELETE /v1/endpoints/{id}` | source | Routes that name it stay. |

While an endpoint is stopped, missing, disabled or deleted, its routes stay `active`: HTTP routes answer 503, TCP and TLS routes close the connection, and UDP routes drop the datagrams. They serve again by themselves once the same endpoint is back; a deleted one never returns, because a new entry gets a new ID.

With `--nexus-urls`, every endpoint that a VM with a `project_id` declares gets an entry, except those that only have the role `metrics`. It is available while the VM runs and Nexus publishes an address for it. A VM that moves or restarts keeps its `endpoint_id`. An endpoint that no node lists becomes `missing` once every node answered, or as soon as another VM has its address; it is forgotten after a day unless a route names it or it is disabled. If a node doesn't answer, its endpoints keep their last state.

To have changes picked up at once, subscribe Nexus to `POST /v1/webhooks/nexus` on the mTLS listener for the `vm.*` events. Pylon checks the certificate and the Standard Webhooks signature, and then lists the VMs again; it stores nothing from the event itself. It answers 204, 403 for another certificate or a token, and 401 for a bad signature.

An available HTTP or HTTPS endpoint with the role `ui` is also probed on `/ui/health` (without following redirects) and listed in `GET /api/services` with its `project_id`. Operators can't edit that entry, only disable the endpoint.

`/api/admin/endpoints` is the older API for endpoints of source `operator`, with `{"id","project_id","url"}` and an ID of the caller's choice. Its `DELETE` refuses with 409 while a route names the endpoint.

## Network policies

`/v1/network-policies` implements `pylon.v1` network_policy.proto, for operators only (403 `forbidden` for anyone else). A policy is a name and the networks clients may connect from, as CIDRs or bare IP addresses. Changes are stored in the database and apply at once, without a restart:

| Call | Body | Answer |
|---|---|---|
| `POST /v1/network-policies` | `{"policy":{"name":"lab","source_cidrs":["10.1.0.0/16"]}}` | 201 with the policy at `revision` 1; 409 `policy_exists` if the name is taken. Routes waiting for the name start. |
| `GET /v1/network-policies?limit=&page_token=` | | `policies`, newest first (50 per page, at most 200), and `next_page_token` if there are more. |
| `GET /v1/network-policies/{name}` | | The policy, or 404 `not_found`. |
| `PATCH /v1/network-policies/{name}` | `{"source_cidrs":["10.1.0.0/16","10.2.0.0/16"],"base_revision":1}` | The policy with the complete new list. `base_revision` must be the current revision; otherwise, also when it's missing, 409 `stale_revision`. |
| `DELETE /v1/network-policies/{name}` | | `{}`, also while routes name the policy. |

A missing or invalid field gets 422 `invalid_policy`, with `field` naming it.

### Route certificates

Pylon gets, serves and renews the certificate of every HTTPS and TLS `terminate` route over ACME, one per host name. The route says which CA with `listener.certificate.source`:

- `internal`: the installation's own CA, for names under an internal suffix. Pylon answers its `tls-alpn-01` check on the listeners of HTTPS and TLS routes and on `--route-challenge-addrs`, so the CA must reach the name there on port 443. A route on port 443 needs no challenge address: while it is `pending` its listener is open for that check only and refuses every other connection. Routes on other ports need one.
- `public`: a public CA, with `dns-01`. Off by default (`--public-enabled`). It also needs a DNS provider (see *Public certificates with Route 53*); without one such routes stay `pending`.

Without a certificate a route is `pending`, or `failed` when the CA refuses the name. `status.certificate` has `not_after`, `source` and `last_error`. Pylon renews at two thirds of the lifetime. It tries again after a failure in 1 minute (`public`: 15), then doubling up to an hour, and meanwhile serves the certificate it has.

HTTPS and TLS routes, with `passthrough` too, may only use names under suffixes granted to their project; others get 403 `name_not_allowed`. So does `public` without a grant for it, and always under an internal suffix, because public CAs publish every name. A project may take a limited number of new public names in seven days (429 `name_quota_exceeded`). Removing a grant turns the project's routes with a certificate `failed`; stored `passthrough` routes keep running. An update that keeps the host and the certificate source isn't checked against these rules again, so such routes can still be disabled, renamed or changed otherwise.

Plain HTTP routes, `ticket` ones included, are checked against grants only with `check-http-names`, which is off by default: until then any project can use any host name no other project uses. Turned on, a new HTTP route, or an update that changes the host or turns another kind of route into an HTTP one, gets 403 `name_not_allowed` without a grant. Stored HTTP routes keep running without one, and can still be disabled, enabled, renamed or changed otherwise while they keep their host.

Grant the hosts in use before turning it on, or their projects can't create those routes again:

1. As an operator, list the project and host of every HTTP route, disabled ones too. `GET /v1/routes` has at most 200 per page; repeat with `page_token` while there is a `next_page_token`:

   ```sh
   curl -fsS -H "Authorization: Bearer $TOKEN" "$PYLON_URL/v1/routes?limit=200" | jq -r '
     (.routes[]? | select(.listener.protocol == "ROUTE_PROTOCOL_HTTP") | [.project_id, .listener.match.host] | @tsv),
     (.next_page_token // empty | "more: page_token=" + .)' | sort -u
   ```

2. Grant each project its hosts, or a suffix that covers them and the names it will need. `grant add` replaces a grant of the same project and suffix, so check `grant list` first and repeat `--public` where it has `public`:

   ```sh
   pylon route-certs grant list
   pylon route-certs grant add PROJECT_ID wiki.hosted.example.com
   ```

3. Turn the check on (`--check-http-names=false` turns it off again):

   ```sh
   pylon route-certs settings --check-http-names
   ```

These settings are in the database. Change them through the API, which implements `pylon.v1` certificate_settings.proto for operators only (403 `forbidden` for anyone else) and applies changes at once, without a restart, to stored routes too:

| Call | Body | Answer |
|---|---|---|
| `GET /v1/host-suffix-grants?project_id=&limit=&page_token=` | | `grants`, by project and suffix (50 per page, at most 200), and `next_page_token` if there are more. |
| `PUT /v1/host-suffix-grants/{project_id}/{suffix}` | `{"sources":["internal","public"]}` | The grant. Replaces the sources of one that exists; `["public"]` allows only public certificates. |
| `DELETE /v1/host-suffix-grants/{project_id}/{suffix}` | | `{}`, or 404 `not_found`. |
| `GET /v1/internal-suffixes?limit=&page_token=` | | `suffixes`, sorted, in pages like the grants. |
| `PUT /v1/internal-suffixes/{suffix}` | | The suffix, also if it was marked already. |
| `DELETE /v1/internal-suffixes/{suffix}` | | `{}`, or 404 `not_found`. 422 `invalid_route` with field `suffix` while it protects names from public certificates, see below. |
| `GET /v1/certificate-settings` | | `settings` with their `revision` and `updated_at`. Empty, false and zero fields are left out. |
| `PATCH /v1/certificate-settings` | `{"base_revision":"1","public_names_per_week":5}` | The settings. Fields left out stay as they are. `base_revision` must be the current revision; otherwise, also when it's missing, 409 `stale_revision`. |

The settings are `internal_directory_url`, `internal_eab_key_id`, `public_enabled`, `public_directory_url`, `public_dns_provider`, `public_dns_zone_id`, `public_names_per_week` and `check_http_names`. Values that aren't valid get 422 `invalid_route` with the `field`. The API never takes or shows secrets: they stay in the secret file.

An internal suffix can't be removed, not by an operator or with `pylon route-certs internal remove` either, while a grant with `public` covers names under it that no other internal suffix covers: public CAs publish every name they certify, and that can't be undone. This holds with public certificates turned off too. Take `public` away from the grant first.

`pylon route-certs` makes these calls when `--url` or `PYLON_URL` is set (`pylon skills show pylon-admin`, section 8).

Or change them on the Pylon host with the same commands, without `PYLON_URL` or with `--db-path` or `--database-url`, as the user of the daemon, which follows within 30 seconds. Changed settings get a new `revision` here too, and the same checks apply, except that whoever can write the database needs no role. The commands find it like the daemon does, with `--db-path`, `--database-url` or their environment variables. `grant add` always allows internal certificates; only the API can grant `public` alone:

```sh
pylon route-certs settings --internal-directory https://ca.example.com/acme/pylon/directory --internal-eab-key-id KEY_ID
pylon route-certs internal add hosted.example.com
pylon route-certs grant add PROJECT_ID wiki.hosted.example.com   # --public also allows public certificates
pylon route-certs grant list
pylon route-certs settings --public-names-per-week 5
```

The secret file has one `name=value` per line. Make it readable only by the daemon:

```sh
( umask 077; echo "encryption_key=$(head -c 32 /dev/urandom | base64)" > /etc/pylon/route-secrets )
# If the CA uses External Account Binding, add its HMAC key: internal_eab_hmac=<base64url>
```

#### Public certificates with Route 53

Pylon answers `dns-01` with a TXT record `_acme-challenge.<host>` in a public Route 53 hosted zone. It waits until the zone's name servers have the record, and removes it after the check. It writes no other record. The DNS settings don't turn public certificates on: only `--public-enabled` does.

```sh
pylon route-certs settings --public-dns-provider route53 --public-dns-zone-id ZONE_ID
```

`ZONE_ID` is the bare ID, without `/hostedzone/`, of the zone that holds the granted public suffixes. Pylon signs in only with the instance role of its EC2 host, through the instance metadata service (IMDSv2). It reads no access keys from the environment, files or settings. In a container with its own network, the instance's metadata hop limit must be at least 2. Allow the role only this:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "route53:ChangeResourceRecordSets",
      "Resource": "arn:aws:route53:::hostedzone/ZONE_ID",
      "Condition": {
        "ForAllValues:StringLike": {"route53:ChangeResourceRecordSetsNormalizedRecordNames": ["_acme-challenge.*"]},
        "ForAllValues:StringEquals": {
          "route53:ChangeResourceRecordSetsRecordTypes": ["TXT"],
          "route53:ChangeResourceRecordSetsActions": ["UPSERT", "DELETE"]
        }
      }
    },
    {"Effect": "Allow", "Action": "route53:GetChange", "Resource": "arn:aws:route53:::change/*"}
  ]
}
```

If Pylon can't write the record, `last_error` says so and the daemon's log has the reason. After you fix the role or the settings, the route follows at its next attempt, within an hour.

### Certificate storage and app routes

`encryption_key` encrypts the private keys and ACME account keys in the database. Keep a copy: Pylon doesn't start with another key. Instances sharing a database share certificates, and only one of them orders for a host at a time.

`ticket` routes (`pylon.v1` app_access.proto) need the `app_domain` setting, or on a single computer `--local-app-port` (`pylon skills show pylon-local`); without either they are refused, and stored ones turn `failed`. The host must be exactly one label under that domain and is shared with no other HTTP, HTTPS or TLS route on any port, `path_prefix` must be `/`, and a project has at most one ticket route per static bundle app: update its digest for a new build. Pylon itself serves the launch page and redeem endpoint under `/.well-known/workfort/app-launch/`, and app state under `/.well-known/workfort/app-state/` (only for static bundles launched with a slot, 404 otherwise), and never forwards those paths. Everything else needs the session cookie a redeemed ticket sets, which the upstream never sees. `POST /api/apps/launch` issues a ticket for the route named by `route_id`, or by `project_id` and `app_id`, and returns the launch page's URL on the route's host, which is the same for every user and build. An optional `slot_id` names the one app state slot the app may load and write (400 for a service endpoint); redeem and reload return it, and writes must send it as `grant.slot_id`, or get 404. A ticket works once, on its host, within 60 seconds. Requests other than GET, HEAD and OPTIONS, and WebSocket upgrades, need an `Origin` of exactly `https://<host>` (`http://<host>:<public port>` with `--local-app-port`), so TLS must end at the default port in front of an `http` route and the proxy must keep the `Host` header. A GET or HEAD that another origin causes is refused too, by `Sec-Fetch-Site`, unless it opens a page in a tab; the proxy must pass the `Sec-Fetch-*` headers on.

`/v1/browser-checks` implements `pylon.v1` browser_check.proto, only with `--local-app-port` (404 otherwise): a program finds out whether a browser on this computer can open apps. For the signed-in person (403 `people_only` for machines and certificates); the browser needs no credential, and passing authorizes nothing.

| Call | Body | Answer |
|---|---|---|
| `POST /v1/browser-checks` | `{}` | 201 with the check: `id`, `url` to open in the browser, `state`, `created_at`, `expires_at`. 409 `no_apps` while no app has a route; 429 `rate_limited` while 32 checks run. |
| `GET /v1/browser-checks/{id}` | | The check, or 404 `not_found`, also from 10 minutes after its end and after a restart. |

`state` is `BROWSER_CHECK_STATE_` and `PENDING`, `RUNNING` (the page loaded), `PASSED`, `FAILED` or `EXPIRED` (page not loaded within 15 seconds, or no result within 60, both from creation). `failures` has the reasons: `secure_context`, `cookie_dropped`, `storage_unavailable`, or `not_reached` if the page never loaded.

`/v1/preview-targets` and `/v1/previews` implement `pylon.v1` preview.proto: Live Design previews show a running HTTP and WebSocket server, such as a development server, to one signed-in viewer.

| Call | Who | Answer |
|---|---|---|
| `POST /v1/preview-targets` with `{"local":{"endpoint_id":...}}` or `{"nexus":{"vm_id":...,"endpoint_name":...}}` | Services of the fort and operators | 201 `preview_ref`. 400 `invalid_request` for an endpoint that isn't registered or isn't HTTP, or a name that isn't plain. |
| `DELETE /v1/preview-targets/{preview_ref}` | The same | 204. Ends all previews of it at once. |
| `POST /v1/previews` with `{"preview_ref":...}` and optionally `parent_origin` | People | 201 `preview_id`, `expires_at` (12 hours), and with `parent_origin` also `origin` and the secret `launch_url`. 403 without access, 404 for an unknown ref, 409 `preview_unavailable` for a `parent_origin` without `app_domain`. |
| `DELETE /v1/previews/{id}` | Its viewer, and services of the fort | 204. Ends it at once. |
| Any method, `/v1/previews/{id}/proxy/...` | Its viewer | The target's answer. |

A service of the fort has a client certificate that an issuer policy of the class `service` accepts. Without issuer policies, it is a name in `--endpoint-sources` or `--nexus-identities`; any other needs the operator role.

`parent_origin` must be the origin in `public_url`, or on a single computer that of the app shell. A preview's own origin is `https://<preview_id>.<app_domain>`, or `http://<preview_id>.localhost:<port>` with `--local-app-port`. The proxy that ends TLS for the app domain may send these hosts to Pylon's main listener or to that of an `http` ticket route, must keep the `Host` header, and must pass the `Origin` and `Sec-Fetch-*` headers on. An `https` listener of ticket routes serves them only if one of its certificates is a wildcard for the app domain.

Only `parent_origin` may frame a preview. If the browser drops the preview's cookie in the frame (`cookie_dropped`), open a new preview's `launch_url` in a tab of its own; the tab has no `window.opener`. Another preview can't open a preview at all, and another site can open only the launch page in a tab, else 403 `invalid_request`.

Pylon asks Sharkfin at `POST /api/v1/live-designs/access-check` when a preview is opened, at requests, and every 5 seconds while a request or WebSocket is open. It refuses, and closes what is open, when the answer is no or there is none. `Cookie` and `Authorization` headers never reach the target.

Static bundles on `ticket` routes come from Combine, file by file, not from `--bundle-dir`; the route's digest is Combine's bundle digest. Pylon doesn't check that the build exists when the route is created. Combine checks the signed-in user's access before a ticket is issued and on every file request; without access, or for an unknown build or file, the answer is 404, and 502 when Combine can't be reached or refuses Pylon. Files are streamed with `Range` and `ETag` support, always `no-store`; a download ends only when either side stalls for 60 seconds.

A `ticket` route to a service endpoint opens a project-hosted service in its own browser tab. Only effective members of the project's owning team may open it, by the last Hive sync, as on `authenticated` routes (operators get no exception, and Combine isn't asked); everyone else gets 404 `no_access`, and so does everyone while membership isn't known. Pylon checks at launch, at redeem and on every request, and closes open WebSockets and streams within seconds of the sync that removes the user, or of the end of the session. The session ends after 1 hour without use, and 12 hours after the launch at the latest, or after `--app-session-ttl` if that is shorter. Requests count as use; an open WebSocket only while the browser sends text or binary messages, and other long responses only when they start.

The service must serve a normal web page at `/`: the launch page shows it in a frame of the same origin, so the service must not send `frame-ancestors 'none'` or `X-Frame-Options: DENY`. A UI made only for loading into Scope doesn't work. The service doesn't learn who the user is, and its own cookies should use the `__Host-` prefix, because other apps under the domain can set cookies for it otherwise.

Test play: a launch with a `digest` other than the route's opens that build of the app from Combine without changing the live build. Only effective members of the project's owning team may do so, by the last Hive sync (operators get no exception); everyone else gets 404 `no_access` for any such digest, whether the build exists or not. A member gets 409 `build_not_available` for a removed or unknown build. The build is pinned to the session cookie: the launch page, reloads, files and app state of that session use it, also after the route's digest changes, while sessions without a pin follow the route. Opening the app again without a `digest` goes back to the live build, for all tabs of that browser. A pinned session never falls back: its requests are refused once the build is gone or the user has left the team. Test and live builds share one origin, so each sees the browser storage the other left.

`authenticated` routes admit only effective members of the project's owning team, by OIDC subject (operators get no exception): 401 without a valid token, 403 for anyone else, and the upstream never sees refused requests. Membership comes from the last Hive sync. Nobody is a member before the first sync after a start, or once Hive hasn't confirmed the copy for 24 hours.

Pylon checks this at the start of every request, and every 5 seconds while a request, event stream or WebSocket on an `authenticated` route stays open. When a check fails, Pylon closes the connection to the client and the one to the service, without a WebSocket close frame. Counted from the change itself, an open connection ends within:

| Change | Ends within |
|--------|-------------|
| User removed from the team, or `required_role_id` revoked, while Pylon reaches Hive | about 35 seconds: 30 until the next Hive sync, and 5 until the next check |
| Hive unreachable, route with `required_role_id` | 15 minutes and 5 seconds after the last successful sync |
| Hive unreachable, route without a role | 24 hours and 5 seconds after the last successful sync |
| The bearer token expires (`exp`) | 5 seconds after `exp` |

So clients must reconnect with a fresh token when theirs expires: a new token doesn't extend a connection that is already open.

Deleting or disabling a route, or changing its listener, upstream or access, closes its WebSocket connections at once and gives other requests 5 seconds to finish. Static bundles are cached up to 512 MiB in total; the least recently used go first. A bundle that doesn't match its digest is never served: the route turns `failed` at the first request and Pylon logs it, until the file is replaced.
