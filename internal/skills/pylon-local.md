---
name: pylon-local
description: Set up and run a single-host WorkFort install with Pylon: pylon local-init (database, seed files, flags), pylon daemon --local-auth, and pylon local-secret reset.
---

# Pylon Single-Host Install (local mode)

On a single host, Pylon is both the service registry and the OIDC provider. Three commands are involved:

1. `pylon local-init` once, as root, before the first daemon start.
2. `pylon daemon --local-auth --db <db>` to run.
3. `pylon local-secret reset` to rotate the app's client secret.

`local-init` and `local-secret` log to stderr and never create XDG config/state directories.

## 1. `pylon local-init`

Writes Pylon's database (signing key, local user, admin grant, service registry) and one seed file per consumer at
`<seed-out>/<consumer>/seed.json` (schema `workfort.local-seed/v1`) for each of `--services` and for `scope`.
`--auth-keeper` and `--login-keeper` add one for `auth-keeper` and `login-keeper`.
Re-running on an initialized database changes nothing, except with `--app-gateway` (see below). Seeds are mode `0400` in `0500` directories owned by
the consumer's UID/GID.

| Flag | Required | Meaning |
|---|---|---|
| `--db` | yes | SQLite database path. |
| `--seed-out` | yes | Directory that receives `<consumer>/seed.json`. |
| `--issuer` | yes | Token issuer: Pylon's **host-published** URL, loopback only, no path or trailing slash (e.g. `http://127.0.0.1:16180`). |
| `--jwks-url` | yes | JWKS URL on the **container network** (e.g. `http://pylon:18000/.well-known/jwks.json`). |
| `--user-name` | yes | OS account name; normalized to `[a-z][a-z0-9-]*`, at most 63 chars. |
| `--user-display-name` | no | Display name (default `--user-name` as given). |
| `--services` | yes | Comma-separated subset of `sharkfin, hive, flow, combine`. |
| `--service-url` | per service | `<service>=<url>` advertised to clients (host-published port). |
| `--probe-url` | per service | `<service>=<url>` probed by Pylon on the container network. |
| `--peer-url` | per service except flow | `<service>=<url>` Flow uses to mint keys. |
| `--peer-url flow=<url>` | no | Lets Hive start and stop agent runtimes on Flow: seeds one `flk_` key as Flow's `hive` identity (role `agent-runtime`) and as Hive's `peers.flow`. Needs `hive` and `flow` in `--services`, and Flow `v0.90.0` or later (`v0.89.0` and older refuse to start). No `--worker-scopes flow=`. |
| `--worker-scopes` | per service except flow | `<service>=<scope,...>` of worker keys Flow mints. |
| `--owner` | per consumer | `<consumer>=<uid>:<gid>` for `pylon`, `scope` and each service; also `auth-keeper` with `--auth-keeper`, and `login-keeper` with `--login-keeper`. |
| `--auth-keeper` | no | Boolean. Seeds one `hvk_` key as Hive's `auth-keeper` identity (role `auth-keeper`, limited by Hive to `account:keep`) and as `peers.hive` in `auth-keeper/seed.json`. Needs `hive` in `--services` and `--owner auth-keeper=<uid>:<gid>`. |
| `--login-keeper` | no | Boolean, independent of `--auth-keeper`. Seeds a second `hvk_` key, different from the auth keeper's, as Hive's `login-keeper` identity (role `auth-keeper`) and as `peers.hive` in `login-keeper/seed.json`. Needs `hive` in `--services` and `--owner login-keeper=<uid>:<gid>`. The orchestrator sets `HIVE_DEFAULT_LOGIN_KEEPER=login-keeper` on Hive (`v0.70.0` and older ignore it). |
| `--app-gateway` | no | Boolean. Gives Pylon a `cbk_` key of its own for Combine, so that it can serve hosted web apps: saved in Pylon's database with the URL of `--peer-url combine=`, and seeded as Combine's `pylon` identity (role `app-gateway`, limited by Combine to `bundle:read` and `bundle:act-for-user`). Needs `combine` in `--services` and Combine `v0.54.0` or later. `--arcade` is a deprecated alias. |

Paired flags must name every expected service exactly once (only `--peer-url flow=` is optional); unknown or duplicate entries are rejected.

Give `--auth-keeper` or `--login-keeper` only with Hive `v0.60.0` or later: `v0.59.0` and older (including `v0.58.0`) refuse the
seed and don't start. A keeper doesn't import its seed. The orchestrator copies each key once into that keeper's
private state volume (`0600`, readable by the keeper's user, passed as `HIVE_TOKEN_FILE`), never into the share that
agents mount, and then deletes the seed volume as usual.

### Adding `--app-gateway` to an existing install

1. Stop Pylon and Combine. Run `pylon local-init` as root with the usual flags, `--app-gateway` and an **empty**
   `--seed-out`.
2. Start Combine with `<seed-out>/combine` mounted at `/seed`, and delete it once Combine is healthy.

This adds the key to Pylon's database only if it is missing, and changes nothing else there. It writes only
`combine/seed.json`, with `"update": true` and just the `pylon` identity. An initialized Combine adds that identity or
replaces the key that a seed gave it, and ignores the rest. It applies each key once, so a key that the owner removed
stays removed. An uninitialized Combine refuses an update seed.

Every run writes the saved key again, so repeat an interrupted run. A first-setup seed that is still in `--seed-out` is
never replaced: the run changes nothing if that seed has the key already, and fails otherwise.

Combine `v0.53.0` and older don't start with this role on a new install, and ignore an update seed.

Seed import rules for consumers (first start only, version gate, `service` must match, refuse to start without
policy) are documented in the repository's `docs/local-seed-schema.md`.

## 2. `pylon daemon --local-auth`

```sh
pylon daemon --local-auth --db /data/pylon.db
```

Also `PYLON_LOCAL_AUTH=true` or `local-auth: true` in the config file. Issuer, audience (`workfort-local`), client ID
(`workfort-app`), signing key and user come from the database. The daemon refuses to start when the database was not
initialized by `local-init`, has no client secret, `--oidc-issuer`/`--oidc-jwks-url`/`--oidc-client-id` is also set, or the issuer is
not a loopback `http(s)://<host>[:<port>]`. Other `--oidc-*` flags and `--jwks-cache-file` are ignored.

Extra public endpoints (main listener only, not mTLS):

| Endpoint | Notes |
|---|---|
| `GET /.well-known/openid-configuration` | Any address. |
| `GET /.well-known/jwks.json` | Any address; services fetch it on the container network. |
| `GET /oauth2/authorize` | Issuer address only (`421` otherwise). Code + PKCE `S256`, client `workfort-app`, `openid` scope. |
| `POST /oauth2/token` | Issuer address only. Requires `client_secret` in the form body for every grant. |

Tokens are RS256 JWTs valid one hour; refresh tokens (with `offline_access`) are single-use and valid 30 days. The
local user is always a super admin. The setting `public_url` isn't needed here: routes and `app_domain` work without it,
and Pylon logs no warning.

In a container, publish the port on loopback only (e.g. `-p 127.0.0.1:16180:18000`) and never behind a reverse proxy.

### Apps on this computer

Apps on a single computer have addresses like `http://<label>.localhost:<port>`, with the same tickets, cookie and access
checks as on a fort. This is off until you do both:

1. Give Pylon its key for Combine with `pylon local-init --app-gateway`. Without the key, the daemon logs a warning
   and apps stay off.
2. Start the daemon with a port for apps:

   ```sh
   pylon daemon --local-auth --db /data/pylon.db --local-app-port 17000
   ```

| Flag | Meaning |
|---|---|
| `--local-app-port` | The port that serves apps, and nothing else. Only with `--local-auth`, and not with `--app-origin-domain` or the `--combine-*` flags. |
| `--local-app-public-port` | The port in the browser's address bar, if something forwards it to `--local-app-port`. Default: the same port. |

The port listens on the address of `--bind`. With the default `127.0.0.1` it also listens on `::1`, because most browsers
try IPv6 first; if either address is taken, the route is `failed` and the app doesn't open.

In a container (`--bind 0.0.0.0`) it listens on all interfaces of the container, so **the published port must stay on
loopback**: `-p 127.0.0.1:16190:17000 -p '[::1]:16190:17000'` with `--local-app-port 17000 --local-app-public-port 16190`.

Create one `ticket` route per app with host `<label>.localhost`, protocol `http`, port `--local-app-port` and the default
bind. All slots and builds of the app share that address. Requests need exactly that host and the public port (`404`
otherwise). Other Pylon listeners answer `404` for `localhost` and hosts under it, so use `127.0.0.1` in health
checks, and `403` to requests from app pages. The daemon refuses to start if the issuer or a service URL is on
`localhost`, and the admin API answers `400` to such service URLs. Safari can't open these apps, because it drops their cookie.

Before a browser opens its first app, Pylon checks it at a random `pylon-check-<random>.localhost` address, and doesn't open
the app if it fails. To check a browser without opening an app, open `/.well-known/workfort/browser-check/` on Pylon's
main address (`127.0.0.1`); at least one app must have a route. A program can begin a check and read its result with
`/v1/browser-checks` (`pylon skills show pylon-daemon`, Routes). See `docs/browser-check.md` in the repository.

## 3. `pylon local-secret reset`

The client secret is 32 random bytes; only Scope's seed holds the plaintext (`oidc.client_secret`), Pylon stores its
SHA-256. If it is lost or exposed:

```sh
pylon local-secret reset --db /data/pylon.db --secret-out /out/client-secret --owner <uid>:<gid>
```

All flags are required. `--secret-out` must not exist (its directory must). The file is mode `0400` with only the
secret, no newline. Use it only if the command exits 0, and delete it after the app stores the secret. The old secret
stops working at once (also in a running daemon) and all refresh tokens are revoked.

## 4. Security

Whoever holds the client secret can sign in as the local super admin. Never mount the secret, another consumer's
seed, Pylon's database or the container engine socket into an agent worker; never print or log the secret. Full
threat model: `docs/local-auth.md` in the repository.
