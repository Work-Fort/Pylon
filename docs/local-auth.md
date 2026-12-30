# Local sign-in (`--local-auth`)

With `--local-auth`, Pylon is the OpenID Connect provider of a single-user, single-host install, so no external
identity provider is needed. It signs in the one user that `local-init` created, **without asking for a password**.
Instead, the app proves itself with a [client secret](#client-secret).

Read [Accepted risk](#accepted-risk) before you use it.

## Run it

1. Initialize a new database once with `pylon local-init` (see [local-seed-schema.md](local-seed-schema.md)).
   `--issuer` is the address at which the browser reaches Pylon.
2. Start the daemon on the same database:

   ```sh
   pylon daemon --local-auth --db /data/pylon.db
   ```

   `PYLON_LOCAL_AUTH=true` and `local-auth: true` in the config file work too.

In a container, Pylon listens on all interfaces of the container. Publish the port on loopback only:

```sh
docker run -v workfort-pylon-data:/data -p 127.0.0.1:16180:18000 <pylon-image> daemon --local-auth --db /data/pylon.db
```

The issuer, audience, client ID, signing key and user all come from the database. The daemon refuses to start if

- `local-init` did not initialize the database,
- the database has no client secret, because it is from `v0.8.0` or `v0.9.0` (fix it with
  [`pylon local-secret reset`](#replace-the-secret)),
- `--oidc-issuer`, `--oidc-jwks-url` or `--oidc-client-id` is also set, or
- the issuer is not `http(s)://<host>[:<port>]` with a loopback host (`localhost`, `127.0.0.0/8` or `::1`), or has a
  path or a trailing slash.

The other `--oidc-*` flags and `--jwks-cache-file` have no effect. `--oidc-ca-cert` remains the default of
`--probe-ca-cert`.

The local user is always a super admin, whatever the stored grants say.

## Client secret

`local-init` generates a random 256-bit secret. The plaintext exists only in Scope's seed, as `oidc.client_secret`;
Pylon's database holds its SHA-256 hash. The app must keep the secret where agent workers can't read it, and send it
with every token request.

### Replace the secret

If the app loses its copy, or someone else may have read it, create a new one. The daemon may keep running:

```sh
pylon local-secret reset --db /data/pylon.db --secret-out /out/client-secret --owner <uid>:<gid>
```

| Flag | Meaning |
|---|---|
| `--db` | The database that `local-init` created. Any other is refused. |
| `--secret-out` | The file to create. It must not exist, and its directory must. |
| `--owner` | Numeric UID and GID that the file is handed to. Another user's needs root, as for `local-init`. |

The file has mode `0400` and holds only the secret, without a line break. Use it only if the command exits 0, and
delete it once the app has stored the secret. The secret is never printed or logged.

The old secret stops working at once and all refresh tokens are deleted, so the app must sign in again. Tokens that
were already issued stay valid until they expire, for up to an hour. Nothing else changes. If the command fails, for
example because it can't write the file, the old secret and the refresh tokens keep working.

## Endpoints

Except for the client secret at the token endpoint, they need no authentication. They exist only with `--local-auth`,
are not served by the mutual TLS listener and send no CORS headers.

| Endpoint | Answers at |
|---|---|
| `GET /.well-known/openid-configuration` | any address |
| `GET /.well-known/jwks.json` | any address, such as `http://pylon:18000` on the container network |
| `GET /oauth2/authorize` | the issuer's address only (`421` otherwise) |
| `POST /oauth2/token` | the issuer's address only (`421` otherwise) |

`GET /api/discovery` advertises this issuer, the client `workfort-app` and the scopes `openid`, `profile` and
`offline_access`.

Services must be configured with the issuer as the expected `iss` and with an explicit JWKS URL, because a container
can't reach the issuer's loopback address.

**Authorize** accepts only `response_type=code`, `client_id=workfort-app`, the redirect URI
`http://127.0.0.1:16199/auth/callback`, the `openid` scope and PKCE with `S256`. With a wrong client or redirect URI it
answers `400` and never redirects; other errors go to the redirect URI. A code works once, for 60 seconds. A failed
exchange uses it up too.

**Token** requires `client_secret` in the form body (`client_secret_post`) for every grant type. A missing or wrong
secret gets `401 invalid_client`, a repeated one `400 invalid_request`. A secret in the URL or in an `Authorization`
header doesn't count. Pylon checks the secret first, so a caller without it can neither use up a code nor revoke a
sign-in.

It supports `authorization_code` and, if `offline_access` was requested, `refresh_token`. A refresh token works
once, is valid for 30 days and is replaced on every use. Pylon stores only its SHA-256 hash. If a code or a refresh
token is used a second time, all refresh tokens of that sign-in are revoked. Tokens that were already issued stay valid
until they expire.

**ID and access tokens** are RS256 JWTs with a `kid`, valid for one hour:

| Claim | Value |
|---|---|
| `iss` | the issuer |
| `sub`, `preferred_username`, `name` | `human.sub`, `human.username` and `human.display_name` of the seed |
| `aud` | `workfort-local`, which services check, and `workfort-app`, which OpenID Connect requires |
| `azp` | `workfort-app` |
| `iat`, `exp` | time of issue and expiry |
| `nonce` | as sent to authorize; only in the ID token of the first exchange |

## Apps on this computer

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

In a container, where `PYLON_BIND` is `0.0.0.0`, the port listens on all interfaces of the container. **Publish it on
loopback only**, on both addresses:

```sh
docker run -v workfort-pylon-data:/data -p 127.0.0.1:16180:18000 \
  -p 127.0.0.1:16190:17000 -p '[::1]:16190:17000' <pylon-image> \
  daemon --local-auth --db /data/pylon.db --local-app-port 17000 --local-app-public-port 16190
```

Each app has one fixed address: the host of its `ticket` route, which must be one label under `localhost`, use `http` on
`--local-app-port` and have the default bind. Slots and builds of an app share the address.

- The `Host` header must be exactly a known `<label>.localhost`, or that of an open browser check, and the public port. Anything else gets `404`: another
  port, an IP address, bare `localhost` or an unknown label.
- Pylon's other listeners answer `404` for `localhost` and every host under it, the sign-in endpoints included. Use
  `127.0.0.1` for them, also in health checks.
- They answer `403` to requests that come from an app's page, and to writes and WebSocket upgrades with
  `Origin: null`, which browsers send for some requests of app pages.
- The daemon refuses to start if the issuer or a service URL is on `localhost` or under it, because sign-in must stay on
  another site than apps. The admin API refuses such service URLs with `400`. Use `127.0.0.1`.
- The session cookie stays `__Host-`, `Secure`, `HttpOnly` and `SameSite=Strict`. Chrome, Edge and Firefox accept that
  over `http` on these addresses. Safari doesn't, so apps don't run there; there is no weaker fallback.
- Pylon [checks each browser](browser-check.md) before it opens an app in it, and says what is wrong if it fails.
- Pylon sends its key only to the address of Combine that `local-init` stored, which may be plain `http` on the
  container network, and never through a proxy.

## Accepted risk

**Whoever has the client secret can sign in as the local user, who is a super admin.** There is no password, and the
other checks don't identify the caller: a program can send any `Host` header, choose its own PKCE challenge and read the
code from the redirect. The secret keeps out containers that can merely reach Pylon, such as agent workers, and other
operating system users. It does not protect against

- programs that can read the app's copy of the secret, usually everything that runs as the same operating system user,
- anyone who can read Scope's seed volume before it is deleted, or a `--secret-out` file,
- anyone who can read or write Pylon's database, which also holds the signing key and,
  with `--app-gateway`, Pylon's key for Combine, or who controls the container engine,
- containers that can intercept traffic on Pylon's network, because the secret crosses it unencrypted. Run untrusted
  containers without the `NET_RAW` and `NET_ADMIN` capabilities. Docker grants `NET_RAW` by default.

Without the secret, a caller can still request codes. It can't exchange them, but 1000 pending codes block new sign-ins
for up to a minute.

So:

- Never mount the app's secret, a seed of another consumer, Pylon's database or the engine's socket into a worker.
- Never publish the port on anything but loopback, and don't put a reverse proxy in front of it.
- Use `--local-auth` only on a computer that you trust as much as yourself.
