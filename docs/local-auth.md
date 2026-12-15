# Local sign-in (`--local-auth`)

With `--local-auth`, Pylon is the OpenID Connect provider of a single-user, single-host install, so no external
identity provider is needed. It signs in the one user that `local-init` created, **without asking for a password**.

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
- `--oidc-issuer` or `--oidc-client-id` is also set, or
- the issuer is not `http(s)://<host>[:<port>]` with a loopback host (`localhost`, `127.0.0.0/8` or `::1`), or has a
  path or a trailing slash.

The other `--oidc-*` flags and `--jwks-cache-file` have no effect. `--oidc-ca-cert` remains the default of
`--probe-ca-cert`.

The local user is always a super admin, whatever the stored grants say.

## Endpoints

They need no authentication, exist only with `--local-auth`, are not served by the mutual TLS listener and send no
CORS headers.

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

**Token** supports `authorization_code` and, if `offline_access` was requested, `refresh_token`. A refresh token works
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

## Accepted risk

**Any process on the host that can reach the port can sign in as the local user, who is a super admin.** That includes
other operating system users. There is no password, and the checks above don't identify the caller: a program can
choose its own client ID, redirect URI and PKCE challenge, and read the code from the redirect.

The same is true of **every container on Pylon's network**. The `Host` check stops web pages that use DNS rebinding,
but a program can send any `Host` header. Containers that run untrusted code, such as agent workers, can therefore
become the local user if they can connect to Pylon.

So:

- Never publish the port on anything but loopback, and don't put a reverse proxy in front of it.
- Use `--local-auth` only on a computer, and with containers, that you trust as much as yourself.
