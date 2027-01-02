---
name: pylon-admin
description: Manage a running Pylon over HTTP: roles (operator, super_admin, fort_icon, certificate_renewal, maintenance_notice), /api/admin/services (CRUD, probe, ?wait), /api/admin/settings, update notices (/api/admin/update-notices), usage telemetry (/api/admin/telemetry), fort theme (/api/theme, /api/admin/theme), the fort's custom icon (/api/fort-icon), hardware-key ceremony origins (/api/admin/ceremony-origins), approved app catalogs (/api/catalog-sources, /api/admin/catalog-sources), how to renew the CA certificates (/api/admin/certificate-renewal), signed maintenance notices (/api/admin/maintenance-notices), /api/admin/policy grants and groups, and the CLI for routes, network policies, endpoints and route certificates (/v1/routes, /v1/network-policies, /v1/endpoints, /v1/certificate-settings, /v1/host-suffix-grants, /v1/internal-suffixes).
---

# Pylon Management API

All routes need authentication (bearer JWT, or client certificate on the mTLS listener). Requests and responses are
JSON; request bodies are strict (unknown fields and trailing data are `400`), at most 1 MiB.

## 1. Roles

| Role | Can |
|---|---|
| none | Read `GET /api/services`, `GET /api/theme`, `GET /api/fort-icon` and `GET /api/catalog-sources`. |
| `fort_icon` | Also change the fort icon (section 11), and nothing else: every `/api/admin/*` route answers `403`. |
| `certificate_renewal` | Also `GET` and `PUT /api/admin/certificate-renewal` (section 10), and nothing else: its `DELETE`, every other `/api/admin/*` route and changing the fort icon answer `403`. |
| `maintenance_notice` | Only `PUT /api/admin/maintenance-notices/{id}` (section 12), with a payload signed by a trusted key. A caller with this role and no other can't even read: every other route that needs authentication answers `403`. |
| `operator` | Manage everything: services, all settings, the theme, the fort icon, ceremony origins, catalog sources, the certificate renewal descriptor, routes, endpoints, host names and certificates, and policy (grants and groups) except for `super_admin`. |
| `super_admin` | The same, and grant and revoke `super_admin`, also by changing the members of a group that has it. Nothing else needs this role. |

A caller has all the roles granted to its user (`preferred_username` or `sub:<id>`), its mTLS name, or its
groups (token `groups` claim plus Pylon group memberships). With `--local-auth` the local user is always super admin.
A new database grants `operator` to group `agent-operations`.

`--bootstrap-admin` is a one-time bootstrap: the first start imports its entries as `super_admin` grants (also the
first start after upgrading from a version where they were permanent, so keep the option for that start). Later starts
ignore it and log a deprecation warning. After the import, manage super admins only through section 5.

Errors: `{"error": "..."}` with `400` (validation), `401`, `403 forbidden`, `404`, `409` (conflict, or removing the
last super admin), `429` (too many active maintenance notices), `500`.

Bodies are `workfort.pylon.v1` types. Answers leave out empty fields (`""`, `false`, `0`, `[]`), so an empty list answers
`{}`; only the probe result writes them. An unknown key in a request is `400`.

## 2. Services (`operator`)

| Method & path | Body | Answer |
|---|---|---|
| `GET /api/admin/services` | | `200 {"services":[ServiceRecord...]}` |
| `POST /api/admin/services[?wait=true]` | service | `201` ServiceRecord |
| `GET /api/admin/services/{id}` | | `200` ServiceRecord |
| `PUT /api/admin/services/{id}[?wait=true]` | service (full replace) | `200` ServiceRecord |
| `DELETE /api/admin/services/{id}` | | `204` |
| `POST /api/admin/services/probe` | `{url, probe_url, health_path}` | `200` probe result |

Clients send users' tokens to these addresses, so only operators decide where a route on the address of a service leads
(`pylon skills show pylon-daemon`, Routes). A `url` or `probe_url` on the host of a route with
`access.forward_authorization` gets `409`, also while that route is disabled.

Service body: `name`, `url` (required, absolute `http(s)` without credentials), `probe_url` (same rules, optional),
`health_path`, `label`, `route`, `display`, `commands_path` (validated, see `pylon skills show pylon-ui-health`).
With `--local-app-port`, URLs on `localhost` or under it get `400`: use `127.0.0.1`.
ServiceRecord adds `id`, `created_at`, `updated_at`.

Writes apply to the live registry at once. Without `?wait` the poller probes asynchronously; with `?wait=true`
(any Go boolean) the new target is probed before the response, so a following `GET /api/services` already shows its
manifest.

After restoring the database at another host name, don't move the seeded services one by one: before the daemon starts,
`pylon reconcile-restore` changes their `url` and `probe_url`, and a seeded `public_url`, in one transaction. A service or
`public_url` that was changed here since is a conflict there, and is never overwritten; the name, label and other fields
can differ. Services created here are never touched (`pylon skills show pylon-daemon`, section 3).

`POST /api/admin/services/probe` dry-runs one probe without touching the catalog: needs `url` or `probe_url` and
returns `{probe_url, connected, ui, status_code?, manifest?, error?}`.

```sh
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  'http://127.0.0.1:18000/api/admin/services?wait=true' \
  -d '{"name":"hive","url":"https://hive.example.com","probe_url":"http://hive:8080"}'
```

The same with the CLI. Sign in as in section 3, but the flag for the daemon's address is `--pylon-url`, because `--url`
is the service's. `update` reads the service first and changes only the given fields. `--json` prints the API's answer.

```sh
pylon services list
pylon services get svc_4c1d
pylon services create --name hive --url https://hive.example.com --probe-url http://hive:8080 --wait
pylon services update svc_4c1d --label Hive --route /hive
pylon services delete svc_4c1d
pylon services probe --url https://hive.example.com
```

## 3. Settings (`operator`)

Bodies are `pylon.v1` `Settings` and `PatchSettingsRequest` (settings.proto). They live in the database; the flags of
the same settings are deprecated one-time imports (`pylon skills show pylon-daemon`, section 3).

| Setting | Meaning |
|---|---|
| `fort_name` | Display name in `/api/discovery`. May be empty. |
| `poll_interval`, `probe_timeout` | Positive Go durations, such as `10s`. |
| `route_private_addresses` | Private IP addresses of this host that route listeners may bind besides loopback. Empty: loopback only. |
| `app_domain` | Domain of the hosts of `ticket` routes, such as `apps.example`. Empty turns launching apps off. Needs `public_url` and `--combine-url`, must be on another site than `public_url`, the issuer and every service, and can't be set with `--local-app-port`. |
| `public_url` | Where people and clients reach Pylon: an `https` URL without path (not even `/`), query, fragment or credentials, such as `https://fort.example.com`; a port is allowed. Pylon protects its host like that of a service. |

`GET /api/admin/settings` -> `{"fort_name":"...","poll_interval":"10s","probe_timeout":"5s","route_private_addresses":["10.20.0.5"],"app_domain":"apps.example","public_url":"https://fort.example.com"}`,
without the empty ones.

`PATCH /api/admin/settings` with any subset; the answer is all settings after the change. An absent field is unchanged.
The address list is replaced as a whole and wrapped in a message: `{"route_private_addresses":{"addresses":["10.20.0.5"]}}`,
and `{"route_private_addresses":{}}` empties it. If any value isn't valid, the answer is `400` and nothing changes.

**Set `public_url` right after the installation (or give the first start `--public-url`) or the upgrade.** While it is empty, Pylon doesn't know its own address
and logs a warning at every start. Then:

- `app_domain` can't be set (`400`). A stored one keeps working.
- Only operators can add or enable a route, or change its listener or upstream (`403`). Project members can still rename, disable and delete routes, and stored routes keep working.
- No route can have `access.forward_authorization` (`403`), and stored ones are `failed`.

`409` when setting `public_url` means that enabled routes are on its address; the message lists their IDs. Disable or
delete them, and set it again. Enabling one after that needs `operator`. Emptying `public_url` while `app_domain` is
set gets `400`, and while a ceremony origin (section 6) is registered `409`. So does putting `public_url` or `app_domain`
on the host of one. With `--local-auth`, none of the limits for an empty `public_url` apply.

Changes apply at once, without a restart. A change of `route_private_addresses` or `app_domain` checks the stored routes
again: a route on an address that is no longer approved, or on a host outside the domain, stops serving and gets status
`failed` with the reason, and serves again once it fits.

The same with the CLI, which prints `key=value` lines:

```sh
export PYLON_URL=http://127.0.0.1:18000   # the default
export PYLON_TOKEN=...                    # or --token-file; or --cert, --key and --ca-cert at the mTLS listener
pylon settings get                        # or: pylon settings get app_domain
pylon settings set route_private_addresses 10.20.0.5,10.20.0.6
pylon settings set public_url https://fort.example.com
pylon settings set app_domain ""
```

### Update notices (`operator`)

Off by default, and independent of usage telemetry.

| Method & path | Body | Answer |
|---|---|---|
| `GET /api/admin/update-notices` | | `200 {"settings":{"update_notices_enabled":true,"last_checked_at":"...","latest_available_version":"v1.2.3","security_advisory_url":"https://example.com/advisories/1","destination_origin":"https://releases.example.com","destination_revision":"..."}}`, without the empty ones |
| `PATCH /api/admin/update-notices` | `{"update_notices_enabled":true,"expected_destination_revision":"..."}` | same, after the change; `{}` changes nothing. The revision is optional: see "Destination" below for it, `400` and `409` |
| `PATCH /api/admin/update-notices` | `{"update_notices_enabled":false}` | same. Needs no revision |

While on, Pylon reads the feed of `--release-feed-url` at once and then daily, without saying anything about the fort. It
follows redirects only within `destination_origin`.
Without that flag both routes answer `404` and Pylon never checks. If Pylon starts without the flag or with another URL than
the notices were turned on for, it turns them off and forgets the last check: turn them on again, also if the old URL is
back, and once after the upgrade from v0.54.0 or older. A feed that is down doesn't do that.

`security_advisory_url` is there only if an advisory affects the running version. Turning the notices off cancels a running check; while off, Pylon sends nothing.

The same with the CLI. Sign in as in section 3. `enable` reads the current `destination_revision` first, unless you give
the one that a person saw. `--json` prints the API's answer.

```sh
pylon update-notices get
pylon update-notices enable                                  # or: --expected-revision <destination_revision>
pylon update-notices disable
```

### Usage telemetry (`operator`)

Off by default. Turn it on only when a person who runs the fort asked for that and saw the preview.

| Method & path | Body | Answer |
|---|---|---|
| `GET /api/admin/telemetry` | | `200 {"settings":{...}}`: `enabled`, `consent_version`, `consented_at`, `preview` (the report as it would be sent now; an example if `preview_is_example`), `last_sent_at`, `last_sent_report`, `available_consent_version`, `destination_origin`, `destination_revision`, without the empty ones |
| `PATCH /api/admin/telemetry` | `{"enabled":true,"consent_version":1,"expected_destination_revision":"..."}` | same, after the change. `consent_version` must be `available_consent_version`; the revision is optional; `400` and `409` change nothing |
| `PATCH /api/admin/telemetry` | `{"enabled":false}` | same. Needs no revision. Deletes the install ID, the consent and what was last sent |

While on, Pylon posts one report a week to `--telemetry-url`, the first a week after the consent. It has ranges of agents,
chat senders and work item activity, versions, the names of connected WorkFort services and a random install ID, and no
other names, messages or exact counts. A range is missing if Pylon couldn't get it: check `--hive-url`, `--sharkfin-url`,
`--flow-url` and the `usage:read` grant in each service. While off, Pylon asks no service and sends nothing.

Without `--telemetry-url` both routes answer `404`. The consent is only for the URL that was configured when it was given: if
Pylon starts without the flag or with another URL, it deletes the consent, the install ID and what was last sent. A person
has to agree again, also if the old URL is back, and once after the upgrade from v0.54.0. A receiver that is down doesn't do
that.

The same with the CLI. `get` prints the preview as `preview.*` lines: show it, and `destination_origin`, to the person
first. `enable` agrees to `available_consent_version` and the current `destination_revision`, unless you give the ones
that the person saw. `--json` prints the API's answer.

```sh
pylon telemetry get
pylon telemetry enable --consent-version 1 --expected-revision "$REVISION"   # what the person saw
pylon telemetry enable                                                       # the current ones
pylon telemetry disable
```

### Destination of update notices and telemetry

`destination_origin` is where Pylon would connect, such as `https://example.com:8443`, without the path or query string of
the configured URL. `destination_revision` is random, separate for the two features, and new whenever the configured URL
changes, also if an earlier one comes back.

`expected_destination_revision` is optional. Without it, Pylon turns the feature on for whichever URL is configured. If a
person confirmed a `destination_origin` that you showed them, send the `destination_revision` of the same answer with it, so
that Pylon refuses if the destination changed since:

- `400`: the revision is empty, or the request is invalid in another way. A request that doesn't turn a feature on must not
  have one.
- `409`: you sent a revision, and it isn't the current one: the destination changed after the `GET`. Get the
  settings again and ask the person again about the new origin. Never retry by yourself with the new revision.

### Routes that forward `Authorization` or keep the host (`operator`)

Two fields of `/v1/routes`, both off by default, for an app that signs its callers in itself:

- `access.forward_authorization`: passes the client's `Authorization` header on. Only operators can set it, and only
  on an HTTP or HTTPS route (never `passthrough`) with `open` access to a `service_endpoint`. The route needs a host that
  nothing else uses: no other route, service, sign-in provider or ceremony origin, not Pylon's own, and not related to
  `app_domain`. On an HTTP listener, or with a plain
  `http://` endpoint other than `127.0.0.1` or `::1`, others on the network can read the header: Pylon serves the route and
  logs a warning.
- `upstream.service_endpoint.preserve_host`: sends the route's own host (and a port other than the default) as `Host` and
  `X-Forwarded-Host`, on HTTP and HTTPS routes. Whoever may change the route may set it.

Never send a WorkFort token to the host of such a route: the app gets it. An older Pylon ignores both fields, so read the
route back before sending traffic to it:

```sh
curl -fsS -H "Authorization: Bearer $TOKEN" http://127.0.0.1:18000/v1/routes/$ROUTE_ID \
  | jq '.route | {forward: .access.forward_authorization, preserve: .upstream.service_endpoint.preserve_host}'
```

Status codes and the exact headers are in `docs/http-status-codes.md`.

### Routes that pin the service's TLS identity (`operator`)

Two fields of `upstream.service_endpoint` in `/v1/routes` say which certificate Pylon accepts from the service. They need
an explicit `protocol`: `ROUTE_PROTOCOL_HTTPS` behind HTTP and HTTPS routes, `ROUTE_PROTOCOL_TLS` behind TCP and TLS
routes, and never `passthrough` (`422` otherwise).

- `tls_server_name`: the name the certificate must have, such as `ledger-7f3a.upstream.example`, or a single label such as
  `ledger` or `localhost`. Use one that only this installation of the service has.
- `tls_ca_source`: `UPSTREAM_CA_SOURCE_INTERNAL` trusts only the CAs in `--route-upstream-ca-cert`, and needs a
  `tls_server_name`. The certificate must have that exact DNS name, not a wildcard.

```json
"service_endpoint": {"endpoint_id": "ep_ledger", "protocol": "ROUTE_PROTOCOL_HTTPS",
  "tls_server_name": "ledger-7f3a.upstream.example", "tls_ca_source": "UPSTREAM_CA_SOURCE_INTERNAL"}
```

Only operators create, change, disable or delete a route with a `tls_server_name` or the internal CAs (`403` for the
project's members). An update replaces the whole upstream, so leaving
the fields out removes them. Moving the endpoint keeps them: the service at the new address must prove the same name.

An older Pylon ignores both fields, so read the route back before sending traffic to it:

```sh
curl -fsS -H "Authorization: Bearer $TOKEN" http://127.0.0.1:18000/v1/routes/$ROUTE_ID \
  | jq '.route.upstream.service_endpoint | {tls_server_name, tls_ca_source}'
```

A route that is `failed` because Pylon has no internal CAs needs `--route-upstream-ca-cert` and a restart. With `502`,
the log says why the certificate was refused.

## 4. Fort theme

An opaque JSON object (at most 16 KiB) that Scope applies; Pylon never interprets it.

| Method & path | Role | Answer |
|---|---|---|
| `GET /api/theme` | any authenticated | `200` stored object, or `204` when unset |
| `GET /api/admin/theme` | `operator` | same |
| `PUT /api/admin/theme` | `operator` | `200` compacted object; `400` if not a single JSON object; `413` if too large |
| `DELETE /api/admin/theme` | `operator` | `204` (idempotent) |

The same with the CLI. Sign in as in section 3. `--json` prints the API's answer, which is nothing when unset.

```sh
pylon theme get
pylon theme set --file theme.json      # or - for standard input
pylon theme delete
```

## 5. Policy (`operator`; changes of who has `super_admin`: `super_admin`)

Operators list all grants and groups, create and delete `operator`, `fort_icon`, `certificate_renewal` and `maintenance_notice` grants, and change the members of groups. Only a
`super_admin` can (`403 forbidden` for operators):

- create or delete a grant with the role `super_admin`
- add or remove a member of a group that has a `super_admin` grant

| Method & path | Body | Answer |
|---|---|---|
| `GET /api/admin/policy/grants` | | `200 {"grants":[...],"bootstrap_admins":[...]}` |
| `POST /api/admin/policy/grants` | `{principal_type, principal, role}` | `201` grant |
| `DELETE /api/admin/policy/grants/{id}` | | `204` |
| `GET /api/admin/policy/groups` | | `200 {"members":[...]}` |
| `POST /api/admin/policy/groups/{group}/members` | `{principal_type, principal}` | `201` member |
| `DELETE /api/admin/policy/groups/{group}/members/{principal}?principal_type=<t>` | | `204` |

- `principal_type`: `user`, `mtls` or (grants only) `group`. A redundant `group:`/`mtls:` prefix is stripped.
- User principals are a username or `sub:<id>`.
- `role`: `operator`, `super_admin`, `fort_icon` (only the fort icon, section 11), `certificate_renewal` (only reading and
  replacing the certificate renewal descriptor, section 10) or `maintenance_notice` (only sending signed maintenance
  notices, section 12).
- Removing the last super admin grant or membership is refused with `409`, except with `--local-auth`. A group counts
  only if it has a member stored in Pylon.
- `bootstrap_admins` lists only super admins without a grant: the local user with `--local-auth`, otherwise nobody.

The same with the CLI. Sign in as in section 3. `--json` prints the API's answer.

```sh
pylon policy grants list
pylon policy grants create --type user --principal alice --role operator
pylon policy grants create --type mtls --principal designer --role fort_icon
pylon policy grants create --type mtls --principal renewer --role certificate_renewal
pylon policy grants create --type mtls --principal announcer --role maintenance_notice
pylon policy grants delete grt_4c1d
pylon policy groups list
pylon policy groups add-member admins --type user --principal alice
pylon policy groups remove-member admins alice --type user
```

A Go client for the routes of sections 2 to 5, 10 and 11 is in `github.com/Work-Fort/Pylon/client/go`.

## 6. Ceremony origins (`operator`)

The isolated `https` origins on which people use a hardware key (`pylon.v1` ceremony_origin.proto). Every signed-in caller
and every service with a client certificate reads the current ones in `GET /api/services`.

| Method & path | Body | Answer |
|---|---|---|
| `GET /api/admin/ceremony-origins` | | `200 {"ceremony_origins":[...]}`, by ID |
| `GET /api/admin/ceremony-origins/{id}` | | `200 {"ceremony_origin":{...}}` |
| `POST /api/admin/ceremony-origins` | `{id, origin, rp_id}` | `201 {"ceremony_origin":{...}}` |
| `PUT /api/admin/ceremony-origins/{id}` | `{origin, rp_id, expected_revision}` | `200 {"ceremony_origin":{...}}` |
| `DELETE /api/admin/ceremony-origins/{id}` | `{expected_revision}` | `200 {}` |

- `id`: `[a-z0-9][a-z0-9_-]{0,63}`. `origin`: `https://<host>[:<port>]` with a lowercase host name, not an IP address, and
  without `:443`, path, query, fragment or credentials. `rp_id`: exactly the host name in `origin`, never a parent domain.
- `revision` is a JSON string. Every create, update and delete takes the next number of one counter for the whole fort, so
  a revision is never used twice, also not when an ID is deleted and registered again.
- `expected_revision` is the `revision` you read. Without it, or without a body, nothing changes (`409 stale_revision`).

The host serves nothing else, on any port, because cookies ignore ports. Registering is refused while the host is that of
`public_url`, the app shell of `--local-auth`, the issuer, a service (`url` or `probe_url`), an HTTP or HTTPS route (also a
disabled one) or another ceremony origin, or is `app_domain` or above or below it. The other way round, settings, services and routes
can't take the host of a ceremony origin: `409`, for operators too. A daemon whose `--oidc-issuer` is on such a host
doesn't start.

Errors are `{"code","message","field"}`, except `401`: `invalid_ceremony_origin` (`400`, `field` names the bad one),
`forbidden` (`403`), `not_found` (`404`), and with `409` `ceremony_origin_exists`, `origin_conflict`, `stale_revision` and
`public_url_required` (set `public_url` first; not needed with `--local-auth`, where Pylon knows the app shell's address).

```sh
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:18000/api/admin/ceremony-origins \
  -d '{"id":"keys","origin":"https://keys.example.com","rp_id":"keys.example.com"}'
curl -fsS -X DELETE -H "Authorization: Bearer $TOKEN" http://127.0.0.1:18000/api/admin/ceremony-origins/keys \
  -d '{"expected_revision":"1"}'
```

The same with the CLI. Sign in as in section 3. `--rp-id` is the host name of `--origin` unless given, and `--id` that
name with `-` for every dot. `update` and `delete` read the current revision first, unless you give `--expected-revision`.
`--json` prints the API's answer.

```sh
pylon ceremony-origins list
pylon ceremony-origins get keys
pylon ceremony-origins create --id keys --origin https://keys.example.com
pylon ceremony-origins update keys --origin https://keys2.example.com
pylon ceremony-origins delete keys
```

## 7. Routes and network policies with the CLI (`operator`; members of a project's team: its routes)

The rules of `/v1/routes` and `/v1/network-policies` are in `pylon skills show pylon-daemon` (*Routes* and *Network
policies*), and the fields that need more care in section 3. Sign in as there. `--json` prints the API's answer, with the
pages of a list put together; `delete --json` prints nothing. Errors end with the `code` and `field` of the API.

```sh
pylon routes list                                    # or: --project prj_1
pylon routes get rte_1
pylon routes create --file route.json                # - is standard input
pylon routes update rte_1 --file route.json --base-revision 3
pylon routes delete rte_1
```

`route.json` is a `Route` of `pylon.v1` route.proto, or the whole request with the route in `"route"`:

```json
{"project_id": "prj_1", "display_name": "Wiki",
 "listener": {"protocol": "ROUTE_PROTOCOL_HTTP", "port": 8080, "match": {"host": "wiki.example.com"}},
 "upstream": {"service_endpoint": {"endpoint_id": "ep_wiki"}},
 "access": {"mode": "ROUTE_ACCESS_MODE_AUTHENTICATED"}}
```

- The CLI refuses fields and enum names it doesn't know, which the API mostly ignores.
- `update` replaces the whole route, so start from what `get --json` prints. To turn a route off or on, add `disabled`
  next to `route`:

  ```sh
  pylon routes get rte_1 --json | jq '.disabled = true' | pylon routes update rte_1 --file -
  ```

- `update` needs the current revision, else `409 stale_revision`. It takes `--base-revision`, then `base_revision` next to
  `route` in the file, and else reads the current one first. It ignores the `revision` in the route itself. So give the
  revision you read, or you overwrite what others changed since.

```sh
pylon network-policies list
pylon network-policies get office
pylon network-policies create office --cidrs 10.20.0.0/16,fd00:20::/64
pylon network-policies update office --cidrs 10.20.0.0/16,10.21.0.0/16   # the complete new list; or with --base-revision 1
pylon network-policies delete office                                     # routes that name it fail
```

## 8. Endpoints and route certificates with the CLI (`operator`; members of a project's team: reading its endpoints)

The rules are in `pylon skills show pylon-daemon` (*Endpoints* and *Route certificates*). Sign-in, `--json` and errors are as in
section 7.

```sh
pylon endpoints list                                 # or: --project prj_1 --source nexus --source-ref vm_1
pylon endpoints get ep_1
pylon endpoints create --name wiki --project prj_1 --address http://wiki.example.com:8080 --roles ui
pylon endpoints update ep_1 --address http://wiki2.example.com:8080
pylon endpoints disable ep_1                         # of any source; --disabled false turns it on again
pylon endpoints delete ep_1                          # for good: its routes can't serve again
```

- Pylon chooses the ID of an endpoint, and `create` prints it. `--source` is `operator` unless given, `--source-ref` the
  name, and `--state` `available`.
- `--address` is a protocol (`http`, `https`, `tcp`, `tls`, `udp`), host and port. Only `http` and `https` have a default
  port. `--url` is the daemon's URL.
- `update` takes `--address`, `--roles` (the complete new list) and `--state` (`available`, `stopped`, `missing`), and
  keeps the rest. It uses the current revision unless `--base-revision` gives the one you read.
- Only the source of an endpoint creates, updates and deletes it, not even a `super_admin` does for another source:
  `403 forbidden`. A source signs in with its client certificate (`--cert`, `--key`).

`pylon route-certs` uses the API when `--url` or `PYLON_URL` is set, and changes the database directly when neither is or
when `--db-path` or `--database-url` is given. `PYLON_DB_PATH`, `PYLON_DATABASE_URL` and the config file don't count
against `PYLON_URL`. There is no default URL here. Over the API, changes apply at once:

```sh
export PYLON_URL=http://127.0.0.1:18000
pylon route-certs settings                                       # or with flags, to change those
pylon route-certs settings --public-names-per-week 5
pylon route-certs grant list
pylon route-certs grant add prj_1 wiki.hosted.example.com        # --public: public certificates too
pylon route-certs grant remove prj_1 wiki.hosted.example.com
pylon route-certs internal list
pylon route-certs internal add hosted.example.com
pylon route-certs internal remove hosted.example.com
```

`grant add` replaces the sources of a grant that exists. Adding and removing print nothing; `--json`, which works only
over the API, prints the answer to `add`.

## 9. Catalog sources (read: any authenticated caller; the rest: `operator`)

The app catalogs that the fort approves (`pylon.v1` catalog_source.proto). Pylon only stores the list: it doesn't fetch
the catalogs. Approving one gives nobody permission to install its apps.

| Method & path | Body | Answer |
|---|---|---|
| `GET /api/catalog-sources` (any user, or a service with a client certificate) | | `200 {"catalog_sources":[...]}`, oldest first |
| `GET /api/admin/catalog-sources` | | same |
| `POST /api/admin/catalog-sources` | `{name, url}` | `201` source: `{id, name, url, created_at, updated_at}` |
| `GET /api/admin/catalog-sources/{id}` | | `200` source |
| `PATCH /api/admin/catalog-sources/{id}` | any of `{name, url}`; an absent field is unchanged | `200` source, after the change |
| `DELETE /api/admin/catalog-sources/{id}` | | `204` |

- `name`: 1 to 128 characters. `url`: absolute `https`, or `http` for a self-hosted catalog, without credentials, at most
  2048 bytes. Anything else is `400`, and a `url` that another source has `409`.
- Pylon chooses the `id`, which never changes. An empty list answers `{}`.
- A database gets the official WorkFort Armory (`workfort-official`) once, when it is created or upgraded. Change or delete it like any
  other: it never comes back by itself. To turn a source off, delete it.

The same with the CLI. Sign in as in section 3, but the flag for the daemon's address is `--pylon-url`, because `--url`
is the catalog's. `update` changes only the given fields. `--json` prints the API's answer.

```sh
pylon catalog-sources list                                                                       # everyone signed in
pylon catalog-sources get workfort-official
pylon catalog-sources create --name "Our apps" --url https://apps.example.com/catalog.json
pylon catalog-sources update cat_4c1d --name "Team apps"
pylon catalog-sources delete cat_4c1d
```

## 10. Certificate renewal descriptor (`certificate_renewal`, `operator`; delete: `operator`; read in `GET /api/services`: any authenticated caller)

Tells clients such as Scope how to renew the fort's CA certificates with a hardware key: where, which keys may sign, and
which certificates are installed now (`common.v1` certificate_renewal_descriptor.proto). Everyone signed in gets it as
`certificate_renewal` in `GET /api/services`, so put only public data in it: no private key, PIN or token. Pylon only
stores it. **Set it again after each renewal**, with the new `current_cert_der`.

| Method & path | Body | Answer |
|---|---|---|
| `GET /api/admin/certificate-renewal` (`certificate_renewal`) | | `200` descriptor, or `404` when unset |
| `PUT /api/admin/certificate-renewal` (`certificate_renewal`) | the whole descriptor | `200` descriptor as stored; `400` changes nothing |
| `DELETE /api/admin/certificate-renewal` (`operator`) | | `204`, or `404` when unset |

```json
{
  "fort": "example",
  "api": "https://issuer.example.com",
  "issuer": "fort-ca",
  "identity_issuer": "https://id.example.com",
  "client_id": "certificate-renewal",
  "redirect_uri": "http://127.0.0.1:8765/callback",
  "audience": "certificate-issuer",
  "scopes": ["certificates.renew"],
  "signing_keys": [
    {"key_id": "primary", "label": "YubiKey 1", "serial": 12345678, "slot": "83", "issuer_cert_der": "<base64 of the DER>"}
  ],
  "profiles": [
    {"name": "online", "current_cert_der": "<base64 of the DER>", "max_validity_secs": "7776000"}
  ]
}
```

All fields but `max_validity_secs` are required. Pylon trims text, and refuses with `400`:

- `api` or `identity_issuer` that isn't an absolute `http` or `https` URL, or has credentials in it.
- `redirect_uri` that isn't `http` on `127.0.0.1`, `[::1]` or `localhost`. Prefer `127.0.0.1` or `localhost`: the contract
  lets clients refuse anything else.
- `audience` equal to `client_id`, and the scopes `openid` and `offline_access`.
- a `key_id` or profile `name` that is used twice, a `serial` of 0, or a `slot` other than `9a`, `9c`, `9d`, `9e` and `82` to `95`.
- `issuer_cert_der` that isn't one X.509 certificate in DER (not PEM), and `current_cert_der` that isn't one of a CA.
- `max_validity_secs` below 1.

Pylon doesn't check the chains or expiry of the certificates. Clients do, against the root CA that they already trust.

To let automation keep the descriptor current without making it an operator, give its client certificate the role
`certificate_renewal` (section 5): `pylon policy grants create --type mtls --principal <name> --role certificate_renewal`.

The same with the CLI. Sign in as in section 3. `get` and `set` print the descriptor, with `--json` as the API sent it.
`get` and `delete` fail when none is set.

```sh
pylon certificate-renewal get
pylon certificate-renewal set --file renewal.json      # or - for standard input
pylon certificate-renewal delete

# After a renewal of the profile "online":
pylon certificate-renewal get --json |
  jq --arg der "$(openssl x509 -in online.pem -outform DER | base64 -w0)" \
    '(.profiles[] | select(.name == "online")).current_cert_der = $der' |
  pylon certificate-renewal set --file -
```

## 11. Fort icon (read: any authenticated caller; change: `fort_icon`, `operator`)

| Method & path | Role | Answer |
|---|---|---|
| `GET /api/fort-icon?size=N` | any authenticated | `200` PNG; `304` for the current `ETag`; `400` for another `size` than 16, 24, 32, 48, 64, 128, 256 or 512; `404` when unset |
| `PUT /api/fort-icon` | `fort_icon` | `200 {can_edit, sha256, updated_at, sizes}`; `400` if the picture is refused; `413` over 2 MiB |
| `DELETE /api/fort-icon` | `fort_icon` | `204` (idempotent) |

The body of `PUT` is the picture itself: a still PNG, JPEG or WebP, with sides of 16 to 4096 pixels and at most
16,000,000 pixels. Pylon crops it to a square around its center and stores new PNGs without the metadata. It refuses
SVG, animations and files with anything after the picture, and doesn't apply EXIF orientation. A refused picture leaves
the icon as it was. `fort_icon` in `GET /api/services` says whether an icon is set and whether the caller may change it.

To let someone change only the icon, for example an agent with a client certificate, give them the role `fort_icon`
(section 5), and delete the grant when they are done.

The same with the CLI. Sign in as in section 3.

```sh
pylon fort-icon get
pylon fort-icon set --file icon.png                  # or - for standard input
pylon fort-icon download --size 512 --file icon.png
pylon fort-icon delete
```

## 12. Maintenance notices (send: `maintenance_notice`, `operator`; read and dismiss: any authenticated caller)

Announces planned work on the fort to everyone who is signed in. The role alone isn't enough: every notice is signed with
an Ed25519 key, whose public half Pylon gets at the start with `--maintenance-notice-keys`, next to the fort's ID in
`--maintenance-notice-fort-id` (`pylon skills show pylon-daemon`). Keep the private key with the sender, never on the fort.
Without keys the `PUT` answers `404`, and without the fort ID `503`.

| Method & path | Body | Answer |
|---|---|---|
| `PUT /api/admin/maintenance-notices/{id}` (`maintenance_notice`) | `{key_id, payload, signature}` | `200 {id, issuer, revision, revoked, notice}`; `400` invalid; `403` no role, or the key, signature or fort isn't trusted; `409` old or conflicting `revision`; `429` when 10 notices are active |
| `GET /api/maintenance-notices` | | `200 {"notices":[...]}`: active, and not dismissed by the caller |
| `POST /api/maintenance-notices/{id}/dismiss` | `{issuer, revision}` | `204`; `404` if that revision isn't active |

`payload` is the base64 of this JSON, at most 16 KiB. `signature` is the base64 of the Ed25519 signature over the line
`workfort-maintenance-notice-v1`, a newline, and exactly the bytes of the payload:

```json
{
  "version": 1,
  "key_id": "ops-2027-01",
  "issuer": "example-operations",
  "fort_id": "fort-example",
  "notice_id": "rollout-0102",
  "revision": "1",
  "action": "MAINTENANCE_NOTICE_ACTION_PUBLISH",
  "kind": "MAINTENANCE_NOTICE_KIND_SCHEDULED_ROLLOUT",
  "severity": "MAINTENANCE_NOTICE_SEVERITY_INFO",
  "title": "Planned update tonight",
  "body": "The Fort restarts once. Running work continues after it.",
  "starts_at": "2027-01-02T22:00:00Z",
  "ends_at": "2027-01-02T22:30:00Z",
  "published_at": "2027-01-02T09:00:00Z",
  "expires_at": "2027-01-02T23:00:00Z"
}
```

- `key_id` and `issuer` are those of the trusted key, and `notice_id` is the one in the path: letters, digits, `.`, `_`
  and `-`. `fort_id` is the fort's own, or `*` for every fort if the key has `allow_wildcard`.
- `title` has at most 120 characters and `body` 500. Both are plain text without control, bidirectional or invisible
  characters, which also excludes emoji joined from several others. Only `body` may have newlines.
- The notice shows from now until `expires_at`, which must be in the future. `starts_at` and `ends_at` are optional and
  say when the work is.
- An unknown field is `400`.

To change a notice, send it with a higher `revision`; it then shows again to those who dismissed it. To remove it, send a
higher `revision` with the action `MAINTENANCE_NOTICE_ACTION_REVOKE` and without `kind`, `severity`, `title`, `body`,
`starts_at` and `ends_at`. There is no `DELETE`. Pylon never forgets the highest `revision` of an `issuer` and
`notice_id`, so anything older stays refused, also after a restart or a new key. To retry, send the same bytes again.

To replace a key, add the new one with the same `issuer`, restart, sign with it, and then take the old one out.

A certificate in `--maintenance-notice-senders` (`PYLON_MAINTENANCE_NOTICE_SENDERS`, or `MaintenanceNoticeSenders` of
`pkg/embed.Config`), as `mtls:<name>`, can send from the first start on, without a grant. It has exactly this role: section
5 can neither give it more nor take the role away, and the grant listing doesn't show it. Its notices need a valid signature
like all others. Don't leave such a certificate as the only `super_admin` grant: Pylon counts that grant as a remaining
super admin, but it has no effect.

Give any other sender an identity of its own, such as a client certificate, with only this role (section 5). It then can't read
or do anything else through Pylon's API. Don't make it a member of a project's team: routes of projects check that, not the
role.

```sh
pylon policy grants create --type mtls --principal announcer --role maintenance_notice

# notice.json is the payload, and key.pem the private key (openssl genpkey -algorithm ed25519).
{ printf 'workfort-maintenance-notice-v1\n'; cat notice.json; } > signed.bin
openssl pkeyutl -sign -rawin -inkey key.pem -in signed.bin -out notice.sig
jq -n --arg key ops-2027-01 --arg payload "$(base64 -w0 notice.json)" --arg signature "$(base64 -w0 notice.sig)" \
  '{key_id: $key, payload: $payload, signature: $signature}' |
  curl -fsS -X PUT --cert announcer.pem --key announcer.key --json @- \
    "$PYLON_MTLS_URL/api/admin/maintenance-notices/rollout-0102"

# The public key for --maintenance-notice-keys:
openssl pkey -in key.pem -pubout -outform DER | tail -c 32 | base64
```
