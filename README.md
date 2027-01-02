# Pylon

Pylon is the service registry of a WorkFort fort. It lists the fort's services,
checks their health, and serves routes and launched apps.

- Run it: `pylon daemon --help`
- Built-in guides: `pylon skills list`, then `pylon skills show <name>`
- HTTP contract: [docs/http-status-codes.md](docs/http-status-codes.md)
- Go client: [client/go](client/go/README.md)
- Build image for running the checks as jobs: [docs/build-image.md](docs/build-image.md)

## Runtime settings

The runtime settings are kept in Pylon's database. An operator changes them
through the API, `GET` and `PATCH /api/admin/settings`, or with the CLI. A change
applies at once, without a restart.

| Setting | Meaning |
|---------|---------|
| `fort_name` | Display name of the fort |
| `poll_interval` | Time between two polls of the services, such as `10s` |
| `probe_timeout` | How long one health probe may take, such as `5s` |
| `route_private_addresses` | Private IP addresses that route listeners may bind besides loopback |
| `app_domain` | Domain that launched apps get their addresses under; empty turns launching off. Needs `public_url` |
| `public_url` | Where people and clients reach Pylon, such as `https://fort.example`. Set it first: until then, only operators can add or enable routes |

```sh
export PYLON_TOKEN=...   # an operator's bearer token
pylon settings get
pylon settings set fort_name "Example fort"
pylon settings set route_private_addresses 10.20.0.5,10.20.0.6
```

`pylon services` manages the service catalog, and `pylon policy` who may manage
Pylon, with the same sign-in and the same permissions as the API
(`pylon skills show pylon-admin`, sections 2 and 5). So do these:

| Command | Manages |
|---------|---------|
| `pylon theme` | The fort theme: `get`, `set --file theme.json` (`-` for standard input), `delete` |
| `pylon fort-icon` | The fort's custom icon: `get`, `download --size 512 --file icon.png`, `set --file icon.png` (`-` for standard input), `delete`. Everyone signed in can read it; changing it needs the role `fort_icon`, `operator` or `super_admin` |
| `pylon telemetry` | Usage telemetry, off by default: `get` (with a preview of the report), `enable`, `disable` |
| `pylon update-notices` | Notices about new releases and security problems, off by default: `get`, `enable`, `disable` |
| `pylon ceremony-origins` | The origins for hardware keys: `list`, `get`, `create`, `update`, `delete` |
| `pylon catalog-sources` | The app catalogs that the fort approves: `list`, `get`, `create`, `update`, `delete`. Everyone signed in can list; the rest needs an operator |
| `pylon certificate-renewal` | How clients renew the fort's CA certificates with a hardware key: `get`, `set --file renewal.json` (`-` for standard input), `delete`. `get` and `set` need the role `certificate_renewal`, `operator` or `super_admin`; `delete` needs `operator` or `super_admin` |
| `pylon routes` | The routes of projects: `list`, `get`, `create`, `update`, `delete`. `create` and `update` read the route from a JSON file (`--file`). Members of a project's team manage its routes too |
| `pylon network-policies` | The networks that clients of a route may connect from: `list`, `get`, `create`, `update`, `delete` |
| `pylon endpoints` | The running services that routes may lead to: `list`, `get`, `create`, `update`, `disable`, `delete`. Members of a project's team see its endpoints |
| `pylon route-certs` | Route certificates and the host names projects may use: `settings`, `grant` and `internal` (each `list`, `add`, `remove`). Uses the API only with `--url` or `PYLON_URL`; otherwise, or with `--db-path` or `--database-url`, it changes the database on the Pylon host. |

All but `pylon settings` print the API's JSON with `--json`.

The flags `--fort-name`, `--route-private-addrs`, `--app-origin-domain` and
`--games-domain` (also as environment variables and config keys) are deprecated
one-time imports. At a start, Pylon copies the value into the database only if
that setting was never set there. After that it ignores the flag and logs a
warning. The startup services (`PYLON_SERVICES`, or `services` in the config
file) and `--public-url` (`PYLON_PUBLIC_URL`) seed only an empty database.

After restoring a database at another host name, run `pylon reconcile-restore`
once with the daemon's environment, before the daemon starts. It moves the
seeded addresses and nothing else (`pylon skills show pylon-daemon`, section 3).

## Embedding Pylon

A Go program can run Pylon in its own process with `pkg/embed`. It configures
Pylon with plain values and serves the handlers on listeners of its own:

```go
pylon, err := embed.Start(ctx, embed.Config{
	DatabaseURL:   dsn, // a database role of Pylon's own
	OIDCIssuer:    "https://id.example",
	OIDCAudiences: []string{"https://fort.example"},
})
if err != nil {
	return err
}
defer pylon.Close(context.Background())
mux.Handle(pylon.Prefix()+"/", http.StripPrefix(pylon.Prefix(), pylon.Handler()))
```

`ctx` must last as long as Pylon runs. Stop the listeners before `Close`.

## TLS routes

Pylon ends TLS for a route with a `tls` listener, so its service needs no
certificate. `tls_mode` can stay unset, which means `terminate`; the client's TLS
stream only goes through to the endpoint when the route asks for `passthrough`.

Behind a terminating listener the endpoint gets the plain stream. Pylon encrypts
it again only when the route's endpoint protocol is `tls` or the endpoint's URL
starts with `tls://`. More in `pylon skills show pylon-daemon`.
