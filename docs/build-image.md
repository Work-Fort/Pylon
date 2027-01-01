# The build image

`ghcr.io/work-fort/pylon-build` is the image Pylon's checks run in as jobs, for example the Nexus jobs a Flow worker
starts with `flow jobs run`. It isn't Pylon: the image that runs Pylon is `ghcr.io/work-fort/pylon`.

It holds what `mise run lint`, `mise run test` and `mise run e2e` need:

- mise, and the tools `mise.toml` pins (Go and `golangci-lint`, and Node, npm and pnpm for the
  [shared UI](../web/shared-ui/README.md));
- `gcc` and the C library headers, because `go test -race` needs cgo;
- `git`, `curl`, `bash` and `sh`.

It has no source code, Go modules, npm packages or secrets. The job brings a checkout, Go downloads the modules from the
Go module proxy, and `mise run e2e` first builds the shared UI with packages from the npm registry; nothing else needs a
network. To run the checks without one, first run `go mod download` (also in `tests/e2e`) and, in `web/shared-ui`,
`pnpm install --frozen-lockfile`. That install also checks the lockfile against pnpm's supply-chain policies; the build
skips it only while `node_modules` is up to date.

The checks don't need root. There are no browsers, so `mise run e2e` skips the [browser check](browser-check.md).
`tests/container/local-init.sh` needs Docker and runs only in GitHub CI.

The store tests on PostgreSQL need a server, so `mise run test` skips them. To run them, set `PYLON_TEST_DATABASE_URL` to
the URL of a server where the user may create databases, and use `mise run test-postgres`, as GitHub CI does. Each test
makes a database of its own and drops it.

## Run the checks locally

From the root of a clone:

```sh
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/src" -w /src \
  "ghcr.io/work-fort/pylon-build:$(images/pylon-build/tag)" mise run test
```

`mise run lint` and `mise run e2e` work the same way. Give the container 8 GiB of memory: compiling
`modernc.org/sqlite` for the race detector needs much of it. To keep the Go modules between runs, add
`-v pylon-go:/home/builder/go`.

## Tags

- `:<hash>` is fixed. `images/pylon-build/tag` prints it: a hash of `mise.toml`, the `Containerfile` and
  `mise-settings.toml`.
- `:latest` moves to the image of the newest `master`.

If the tag that `images/pylon-build/tag` prints isn't the one a job uses, that job's image is stale. mise then downloads
the tools that differ when the job runs, which fails without access to their download sites.

The workflow `.github/workflows/build-image.yml` runs when one of these files changes. It builds the image and runs the
three checks in it, with no network after the downloads, 4 CPUs and 8 GiB. On `master` it then publishes the image.

So to change a tool's version, change `mise.toml`; keep exact versions there, not `latest`. To build the image yourself:

```sh
docker build -f images/pylon-build/Containerfile \
  -t "ghcr.io/work-fort/pylon-build:$(images/pylon-build/tag)" .
```
