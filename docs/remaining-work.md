# Pylon — Remaining Work

## Test Coverage Gaps

**Convention:** Unit tests live alongside source (`_test.go` suffix, same package
or `_test` external package). E2E tests live under `tests/e2e/` with their own
`go.mod`. Test helpers that construct concrete adapter types (e.g.
`httpprober.New`) must return `domain.Prober` — never the concrete
`*httpprober.Prober` — so that tests do not leak the adapter into their
signatures (enforced by `.golangci.yml` forbidigo rule).

### Conditional skips (`t.Skip`)

| File | Reason |
|------|--------|
| `tests/e2e/harness/daemon_leak_test.go:14` | `PYLON_BINARY` env var not set; test requires the compiled binary. Run via `mise run e2e`. |
| `tests/e2e/harness/ready_test.go:42` | Same as above. |
| `tests/e2e/browser_check_test.go` | Chromium or Firefox isn't installed. Only that browser's cases skip. |
| `internal/localinit/init_test.go:309` | Running as root, which may give files away, so the failed `chown` under test can't happen. |
| `internal/localinit/secret_test.go:135` | Running as root, which bypasses the file permissions some cases rely on. Only those cases skip. |

### Known coverage gaps

Unit test coverage measured 2026-12-22 with `go test -cover ./...`. Code that
only the E2E suite (`mise run e2e`) runs counts as uncovered here.

- `cmd/daemon` (45.9 %) — flag checks are covered; store seeding, sign-in setup
  and most of `run`, including signal handling and graceful shutdown, are not,
  because they need a running daemon (E2E only).
- `cmd` (72.0 %) — `Execute` is not covered because it exits the process on
  error; `main.go` (0.0 %) only calls it.
- `internal/daemon` (88.7 %) — `ListenAndServe`, `ListenAndServeTLS` and
  `ServeMetrics` are not covered because they serve on real listeners (E2E
  only); some error branches in the admin and theme handlers are also uncovered.
