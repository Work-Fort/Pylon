// SPDX-License-Identifier: Apache-2.0

// Package postgrestest gives tests databases on a real PostgreSQL server.
package postgrestest

import (
	"context"
	"crypto/rand"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Env holds the URL of a server where tests may create databases. mise run
// test-postgres needs it; without it, tests that use URL are skipped.
const Env = "PYLON_TEST_DATABASE_URL"

// URL returns the URL of a new, empty database, which is dropped after the test.
func URL(t testing.TB) string {
	t.Helper()
	server := os.Getenv(Env)
	if server == "" {
		t.Skip("set " + Env + " to the URL of a PostgreSQL server to run this test")
	}
	u, err := url.Parse(server)
	if err != nil {
		t.Fatal(Env + " is not a URL") // err repeats it
	}
	name := "pylon_test_" + strings.ToLower(rand.Text())
	run := func(statement string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		conn, err := pgx.Connect(ctx, server)
		if err != nil {
			t.Fatalf("connect to the server in %s: %v", Env, err)
		}
		defer conn.Close(ctx) //nolint:errcheck // nothing to lose
		if _, err := conn.Exec(ctx, statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	run("CREATE DATABASE " + name)
	t.Cleanup(func() { run("DROP DATABASE " + name + " WITH (FORCE)") })
	u.Path = "/" + name
	return u.String()
}
