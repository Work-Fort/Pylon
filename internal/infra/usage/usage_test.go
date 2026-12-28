// SPDX-License-Identifier: Apache-2.0
package usage_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/failure"
	"github.com/Work-Fort/Pylon/internal/infra/usage"
)

// serve starts a server that wants a client certificate, and returns how to
// reach it. The server's own certificate serves as that, too.
func serve(t *testing.T, h http.HandlerFunc) usage.Config {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	write := func(name, kind string, der []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	key, err := x509.MarshalPKCS8PrivateKey(srv.TLS.Certificates[0].PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := write("cert.pem", "CERTIFICATE", srv.Certificate().Raw)
	return usage.Config{URL: srv.URL + "/", CertFile: cert, KeyFile: write("key.pem", "PRIVATE KEY", key), CACertFile: cert}
}

func answer(t *testing.T, want, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if got := r.Method + " " + r.RequestURI; got != want {
			t.Errorf("got %s, want %s", got, want)
		}
		w.Write([]byte(body))
	}
}

func TestRanges(t *testing.T) {
	const query = "?window_end=2027-01-02T12%3A00%3A00.5Z&window_start=2026-12-26T12%3A00%3A00Z"
	w := domain.UsageWindow{Start: time.Date(2026, 12, 26, 13, 0, 0, 0, time.FixedZone("", 3600)), End: time.Date(2027, 1, 2, 12, 0, 0, 5e8, time.UTC)}
	hive, err := usage.NewHive(serve(t, answer(t, "GET /v1/usage/snapshot", `{"configured_agents":"SMALL_COUNT_BUCKET_SIX_TO_TWENTY","new":1}`)))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := hive.ConfiguredAgents(t.Context()); err != nil || got != 3 {
		t.Errorf("hive: %v, %v", got, err)
	}
	// A range that is missing or that this version doesn't know is unknown.
	sharkfin, err := usage.NewSharkfin(serve(t, answer(t, "GET /api/v1/usage/activity"+query, `{"chat_agents_sending":"SMALL_COUNT_BUCKET_ZERO","chat_people_sending":"SMALL_COUNT_BUCKET_NEW"}`)))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := sharkfin.ChatSenders(t.Context(), w); err != nil || got != (domain.ChatSenders{Agents: 1}) {
		t.Errorf("sharkfin: %+v, %v", got, err)
	}
	flow, err := usage.NewFlow(serve(t, answer(t, "GET /v1/usage/activity"+query, `{"flow_items_created":"FLOW_ACTIVITY_BUCKET_ZERO","flow_step_changes":"FLOW_ACTIVITY_BUCKET_ONE_HUNDRED_ONE_PLUS"}`)))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := flow.WorkActivity(t.Context(), w); err != nil || got != (domain.WorkActivity{ItemsCreated: 1, StepChanges: 5}) {
		t.Errorf("flow: %+v, %v", got, err)
	}
}

func TestFailures(t *testing.T) {
	for want, h := range map[string]http.HandlerFunc{
		"status 403":      func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) },
		"status 302":      func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/elsewhere", http.StatusFound) },
		"status 500":      func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) },
		failure.Malformed: func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(`<html>`)) },
	} {
		cfg := serve(t, h)
		hive, err := usage.NewHive(cfg)
		if err != nil {
			t.Fatal(err)
		}
		got, err := hive.ConfiguredAgents(t.Context())
		if failure.Class(err) != want || got != 0 {
			t.Errorf("got %v, %v; want %s", got, err, want)
		}
		if err != nil && strings.Contains(err.Error(), strings.Trim(cfg.URL, "/")) {
			t.Errorf("the error has the address: %v", err)
		}
	}
	cfg := serve(t, func(http.ResponseWriter, *http.Request) { t.Error("a request without a certificate arrived") })
	cfg.CertFile = "missing.pem"
	hive, err := usage.NewHive(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hive.ConfiguredAgents(t.Context()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("without a certificate: %v", err)
	}
}

func TestConfig(t *testing.T) {
	good := usage.Config{URL: "https://flow.example", CertFile: "c", KeyFile: "k"}
	if _, err := usage.NewFlow(good); err != nil {
		t.Error(err)
	}
	for name, change := range map[string]func(*usage.Config){
		"http":        func(c *usage.Config) { c.URL = "http://flow.example" },
		"no host":     func(c *usage.Config) { c.URL = "https://" },
		"credentials": func(c *usage.Config) { c.URL = "https://a:b@flow.example" },
		"query":       func(c *usage.Config) { c.URL += "?a=b" },
		"no cert":     func(c *usage.Config) { c.CertFile = "" },
		"no key":      func(c *usage.Config) { c.KeyFile = "" },
	} {
		cfg := good
		change(&cfg)
		if _, err := usage.NewFlow(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
