// SPDX-License-Identifier: Apache-2.0
package nexus

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	standardwebhooks "github.com/standard-webhooks/standard-webhooks/libraries/go"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func write(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// node serves the VM list that body returns, over mutual TLS.
func node(t *testing.T, body func() (int, string)) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/vms" || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "refused", http.StatusUnauthorized)
			return
		}
		status, out := body()
		w.WriteHeader(status)
		w.Write([]byte(out)) //nolint:errcheck // test
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func follow(t *testing.T, secretFile string, sync func(domain.EndpointReport), nodes ...*httptest.Server) *Follower {
	t.Helper()
	pair := nodes[0].TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := write(t, "tls.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}))
	cfg := Config{CertFile: cert, CACertFile: cert, WebhookSecretFile: secretFile,
		KeyFile: write(t, "tls.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))}
	for _, n := range nodes {
		cfg.URLs = append(cfg.URLs, n.URL)
	}
	f, err := New(cfg, func(_ context.Context, r domain.EndpointReport) error { sync(r); return nil })
	if err != nil {
		t.Fatal(err)
	}
	return f
}

const (
	oldNode = `[{"id":"vm_1","node_id":"a","state":"stopped","project_id":"prj","endpoints":[{"name":"ui","port":8080,"protocol":"http","roles":["ui"]}]},
	 {"id":"vm_2","state":"stopped","project_id":"prj","endpoints":[{"name":"db","port":5432,"protocol":"tcp"}],"future":1}]`
	newNode = `[{"id":"vm_1","node_id":"b","state":"running","project_id":"prj","env":{"K":"v"},"endpoints":[
	 {"name":"ui","port":8080,"protocol":"http","roles":["ui","metrics"],"address":"[2001:db8::b]:30081"},
	 {"name":"stats","port":9090,"protocol":"http","roles":["metrics"]},
	 {"name":"off","port":1,"protocol":"tls"}]}]`
)

func TestSyncReportsAllNodes(t *testing.T) {
	status, second := 200, newNode
	var got domain.EndpointReport
	f := follow(t, "", func(r domain.EndpointReport) { got = r },
		node(t, func() (int, string) { return 200, oldNode }), node(t, func() (int, string) { return status, second }))
	if err := f.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	urls := map[string]string{}
	for _, e := range got.Endpoints {
		urls[e.SourceRef+"/"+e.Name] = string(e.State) + " " + e.URL
		if e.ProjectID != "prj" {
			t.Errorf("project of %s: %q", e.Name, e.ProjectID)
		}
	}
	want := map[string]string{
		"vm_1/ui":  "available http://[2001:db8::b]:30081", // the running copy, not the one it moved from
		"vm_1/off": "stopped tls://",                       // not published
		"vm_2/db":  "stopped tcp://",
	}
	if len(urls) != len(want) {
		t.Errorf("endpoints %v, want %v", urls, want)
	}
	for k, v := range want {
		if urls[k] != v {
			t.Errorf("%s = %q, want %q", k, urls[k], v)
		}
	}
	if !got.Complete || !got.Refs["vm_1"] || !got.Refs["vm_2"] {
		t.Errorf("report %+v", got)
	}

	// Without all of the answers nothing counts as gone.
	for _, bad := range []struct {
		status int
		body   string
	}{{500, ""}, {403, "[]"}, {200, "null"}, {200, "{}"}, {200, `[{"id":"vm_1","env":"hunter2"}]`}, {200, `[{"name":"no id"}]`}} {
		status, second = bad.status, bad.body
		got = domain.EndpointReport{}
		err := f.Sync(t.Context())
		if err == nil || strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "127.0.0.1") {
			t.Errorf("%v: error %v", bad, err)
		}
		if got.Complete || !got.Refs["vm_2"] {
			t.Errorf("%v: report %+v", bad, got)
		}
	}
}

func TestRunListsAgainAfterNudge(t *testing.T) {
	var lists atomic.Int32
	synced := make(chan struct{}, 10)
	f := follow(t, "", func(domain.EndpointReport) { synced <- struct{}{} },
		node(t, func() (int, string) { lists.Add(1); return 200, "[]" }))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { f.Run(ctx); close(done) }()
	for i := range 2 {
		select {
		case <-synced:
		case <-time.After(10 * time.Second):
			t.Fatalf("no sync %d", i+1)
		}
		f.Nudge()
	}
	cancel()
	<-done
}

func TestVerify(t *testing.T) {
	secret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("a test secret, not a real one"))
	other := "whsec_" + base64.StdEncoding.EncodeToString([]byte("another test secret"))
	file := write(t, "secret", []byte(secret+"\n"))
	n := node(t, func() (int, string) { return 200, "[]" })
	f := follow(t, file, nil, n)
	body := []byte(`{"type":"vm.moved"}`)
	signed := func(secret string, at time.Time) http.Header {
		wh, err := standardwebhooks.NewWebhook(secret)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := wh.Sign("msg_1", at, body)
		if err != nil {
			t.Fatal(err)
		}
		h := http.Header{}
		h.Set("webhook-id", "msg_1")
		h.Set("webhook-timestamp", strconv.FormatInt(at.Unix(), 10))
		h.Set("webhook-signature", sig)
		return h
	}
	now := time.Now()
	if err := f.Verify(body, signed(secret, now)); err != nil {
		t.Errorf("a good signature: %v", err)
	}
	for name, err := range map[string]error{
		"no signature":  f.Verify(body, http.Header{}),
		"other secret":  f.Verify(body, signed(other, now)),
		"changed body":  f.Verify([]byte(`{"type":"vm.deleted"}`), signed(secret, now)),
		"an hour old":   f.Verify(body, signed(secret, now.Add(-time.Hour))),
		"no secret set": follow(t, "", nil, n).Verify(body, signed(secret, now)),
	} {
		if err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
	// A new secret counts without a restart.
	if err := os.WriteFile(file, []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.Verify(body, signed(other, now)); err != nil {
		t.Errorf("after a new secret: %v", err)
	}
	for _, bad := range []string{"", "whsec_", "whsec_%%%"} {
		if _, err := New(Config{URLs: []string{n.URL}, CertFile: "x", KeyFile: "x", WebhookSecretFile: write(t, "bad", []byte(bad))}, nil); err == nil {
			t.Errorf("accepted the secret %q", bad)
		}
	}
}

func TestVMEndpointFollowsTheVM(t *testing.T) {
	up := true
	a := node(t, func() (int, string) { return http.StatusOK, oldNode })
	b := node(t, func() (int, string) {
		if !up {
			return http.StatusInternalServerError, ""
		}
		return http.StatusOK, `[{"id":"vm_1","state":"running"}]`
	})
	f := follow(t, "", func(domain.EndpointReport) {}, a, b)
	at := func(vm, want string) {
		t.Helper()
		u, tr, err := f.VMEndpoint(vm, "ui")
		if err != nil || tr == nil || u.String() != want+"/v1/vms/"+vm+"/endpoints/ui/proxy" {
			t.Errorf("%s is at %v, %v", vm, u, err)
		}
	}
	if err := f.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	at("vm_1", b.URL) // it moved: the stopped copy doesn't count
	at("vm_2", a.URL)
	if _, _, err := f.VMEndpoint("vm_3", "ui"); err == nil {
		t.Error("found an unknown VM")
	}
	up = false
	if err := f.Sync(t.Context()); err == nil {
		t.Fatal("the node answered")
	}
	at("vm_2", a.URL)

	// With one node there is only one place to ask.
	f = follow(t, "", func(domain.EndpointReport) {}, a)
	at("vm_new", a.URL)
}
