// SPDX-License-Identifier: Apache-2.0
package sharkfin_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	sharkfinv1 "github.com/Work-Fort/Proto/gen/go/workfort/sharkfin/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Pylon/internal/infra/sharkfin"
)

func serve(t *testing.T, h http.HandlerFunc) sharkfin.Config {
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
	return sharkfin.Config{URL: srv.URL + "/", CertFile: cert, KeyFile: write("key.pem", "PRIVATE KEY", key), CACertFile: cert}
}

func TestMaySeePreview(t *testing.T) {
	status, body := http.StatusOK, `{"allowed":true,"status":"live","session_id":"s","new":1}`
	cfg := serve(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var in sharkfinv1.CheckLiveDesignAccessRequest
		if err := wire.Unmarshal(raw, &in); err != nil || r.Method != http.MethodPost || r.URL.Path != "/api/v1/live-designs/access-check" ||
			in.GetPreviewRef() != "pvref_1" || in.GetIssuer() != "https://id/" || in.GetSubject() != "sub" {
			t.Errorf("got %s %s %s, %v", r.Method, r.URL.Path, raw, err)
		}
		if status == http.StatusFound {
			w.Header().Set("Location", "/")
		}
		w.WriteHeader(status)
		io.WriteString(w, body) //nolint:errcheck // test
	})
	p, err := sharkfin.NewPreviews(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ask := func() (bool, error) { return p.MaySeePreview(t.Context(), "pvref_1", "https://id/", "sub") }
	if ok, err := ask(); !ok || err != nil {
		t.Errorf("allowed: %v, %v", ok, err)
	}
	body = `{}`
	if ok, err := ask(); ok || err != nil {
		t.Errorf("not allowed: %v, %v", ok, err)
	}
	body = `{"allowed":true}`
	for _, status = range []int{302, 401, 403, 404, 500} {
		if ok, err := ask(); ok || err == nil {
			t.Errorf("status %d: %v, %v", status, ok, err)
		}
	}
	status, body = http.StatusOK, `{"allowed":true`
	if ok, err := ask(); ok || err == nil {
		t.Errorf("malformed: %v, %v", ok, err)
	}
	cfg.URL = "https://127.0.0.1:1"
	if p, err = sharkfin.NewPreviews(cfg); err != nil {
		t.Fatal(err)
	}
	if ok, err := ask(); ok || err == nil || strings.Contains(err.Error(), "access-check") {
		t.Errorf("unreachable: %v, %v", ok, err)
	}
}

func TestConfig(t *testing.T) {
	for _, cfg := range []sharkfin.Config{
		{URL: "http://chat.example", CertFile: "c", KeyFile: "k"},
		{URL: "https://u:p@chat.example", CertFile: "c", KeyFile: "k"},
		{URL: "https://chat.example"},
	} {
		if _, err := sharkfin.NewPreviews(cfg); err == nil {
			t.Errorf("accepted %+v", cfg)
		}
	}
}
