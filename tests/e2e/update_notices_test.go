// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/tests/e2e/harness"
)

// Notices work without telemetry, and connect to the feed only while they are on.
func TestUpdateNotices(t *testing.T) {
	var conns atomic.Int32
	requests := make(chan *http.Request, 10)
	feed := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r
		w.Write([]byte(`{"latest_version":"v99.0.0"}`))
	}))
	feed.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	feed.StartTLS()
	defer feed.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: feed.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", ca) // the daemon's system roots

	d := startDaemon(t, harness.WithArgs("--release-feed-url", feed.URL+"/feed.json", "--bootstrap-admin", "root"))
	defer d.Stop()
	token := d.SignJWT("1", "root", "Root")
	revision := session{d, token}.revision(t, noticesOptIn)
	patch := func(body string) {
		t.Helper()
		call(t, http.DefaultClient, token, "PATCH", "http://"+d.Addr()+"/api/admin/update-notices", body, http.StatusOK)
	}
	patch(`{}`)
	time.Sleep(300 * time.Millisecond)
	if n := conns.Load(); n != 0 {
		t.Fatalf("%d connections to the feed while off", n)
	}

	patch(noticesOptIn.enable(revision))
	select {
	case r := <-requests:
		sent, err := json.Marshal([]any{r.Header, r.RequestURI})
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Header) != 3 || !strings.HasPrefix(r.UserAgent(), "Go-http-client/") || strings.Contains(string(sent), d.Addr()) {
			t.Errorf("the request says too much: %s", sent)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no check after turning the notices on")
	}
	patch(`{"update_notices_enabled":false}`)
	n := conns.Load()
	time.Sleep(300 * time.Millisecond)
	if got := conns.Load(); got != n {
		t.Errorf("%d new connections after turning the notices off", got-n)
	}
}
