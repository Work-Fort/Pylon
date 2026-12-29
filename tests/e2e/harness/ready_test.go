// SPDX-License-Identifier: Apache-2.0
package harness

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestProbeHealth_RejectsForeignListener(t *testing.T) {
	foreign := httptest.NewServer(http.NotFoundHandler())
	defer foreign.Close()
	notPylon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer notPylon.Close()
	pylon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"healthy","version":"v0.0.0"}`))
	}))
	defer pylon.Close()

	client := &http.Client{Timeout: time.Second}
	if err := probeHealth(client, foreign.URL+"/v1/health", false); err == nil {
		t.Error("probeHealth accepted a 404 listener")
	}
	if err := probeHealth(client, notPylon.URL+"/v1/health", false); err == nil {
		t.Error("probeHealth accepted a non-Pylon JSON body")
	}
	if err := probeHealth(client, pylon.URL+"/v1/health", false); err != nil {
		t.Errorf("probeHealth rejected Pylon health: %v", err)
	}
}

// A port taken by another server must make StartDaemon fail fast with
// the daemon's bind error, not report ready against the other server.
func TestStartDaemon_PortTakenFailsFast(t *testing.T) {
	binary := os.Getenv("PYLON_BINARY")
	if binary == "" {
		t.Skip("PYLON_BINARY not set; run via 'mise run e2e'")
	}
	foreign := httptest.NewServer(http.NotFoundHandler())
	defer foreign.Close()
	addr := strings.TrimPrefix(foreign.URL, "http://")

	start := time.Now()
	d, err := StartDaemon(binary, addr)
	if err == nil {
		d.Stop()
		t.Fatal("StartDaemon succeeded on a port held by another server")
	}
	if !strings.Contains(err.Error(), "address already in use") {
		t.Errorf("error does not surface the bind failure: %v", err)
	}
	if elapsed := time.Since(start); elapsed > readyTimeout/2 {
		t.Errorf("StartDaemon took %s; want fail-fast on daemon exit", elapsed)
	}
}
