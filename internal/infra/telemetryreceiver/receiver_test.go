// SPDX-License-Identifier: Apache-2.0
package telemetryreceiver

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Work-Fort/Pylon/internal/infra/failure"
)

func TestNew(t *testing.T) {
	for _, bad := range []string{"", "http://example.com/v1", "example.com", "https://", "https:///x", "https://user:pw@example.com", "://"} {
		if _, err := New(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := New("https://example.com/v1/reports?source=fort"); err != nil {
		t.Error(err)
	}
}

func TestSend(t *testing.T) {
	const report = `{"schema_version":1,"iso_week":"2026-W53"}`
	status, requests := http.StatusAccepted, 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != report || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("%s %v %q, %v", r.Method, r.Header, body, err)
		}
		// Besides these: Content-Length, User-Agent, Accept-Encoding and Connection.
		if len(r.Header) != 5 {
			t.Errorf("the request says too much: %v", r.Header)
		}
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(status)
	}))
	defer srv.Close()
	r, err := New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	r.client.Transport.(*http.Transport).TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig
	if err := r.Send(t.Context(), []byte(report)); err != nil {
		t.Error(err)
	}
	for _, status = range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect,
		http.StatusBadRequest, http.StatusBadGateway} {
		if err := r.Send(t.Context(), []byte(report)); failure.Class(err) != failure.Status(status) {
			t.Errorf("status %d: %v", status, err)
		}
	}
	if requests != 8 {
		t.Errorf("%d requests, want 8: a redirect was followed", requests)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := r.Send(ctx, []byte(report)); !errors.Is(err, context.Canceled) || requests != 8 {
		t.Errorf("canceled: %v", err)
	}
}
