// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAppHostsReachNoAPI(t *testing.T) {
	reached := 0
	h := RefuseAppHosts(func() string { return "apps.example" }, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached++ }))
	paths := []string{"/", "/v1/health", "/v1/routes", "/api/discovery", "/api/services", "/api/admin/services", "/metrics"}
	for _, host := range []string{"apps.example", "one.apps.example", "ONE.apps.example:18000", "one.apps.example.", "a.b.apps.example"} {
		for _, p := range paths {
			req := httptest.NewRequest("GET", p, nil)
			req.Host = host
			req.Header.Set("X-Forwarded-Host", "fort.example")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != http.StatusNotFound || reached != 0 {
				t.Fatalf("%s%s: status %d, want 404", host, p, w.Code)
			}
		}
	}
	for _, host := range []string{"fort.example", "evilapps.example", "127.0.0.1:18000", "[::1]:18000", "apps.example.org"} {
		req := httptest.NewRequest("GET", "/", nil)
		req.Host = host
		before := reached
		h.ServeHTTP(httptest.NewRecorder(), req)
		if reached != before+1 {
			t.Errorf("%s was refused", host)
		}
	}
}
