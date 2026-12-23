// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLocalAppsReachNoOtherListener(t *testing.T) {
	reached := false
	h := RefuseLocalApps(16999, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	serve := func(method, host, path string, headers ...string) (int, bool) {
		req := httptest.NewRequest(method, path, nil)
		req.Host = host
		for i := 0; i < len(headers); i += 2 {
			req.Header.Add(headers[i], headers[i+1])
		}
		reached = false
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code, reached
	}
	const fort, app = "127.0.0.1:18000", "http://one.localhost:16999"
	paths := []string{"/oauth2/authorize", "/oauth2/token", "/.well-known/openid-configuration", "/api/discovery",
		"/api/apps/launch", "/v1/routes", "/v1/health", "/metrics"}

	for _, p := range paths {
		for _, host := range []string{"one.localhost:16999", "one.localhost:18000", "ONE.localhost", "one.localhost.", "localhost:18000"} {
			if code, ok := serve("GET", host, p); code != 404 || ok {
				t.Errorf("%s%s = %d, want 404", host, p, code)
			}
		}
		for _, origin := range []string{app, "HTTP://ONE.LOCALHOST:16999", "null"} {
			for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
				if code, ok := serve(method, fort, p, "Origin", origin); code != 403 || ok {
					t.Errorf("%s %s from %s = %d, want 403", method, p, origin, code)
				}
			}
			if code, ok := serve("GET", fort, p, "Origin", origin, "Connection", "Upgrade", "Upgrade", "websocket"); code != 403 || ok {
				t.Errorf("WebSocket to %s from %s = %d, want 403", p, origin, code)
			}
		}
	}
	if code, ok := serve("POST", fort, "/", "Origin", "http://127.0.0.1:16200", "Origin", app); code != 403 || ok {
		t.Errorf("two origins = %d, want 403", code)
	}

	// Everyone else gets through: programs, the fort's own pages and web views.
	for _, headers := range [][]string{
		{}, {"Origin", "http://127.0.0.1:16200"}, {"Origin", "tauri://localhost"}, {"Origin", "http://tauri.localhost"},
	} {
		if code, ok := serve("POST", fort, "/api/apps/launch", headers...); !ok {
			t.Errorf("%v was refused with %d", headers, code)
		}
	}
}
