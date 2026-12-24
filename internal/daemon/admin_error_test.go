// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"net/http"
	"net/http/httptest"
	"testing"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// checkAdminError checks the whole answer, refusing fields that AdminError lacks.
func checkAdminError(t *testing.T, rr *httptest.ResponseRecorder, status int, header map[string]string, want *pylonv1.AdminError) {
	t.Helper()
	if rr.Code != status {
		t.Errorf("status = %d, want %d", rr.Code, status)
	}
	for _, name := range []string{"Content-Type", "Cache-Control", "WWW-Authenticate"} {
		if got := rr.Header().Get(name); got != header[name] {
			t.Errorf("%s = %q, want %q", name, got, header[name])
		}
	}
	var got pylonv1.AdminError
	if err := protojson.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("not an AdminError: %v\n%s", err, rr.Body)
	}
	if !proto.Equal(&got, want) {
		t.Errorf("body = %s, want %v", rr.Body, want)
	}
}

func TestAdminError_SignIn(t *testing.T) {
	handler := buildTestServerHandler(t, &stubTokenValidator{})
	header := map[string]string{"Content-Type": "application/json", "WWW-Authenticate": "Bearer"}

	for _, tc := range []struct {
		name, authorization, body string
		want                      *pylonv1.AdminError
	}{
		{"no header", "", `{"error":"authentication required","discovery_url":"/api/discovery"}`,
			&pylonv1.AdminError{Error: "authentication required", DiscoveryUrl: "/api/discovery"}},
		{"bad token", "Bearer bad", `{"error":"invalid token"}`, &pylonv1.AdminError{Error: "invalid token"}},
		{"empty token", "Bearer ", `{"error":"invalid token"}`, &pylonv1.AdminError{Error: "invalid token"}},
		{"other scheme", "Basic eDp5", `{"error":"invalid token"}`, &pylonv1.AdminError{Error: "invalid token"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/admin/services", nil)
			if tc.authorization != "" {
				req.Header.Set("Authorization", tc.authorization)
			}
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			checkAdminError(t, rr, http.StatusUnauthorized, header, tc.want)
			if got := rr.Body.String(); got != tc.body {
				t.Errorf("body = %s, want %s", got, tc.body)
			}
		})
	}
}

func TestAdminError_InvalidUTF8(t *testing.T) {
	want := &pylonv1.AdminError{Error: "bad \uFFFD name"}

	rr := httptest.NewRecorder()
	writeError(rr, http.StatusBadRequest, "bad \xff name")
	checkAdminError(t, rr, http.StatusBadRequest,
		map[string]string{"Content-Type": "application/json", "Cache-Control": "no-store"}, want)

	rr = httptest.NewRecorder()
	writeAuthError(rr, &pylonv1.AdminError{Error: "bad \xff name"})
	checkAdminError(t, rr, http.StatusUnauthorized,
		map[string]string{"Content-Type": "application/json", "WWW-Authenticate": "Bearer"}, want)
}
