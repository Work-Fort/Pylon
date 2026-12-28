// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
)

// Decoding drops enum names it doesn't know. A misspelt CA source must not turn
// into the system's CAs that way.
func TestReadRouteRefusesUnknownCASource(t *testing.T) {
	for _, tt := range []struct {
		body string
		ok   bool
	}{
		{`{"route":{"upstream":{"service_endpoint":{"tls_ca_source":"UPSTREAM_CA_SOURCE_INTERNAL"}}}}`, true},
		{`{"route":{"upstream":{"serviceEndpoint":{"tlsCaSource":"UPSTREAM_CA_SOURCE_SYSTEM"}}}}`, true},
		{`{"route":{"upstream":{"service_endpoint":{"tls_ca_source":2}}}}`, true},
		{`{"route":{"upstream":{"service_endpoint":{"tls_ca_source":null}}}}`, true},
		{`{"route":{"upstream":{"static_bundle":{"app_id":"a"}}}}`, true},
		{`{"route":null}`, true},
		{`{}`, true},
		{`{"route":{"upstream":{"service_endpoint":{"tls_ca_source":"INTERNAL"}}}}`, false},
		{`{"route":{"upstream":{"service_endpoint":{"tlsCaSource":"UPSTREAM_CA_SOURCE_OTHER"}}}}`, false},
		{`{"route":{"upstream":{"serviceEndpoint":{"tls_ca_source":""}}}}`, false},
		{`{"route":{"upstream":{"serviceEndpoint":{"tlsCaSource":"x"}}}}`, false},
	} {
		rr := httptest.NewRecorder()
		var got pylonv1.CreateRouteRequest
		ok := readRoute(rr, httptest.NewRequest(http.MethodPost, "/v1/routes", strings.NewReader(tt.body)), &got)
		if ok != tt.ok || !ok && (rr.Code != http.StatusUnprocessableEntity || !strings.Contains(rr.Body.String(), "invalid_route")) {
			t.Errorf("%s: accepted %v, %d %s", tt.body, ok, rr.Code, rr.Body)
		}
	}
}
