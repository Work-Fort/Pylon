// SPDX-License-Identifier: Apache-2.0
package apiclient

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/proto"
)

func TestRefusalReadsEveryErrorType(t *testing.T) {
	for _, tt := range []struct {
		body proto.Message
		want string
	}{
		{&pylonv1.AdminError{Error: "no"}, "no"},
		{&pylonv1.RouteError{Code: "invalid_route", Message: "Bad.", Field: "route.listener"}, "Bad. (invalid_route, field route.listener)"},
		{&pylonv1.RouteError{Code: "not_found", Message: "Gone."}, "Gone. (not_found)"},
		{&pylonv1.RouteError{Code: "not_found"}, "not_found"},
		{&pylonv1.RouteError{Message: "Gone."}, "Gone."},
		{&pylonv1.NetworkPolicyError{Code: "invalid_policy", Message: "Bad.", Field: "source_cidrs"}, "Bad. (invalid_policy, field source_cidrs)"},
		{&pylonv1.CeremonyOriginError{Code: "stale_revision", Message: "Old.", Field: "origin"}, "Old. (stale_revision, field origin)"},
		{&pylonv1.RouteError{}, ""},
	} {
		raw, err := wire.Marshal(tt.body)
		if err != nil {
			t.Fatal(err)
		}
		if got := refusal(raw); got != tt.want {
			t.Errorf("refusal(%s) = %q, want %q", raw, got, tt.want)
		}
	}
	if got := refusal([]byte("<html>")); got != "" {
		t.Errorf("refusal of HTML = %q", got)
	}
}

func TestListStopsAtARepeatedPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"routes":[{"id":"rte_1"}],"next_page_token":"1"}`) //nolint:errcheck // test
	}))
	defer srv.Close()
	c := Connection{url: srv.URL}
	_, err := c.List(t.Context(), "/v1/routes", nil, "routes", &pylonv1.ListRoutesResponse{})
	if err == nil || !strings.Contains(err.Error(), "same page twice") {
		t.Errorf("error = %v", err)
	}
}
