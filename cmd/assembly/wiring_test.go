// SPDX-License-Identifier: Apache-2.0
package assembly

import (
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	pylonDaemon "github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
)

// Without a client ID, discovery keeps its oidc object but offers no sign-in.
func TestExternalSignInDiscovery(t *testing.T) {
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"jwks_uri":%q}`, srv.URL+"/v1/jwks")
	})
	mux.HandleFunc("GET /v1/jwks", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"keys":[]}`)
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	const passport = "https://passport.example"
	for name, tc := range map[string]struct {
		opts Options
		want string
	}{
		"audiences only": {
			Options{OIDCIssuer: passport, OIDCJWKSURL: srv.URL + "/v1/jwks", OIDCAudiences: "https://fort.example", OIDCScopes: "openid,profile"},
			`{"oidc":{"issuer_url":"https://passport.example","client_id":"","scopes":[]}}`,
		},
		"client ID and JWKS URL": {
			Options{OIDCIssuer: passport, OIDCJWKSURL: srv.URL + "/v1/jwks", OIDCClientID: "pylon", OIDCAudiences: "https://fort.example", OIDCScopes: "openid,profile"},
			`{"oidc":{"issuer_url":"https://passport.example","client_id":"pylon","scopes":["openid","profile"]}}`,
		},
		"client ID, default scopes": {
			Options{OIDCIssuer: srv.URL, OIDCClientID: "pylon"},
			`{"oidc":{"issuer_url":"` + srv.URL + `","client_id":"pylon","scopes":["openid","profile","email","groups"]}}`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			auth, err := externalSignIn(t.Context(), tc.opts, nil)
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			pylonDaemon.HandleDiscovery(domain.DiscoveryResponse{OIDC: auth.discovery})(rec, httptest.NewRequest("GET", "/api/discovery", nil))
			if got := strings.TrimSpace(rec.Body.String()); got != tc.want {
				t.Errorf("discovery = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestEndpointSources(t *testing.T) {
	long := strings.Repeat("a", 64)
	for _, tt := range []struct {
		name, nexus, sources string
		want                 map[string]string
		wantErr              string
	}{
		{name: "none", want: map[string]string{}},
		{name: "blank", sources: "  ", want: map[string]string{}},
		{name: "only Nexus", nexus: "nexus-a, nexus-b,nexus-a", want: map[string]string{"nexus-a": "nexus", "nexus-b": "nexus"}},
		{name: "one", sources: "service-starport=starport", want: map[string]string{"service-starport": "starport"}},
		{name: "several, trimmed", nexus: "nexus-a", sources: " service-starport = starport ,\tci=builds_2, cd=builds_2,nexus-b=nexus",
			want: map[string]string{"nexus-a": "nexus", "service-starport": "starport", "ci": "builds_2", "cd": "builds_2", "nexus-b": "nexus"}},
		{name: "longest source", sources: "ci=" + long, want: map[string]string{"ci": long}},

		{name: "no =", sources: "ci", wantErr: "is not <name>=<source>"},
		{name: "no name", sources: " =starport", wantErr: "is not <name>=<source>"},
		{name: "no source", sources: "ci= ", wantErr: "is not <name>=<source>"},
		{name: "empty entry", sources: "ci=builds,,cd=builds", wantErr: "is not <name>=<source>"},
		{name: "trailing comma", sources: "ci=builds,", wantErr: "is not <name>=<source>"},
		{name: "space in the name", sources: "c i=builds", wantErr: "must not contain spaces"},
		{name: "tab in the name", sources: "c\ti=builds", wantErr: "must not contain spaces"},
		{name: "wildcard", sources: "*=builds", wantErr: "must not contain spaces or '*'"},
		{name: "wildcard in the name", sources: "ci-*=builds", wantErr: "must not contain spaces or '*'"},
		{name: "uppercase source", sources: "ci=Builds", wantErr: `the source "Builds" must be`},
		{name: "source starts with a dash", sources: "ci=-builds", wantErr: `the source "-builds" must be`},
		{name: "second =", sources: "ci=a=b", wantErr: `the source "a=b" must be`},
		{name: "wildcard source", sources: "ci=*", wantErr: `the source "*" must be`},
		{name: "source too long", sources: "ci=" + long + "a", wantErr: "must be 1 to 64"},
		{name: "operator", sources: "ci=operator", wantErr: `can't have the source "operator"`},
		{name: "listed twice", sources: "ci=builds, ci=starport", wantErr: `"ci" is listed twice`},
		{name: "same pair twice", sources: "ci=builds,ci=builds", wantErr: `"ci" is listed twice`},
		{name: "also Nexus", nexus: "nexus-a", sources: "nexus-a=starport", wantErr: `"nexus-a" is also in --nexus-identities`},
		{name: "also Nexus, same source", nexus: "nexus-a", sources: "nexus-a=nexus", wantErr: `"nexus-a" is also in --nexus-identities`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := endpointSources(Options{NexusIdentities: tt.nexus, EndpointSources: tt.sources})
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || !maps.Equal(got, tt.want) {
				t.Errorf("sources = %v (error %v), want %v", got, err, tt.want)
			}
		})
	}
}

// Events need a certificate that stands for Nexus, whichever option says so.
func TestWebhookSecretNeedsNexusIdentity(t *testing.T) {
	const refused = "--nexus-webhook-secret-file needs"
	for _, tt := range []struct {
		nexus, sources string
		refused        bool
	}{
		{"", "", true},
		{"", "service-starport=starport", true},
		{"nexus-a", "", false},
		{"", "service-starport=starport,nexus-a=nexus", false},
	} {
		// Without a certificate for Nexus, the follower always fails later.
		opts := Options{NexusURLs: "https://nexus.example", NexusSecretFile: "secret", NexusIdentities: tt.nexus, EndpointSources: tt.sources}
		sources, err := endpointSources(opts)
		if err != nil {
			t.Fatal(err)
		}
		_, err = newFollower(opts, sources, nil)
		if err == nil || strings.Contains(err.Error(), refused) != tt.refused {
			t.Errorf("%q, %q: error = %v, want refused = %v", tt.nexus, tt.sources, err, tt.refused)
		}
	}
}

// Apps listen where --bind says, with ::1 next to the default.
func TestLocalOriginsFollowBind(t *testing.T) {
	for bind, want := range map[string][]string{"127.0.0.1": {"127.0.0.1", "::1"}, "0.0.0.0": {"0.0.0.0"}} {
		local, err := localOrigins(Options{LocalAuth: true, Bind: bind, Port: 18000, LocalAppPort: 17000})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(local.Addresses, want) {
			t.Errorf("--bind %s: %v, want %v", bind, local.Addresses, want)
		}
	}
}
