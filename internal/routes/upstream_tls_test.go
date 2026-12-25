// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
)

// An http or https route speaks TLS to its endpoint when the route's endpoint
// protocol or the endpoint's URL says https, and checks the host name.
func TestHTTPEndpointProtocol(t *testing.T) {
	const unset = pylonv1.RouteProtocol_ROUTE_PROTOCOL_UNSPECIFIED
	answer := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			io.WriteString(w, "tls") //nolint:errcheck // test
		} else {
			io.WriteString(w, "plain") //nolint:errcheck // test
		}
	})
	plain := httptest.NewServer(answer)
	t.Cleanup(plain.Close)
	secure := httptest.NewUnstartedServer(answer)
	secure.Config.ErrorLog = log.New(io.Discard, "", 0) // refused handshakes
	secure.StartTLS()
	t.Cleanup(secure.Close)

	// The proxy uses the default transport; make it trust the test server.
	roots := x509.NewCertPool()
	roots.AddCert(secure.Certificate())
	old := http.DefaultTransport
	trusting := old.(*http.Transport).Clone()
	trusting.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	http.DefaultTransport = trusting
	t.Cleanup(func() {
		trusting.CloseIdleConnections()
		http.DefaultTransport = old
	})

	plainHost := strings.TrimPrefix(plain.URL, "http://")
	secureHost := strings.TrimPrefix(secure.URL, "https://")
	// The test certificate is valid for 127.0.0.1, not for localhost.
	otherName := strings.Replace(secureHost, "127.0.0.1", "localhost", 1)
	for _, tt := range []struct {
		name, endpoint string
		protocol       pylonv1.RouteProtocol
		status         int
		body           string
	}{
		{"unset with an http url", "http://" + plainHost, unset, 200, "plain"},
		{"http with an http url", "http://" + plainHost, pHTTP, 200, "plain"},
		{"https with an http url", "http://" + secureHost, pHTTPS, 200, "tls"},
		{"https with an https url", "https://" + secureHost, pHTTPS, 200, "tls"},
		{"unset with an https url", "https://" + secureHost, unset, 200, "tls"},
		{"https with an http url and another host name", "http://" + otherName, pHTTPS, 502, ""},
		{"https with an https url and another host name", "https://" + otherName, pHTTPS, 502, ""},
		{"https never falls back to plain http", "http://" + plainHost, pHTTPS, 502, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			store := openStore(t)
			g := New(Config{PublicURL: ownURL, Store: store, Validator: tokenIsSubject{}, Projects: membersOf{"prj": "ann"}})
			t.Cleanup(g.Close)
			addEndpoint(t, store, "ep_1", "prj", tt.endpoint)
			port := freePort(t)
			in := endpointRoute(port, "a.test")
			in.GetUpstream().GetServiceEndpoint().Protocol = tt.protocol
			mustCreate(t, g, in)
			status, body := httpStatus(t, port, "ann")
			if status != tt.status || (tt.body != "" && body != tt.body) {
				t.Errorf("got %d %q, want %d %q", status, body, tt.status, tt.body)
			}
		})
	}
}

func TestProxyURL(t *testing.T) {
	const unset = pylonv1.RouteProtocol_ROUTE_PROTOCOL_UNSPECIFIED
	for _, tt := range []struct {
		endpoint string
		protocol pylonv1.RouteProtocol
		want     string
	}{
		{"http://svc.test", unset, "http://svc.test"},
		{"http://svc.test:8080", pHTTPS, "https://svc.test:8080"},
		{"http://svc.test", pHTTPS, "https://svc.test:80"},
		{"http://[::1]", pHTTPS, "https://[::1]:80"},
		{"https://svc.test", pHTTPS, "https://svc.test"},
		{"https://svc.test", pHTTP, "https://svc.test"},
	} {
		u, err := url.Parse(tt.endpoint)
		if err != nil {
			t.Fatal(err)
		}
		r := mkRoute("", pHTTP, 9000, "a.test", "", func(r *pylonv1.Route) {
			r.GetUpstream().GetServiceEndpoint().Protocol = tt.protocol
		})
		if got := proxyURL(target{route: r, endpoint: u}).String(); got != tt.want {
			t.Errorf("%s with protocol %v: %s, want %s", tt.endpoint, tt.protocol, got, tt.want)
		}
		if u.String() != tt.endpoint {
			t.Errorf("the endpoint's own URL changed to %s", u)
		}
	}
}
