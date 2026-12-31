// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"strings"
	"testing"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// Behind an https listener of its own, a preview has that port in its origin, and
// is served with a wildcard certificate of a ticket route.
func TestPreviewOnHTTPSListener(t *testing.T) {
	store, port := openStore(t), freePort(t)
	addEndpoint(t, store, "ep_1", "prj", "http://127.0.0.1:9")
	tickets, err := NewTickets(TicketConfig{Domain: appDomain, Store: store, Access: &fakeAccess{}, Files: fakeFiles{}})
	if err != nil {
		t.Fatal(err)
	}
	wildcard, pool := selfSigned(t, "*."+appDomain), x509.NewCertPool()
	pool.AddCert(mustParse(t, wildcard))
	g := New(Config{
		PublicURL: ownURL, Store: store, Tickets: tickets, Previews: &PreviewConfig{Store: store, SingleUser: true},
		Certificates: func(string) (*tls.Certificate, error) { return wildcard, nil },
	})
	t.Cleanup(g.Close)
	if got := g.Previews().OriginPattern(); got != "https://*."+appDomain {
		t.Errorf("pattern without a listener: %q", got)
	}
	r := ticketRoute(port, appHost)
	r.Listener.Protocol = pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTPS
	r.Listener.TlsMode = pylonv1.TlsMode_TLS_MODE_TERMINATE
	storeOld(t, g, "rte_1", r)
	if got, want := g.Previews().OriginPattern(), fmt.Sprintf("https://*.%s:%d", appDomain, port); got != want {
		t.Errorf("pattern %q, want %q", got, want)
	}

	ref, err := g.Previews().Register(t.Context(), &pylonv1.CreatePreviewTargetRequest{Target: &pylonv1.CreatePreviewTargetRequest_Local{Local: &pylonv1.LocalPreviewTarget{EndpointId: "ep_1"}}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := g.Previews().Create(t.Context(), domain.Claims{AuthMethod: domain.AuthOIDC, Issuer: "i", Subject: "s"}, ref, ownURL)
	if err != nil {
		t.Fatal(err)
	}
	get := func(sni string) (int, error) {
		c := http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: sni}}}
		defer c.CloseIdleConnections()
		req, err := http.NewRequest("GET", fmt.Sprintf("https://127.0.0.1:%d%s", port, previewPrefix), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = strings.TrimPrefix(p.GetOrigin(), "https://")
		resp, err := c.Do(req)
		if err != nil {
			return 0, err
		}
		resp.Body.Close()
		return resp.StatusCode, nil
	}
	if status, err := get(p.GetPreviewId() + "." + appDomain); status != 200 {
		t.Errorf("launch page: %d, %v", status, err)
	}
	if status, err := get(appHost); status != http.StatusMisdirectedRequest {
		t.Errorf("on a connection for another host: %d, %v", status, err)
	}
	if status, err := get("nobody." + appDomain); err == nil {
		t.Errorf("a host that isn't a preview's: %d", status)
	}
}

func TestNoRouteTakesThePreviewHosts(t *testing.T) {
	f := newTicketFixture(t)
	if _, err := f.g.Create(t.Context(), ticketRoute(f.port, "pv-"+strings.Repeat("a", 32)+"."+appDomain), operator); err == nil {
		t.Error("a route took the host of a preview")
	}
	f.create(ticketRoute(f.port, "pv-mine."+appDomain))
}
