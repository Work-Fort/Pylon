// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"crypto/tls"
	"testing"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func secured(port uint32, host, source string) *pylonv1.Route {
	r := endpointRoute(port, host)
	r.Listener.Protocol = pHTTPS
	r.Listener.Certificate = &pylonv1.ListenerCertificate{Source: source}
	return r
}

// A route that may no longer use its name can still be disabled, renamed and
// enabled, but not moved to another name.
func TestUpdateAfterLosingTheName(t *testing.T) {
	ctx := context.Background()
	settings := domain.CertificateSettings{PublicEnabled: true, PublicNamesPerWeek: 5}
	for name, tc := range map[string]struct {
		source string
		lose   func(domain.Store) error
	}{
		"grant removed": {"internal", func(s domain.Store) error { return s.DeleteHostGrant(ctx, "prj", "in.test") }},
		"public grant removed": {"public", func(s domain.Store) error {
			return s.PutHostGrant(ctx, domain.HostGrant{ProjectID: "prj", Suffix: "out.test"})
		}},
		"suffix now internal": {"public", func(s domain.Store) error { return s.AddInternalSuffix(ctx, "out.test") }},
		"public turned off": {"public", func(s domain.Store) error {
			return s.PutCertificateSettings(ctx, domain.CertificateSettings{PublicNamesPerWeek: 5})
		}},
		"no new names": {"public", func(s domain.Store) error {
			return s.PutCertificateSettings(ctx, domain.CertificateSettings{PublicEnabled: true})
		}},
	} {
		t.Run(name, func(t *testing.T) {
			store := openStore(t)
			g := New(Config{Store: store})
			defer g.Close()
			addEndpoint(t, store, "ep_1", "prj", "http://127.0.0.1:1")
			for _, err := range []error{
				store.PutCertificateSettings(ctx, settings),
				store.AddInternalSuffix(ctx, "in.test"),
				store.PutHostGrant(ctx, domain.HostGrant{ProjectID: "prj", Suffix: "in.test"}),
				store.PutHostGrant(ctx, domain.HostGrant{ProjectID: "prj", Suffix: "out.test", Public: true}),
			} {
				if err != nil {
					t.Fatal(err)
				}
			}
			suffix := map[string]string{"internal": ".in.test", "public": ".out.test"}[tc.source]
			r, err := g.Create(ctx, secured(freePort(t), "a"+suffix, tc.source), operator)
			if err != nil {
				t.Fatal(err)
			}
			if err := tc.lose(store); err != nil {
				t.Fatal(err)
			}

			update := func(edit func(*pylonv1.Route), disabled *bool) error {
				in := cloneInput(r)
				if edit != nil {
					edit(in)
				}
				out, err := g.Update(ctx, r.GetId(), in, r.GetRevision(), disabled, operator)
				if err == nil {
					r = out
				}
				return err
			}
			yes, no := true, false
			if err := update(func(r *pylonv1.Route) { r.DisplayName = "New name" }, nil); err != nil {
				t.Errorf("rename: %v", err)
			}
			if err := update(nil, &yes); err != nil || r.GetStatus().GetState() != pylonv1.RouteState_ROUTE_STATE_DISABLED {
				t.Errorf("disable: %v, %v", err, r.GetStatus())
			}
			if err := update(nil, &no); err != nil || r.GetStatus().GetState() == pylonv1.RouteState_ROUTE_STATE_ACTIVE {
				t.Errorf("enable: %v, %v", err, r.GetStatus())
			}
			code := CodeNameNotAllowed
			if name == "no new names" {
				code = CodeNameQuotaExceeded
			}
			if err := update(func(r *pylonv1.Route) { r.Listener.Match.Host = "b" + suffix }, nil); !hasCode(err, code) {
				t.Errorf("another host: %v, want %s", err, code)
			}
		})
	}
}

// Turning an http route, whose name isn't checked, into a tls one is not the
// same use of the name.
func TestProtocolChangeNeedsGrant(t *testing.T) {
	store := openStore(t)
	g := New(Config{Store: store})
	defer g.Close()
	if _, err := ImportNetworkPolicies(context.Background(), store, "local=127.0.0.0/8"); err != nil {
		t.Fatal(err)
	}
	addEndpoint(t, store, "ep_1", "prj", "http://127.0.0.1:1")
	addEndpoint(t, store, "ep_t", "prj", "tcp://127.0.0.1:1")
	port := freePort(t)
	r := mustCreate(t, g, endpointRoute(port, "a.test"))
	in := rawRoute(pTLS, port, "ep_t", "local", sni("a.test", pylonv1.TlsMode_TLS_MODE_PASSTHROUGH))
	if _, err := g.Update(context.Background(), r.GetId(), in, r.GetRevision(), nil, operator); !hasCode(err, CodeNameNotAllowed) {
		t.Errorf("http to tls: %v", err)
	}
}

// Routes from before Listener.certificate existed keep their operator
// certificate through updates, until their host changes.
func TestUpdateOldTerminateRoute(t *testing.T) {
	ctx := context.Background()
	store := openStore(t)
	pair := selfSigned(t, "old.test")
	g := New(Config{Store: store, Certificates: func(string) (*tls.Certificate, error) { return pair, nil }})
	defer g.Close()
	if _, err := ImportNetworkPolicies(ctx, store, "local=127.0.0.0/8"); err != nil {
		t.Fatal(err)
	}
	addEndpoint(t, store, "ep_1", "prj", "http://127.0.0.1:1")
	addEndpoint(t, store, "ep_t", "prj", "tcp://127.0.0.1:1")
	https := secured(freePort(t), "old.test", "")
	https.Listener.Certificate = nil
	for id, in := range map[string]*pylonv1.Route{
		"rte_https": https,
		"rte_tls":   rawRoute(pTLS, freePort(t), "ep_t", "local", sni("old.test", pylonv1.TlsMode_TLS_MODE_TERMINATE)),
	} {
		r := storeOld(t, g, id, in)
		// No grant and no source, as when it was stored.
		in = cloneInput(r)
		in.DisplayName, in.Listener.Port = "New name", freePort(t)
		out, err := g.Update(ctx, id, in, r.GetRevision(), nil, operator)
		if err != nil {
			t.Errorf("%s: %v", id, err)
			continue
		}
		if out.GetStatus().GetState() != pylonv1.RouteState_ROUTE_STATE_ACTIVE || out.GetListener().GetCertificate() != nil {
			t.Errorf("%s after the update: %v", id, out)
		}
		in.Listener.Match.Host = "new.test"
		if _, err := g.Update(ctx, id, in, out.GetRevision(), nil, operator); !hasCode(err, CodeInvalidRoute) {
			t.Errorf("%s: new host without a source: %v", id, err)
		}
		in.Listener.Certificate = &pylonv1.ListenerCertificate{Source: "internal"}
		if _, err := g.Update(ctx, id, in, out.GetRevision(), nil, operator); !hasCode(err, CodeNameNotAllowed) {
			t.Errorf("%s: new host without a grant: %v", id, err)
		}
		if err := g.Delete(ctx, id, operator); err != nil {
			t.Fatal(err)
		}
	}
	// New routes always need a source.
	if _, err := g.Create(ctx, https, operator); !hasCode(err, CodeInvalidRoute) {
		t.Errorf("new route without a source: %v", err)
	}
}
