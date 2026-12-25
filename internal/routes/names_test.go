// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"crypto/tls"
	"errors"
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
			return s.PutHostGrant(ctx, domain.HostGrant{ProjectID: "prj", Suffix: "out.test", Sources: []string{"internal"}}, nil)
		}},
		"public only": {"internal", func(s domain.Store) error {
			return s.PutHostGrant(ctx, domain.HostGrant{ProjectID: "prj", Suffix: "in.test", Sources: []string{"public"}}, nil)
		}},
		"suffix now internal": {"public", func(s domain.Store) error { return s.AddInternalSuffix(ctx, "out.test") }},
		"public turned off": {"public", func(s domain.Store) error {
			return putSettings(ctx, s, domain.CertificateSettings{PublicNamesPerWeek: 5})
		}},
		"no new names": {"public", func(s domain.Store) error {
			return putSettings(ctx, s, domain.CertificateSettings{PublicEnabled: true})
		}},
	} {
		t.Run(name, func(t *testing.T) {
			store := openStore(t)
			g := New(Config{PublicURL: ownURL, Store: store})
			defer g.Close()
			addEndpoint(t, store, "ep_1", "prj", "http://127.0.0.1:1")
			for _, err := range []error{
				putSettings(ctx, store, settings),
				store.AddInternalSuffix(ctx, "in.test"),
				store.PutHostGrant(ctx, domain.HostGrant{ProjectID: "prj", Suffix: "in.test", Sources: []string{"internal"}}, nil),
				store.PutHostGrant(ctx, domain.HostGrant{ProjectID: "prj", Suffix: "out.test", Sources: []string{"internal", "public"}}, nil),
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
	g := New(Config{PublicURL: ownURL, Store: store})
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
	g := New(Config{PublicURL: ownURL, Store: store, Certificates: func(string) (*tls.Certificate, error) { return pair, nil }})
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

// Disabling and renaming work whatever became of the endpoint, address or host
// of a route. Other changes are checked in full.
func TestDisableAndRenameAlwaysWork(t *testing.T) {
	ctx := context.Background()
	yes, no := true, false
	local := func(t *testing.T, store domain.Store) {
		t.Helper()
		if _, err := ImportNetworkPolicies(ctx, store, "local=127.0.0.0/8"); err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		// setup returns a route that Create would refuse now.
		setup func(*testing.T, domain.Store, *Registry) *pylonv1.Route
		code  string // of the refusal of any other change
		// enabled is the state after enabling the route, or 0 if that is refused.
		enabled pylonv1.RouteState
	}{
		"endpoint deleted": {func(t *testing.T, store domain.Store, g *Registry) *pylonv1.Route {
			r := mustCreate(t, g, endpointRoute(freePort(t), "a.test"))
			if err := g.DeleteEndpoint(ctx, "ep_1", operator); err != nil {
				t.Fatal(err)
			}
			return r
		}, CodeUpstreamNotAllowed, pylonv1.RouteState_ROUTE_STATE_ACTIVE}, // answers 503
		"address removed": {func(t *testing.T, store domain.Store, g *Registry) *pylonv1.Route {
			in := endpointRoute(freePort(t), "a.test")
			in.Listener.Bind = &pylonv1.ListenerBind{Scope: pylonv1.BindScope_BIND_SCOPE_PRIVATE, Address: "10.255.0.1"}
			r, err := g.Create(ctx, in, operator)
			if err != nil {
				t.Fatal(err)
			}
			if err := g.Reconfigure(ctx, Change{Binds: &Binds{}}); err != nil {
				t.Fatal(err)
			}
			return r
		}, CodeBindNotAllowed, pylonv1.RouteState_ROUTE_STATE_FAILED},
		"host shared with another project": {func(t *testing.T, store domain.Store, g *Registry) *pylonv1.Route {
			local(t, store)
			addEndpoint(t, store, "ep_t", "prj", "tcp://127.0.0.1:1")
			addEndpoint(t, store, "ep_o", "other", "tcp://127.0.0.1:1")
			other := rawRoute(pTLS, freePort(t), "ep_o", "local", sni("a.test", pylonv1.TlsMode_TLS_MODE_PASSTHROUGH))
			other.ProjectId = "other"
			storeOld(t, g, "rte_other", other)
			return storeOld(t, g, "rte_mine", rawRoute(pTLS, freePort(t), "ep_t", "local", sni("a.test", pylonv1.TlsMode_TLS_MODE_PASSTHROUGH)))
		}, CodeListenerConflict, 0},
	} {
		t.Run(name, func(t *testing.T) {
			store := openStore(t)
			binds, err := NewBinds([]string{"10.255.0.1"})
			if err != nil {
				t.Fatal(err)
			}
			g := New(Config{PublicURL: ownURL, Store: store, Binds: binds})
			defer g.Close()
			addEndpoint(t, store, "ep_1", "prj", "http://127.0.0.1:1")
			r := tc.setup(t, store, g)

			update := func(in *pylonv1.Route, disabled *bool) error {
				out, err := g.Update(ctx, r.GetId(), in, r.GetRevision(), disabled, operator)
				if err == nil {
					r = out
				}
				return err
			}
			renamed := cloneInput(r)
			renamed.DisplayName = "New name"
			if err := update(renamed, nil); err != nil || r.GetDisplayName() != "New name" {
				t.Errorf("rename: %v", err)
			}
			moved := cloneInput(r)
			moved.Listener.Port = freePort(t)
			for _, d := range []*bool{nil, &yes} {
				if err := update(moved, d); !hasCode(err, tc.code) {
					t.Errorf("another port, disabled %v: %v, want %s", d != nil, err, tc.code)
				}
			}
			if err := update(cloneInput(r), &yes); err != nil || !disabledRoute(r) {
				t.Errorf("disable: %v, %v", err, r.GetStatus())
			}
			again := cloneInput(r)
			again.DisplayName = "Newer name"
			if err := update(again, nil); err != nil || !disabledRoute(r) {
				t.Errorf("rename while disabled: %v, %v", err, r.GetStatus())
			}
			err = update(cloneInput(r), &no)
			if tc.enabled == 0 {
				if !hasCode(err, tc.code) || !disabledRoute(r) {
					t.Errorf("enable: %v, want %s", err, tc.code)
				}
			} else if s := r.GetStatus(); err != nil || s.GetState() != tc.enabled {
				t.Errorf("enable: %v, %v, want %v", err, s, tc.enabled)
			}
		})
	}
}

// Plain http routes need a grant only while the setting is on, and then only
// for a name they don't have yet. Stored routes keep running.
func TestCheckHTTPNames(t *testing.T) {
	ctx := context.Background()
	store := openStore(t)
	g := New(Config{PublicURL: ownURL, Store: store})
	defer g.Close()
	addEndpoint(t, store, "ep_1", "prj", "http://127.0.0.1:1")
	addEndpoint(t, store, "ep_o", "other", "http://127.0.0.1:1")
	turn := func(on bool) {
		t.Helper()
		if err := putSettings(ctx, store, domain.CertificateSettings{CheckHTTPNames: on}); err != nil {
			t.Fatal(err)
		}
	}
	port := freePort(t)

	// Off by default.
	r := mustCreate(t, g, endpointRoute(port, "old.test"))
	turn(true)
	if err := g.store.PutHostGrant(ctx, domain.HostGrant{ProjectID: "prj", Suffix: "in.test", Sources: []string{"internal"}}, nil); err != nil {
		t.Fatal(err)
	}
	if err := g.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	active := func(what string) {
		t.Helper()
		got, err := g.Get(ctx, r.GetId(), operator)
		if err != nil || got.GetStatus().GetState() != pylonv1.RouteState_ROUTE_STATE_ACTIVE {
			t.Errorf("%s: %v, %v", what, got.GetStatus(), err)
		}
	}
	active("stored route")

	for _, host := range []string{"in.test", "a.in.test"} {
		mustCreate(t, g, endpointRoute(port, host))
	}
	for _, host := range []string{"new.test", "notin.test"} {
		_, err := g.Create(ctx, endpointRoute(port, host), operator)
		var re *Error
		if !errors.As(err, &re) || re.Code != CodeNameNotAllowed || re.Field != hostField {
			t.Errorf("%s: %v", host, err)
		}
	}
	// A grant is for one project.
	other := endpointRoute(port, "b.in.test")
	other.ProjectId = "other"
	other.GetUpstream().GetServiceEndpoint().EndpointId = "ep_o"
	if _, err := g.Create(ctx, other, operator); !hasCode(err, CodeNameNotAllowed) {
		t.Errorf("grant of another project: %v", err)
	}

	update := func(edit func(*pylonv1.Route), disabled *bool) error {
		in := cloneInput(r)
		edit(in)
		out, err := g.Update(ctx, r.GetId(), in, r.GetRevision(), disabled, operator)
		if err == nil {
			r = out
		}
		return err
	}
	yes, no := true, false
	for _, d := range []*bool{&yes, &no} {
		if err := update(func(*pylonv1.Route) {}, d); err != nil {
			t.Errorf("disabled %v: %v", *d, err)
		}
	}
	if err := update(func(r *pylonv1.Route) { r.Listener.Match.PathPrefix = "/x" }, nil); err != nil {
		t.Errorf("same host: %v", err)
	}
	active("changed route on the same host")
	toHost := func(host string) func(*pylonv1.Route) {
		return func(r *pylonv1.Route) { r.Listener.Match.Host = host }
	}
	if err := update(toHost("new.test"), nil); !hasCode(err, CodeNameNotAllowed) {
		t.Errorf("another host: %v", err)
	}
	if err := update(toHost("c.in.test"), nil); err != nil {
		t.Errorf("another host with a grant: %v", err)
	}
	turn(false)
	if err := update(toHost("new.test"), nil); err != nil {
		t.Errorf("another host, turned off: %v", err)
	}
}

// putSettings replaces the certificate settings, without the checks of the API.
func putSettings(ctx context.Context, store domain.Store, s domain.CertificateSettings) error {
	_, err := store.UpdateCertificateSettings(ctx, func(cur *domain.CertificateSettings) error {
		*cur = s
		return nil
	})
	return err
}
