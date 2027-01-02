// SPDX-License-Identifier: Apache-2.0
package storetest

import (
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func testServiceOrder(t *testing.T, newDB New) {
	ctx, open := t.Context(), newDB(t)
	s := open(t)
	var created []domain.ServiceRecord
	for _, name := range []string{"c", "a", "b"} {
		svc, err := s.CreateService(ctx, domain.ServiceRecord{Name: name, URL: "https://" + name + ".example.com",
			ProbeURL: "http://" + name, HealthPath: "/h", Label: "Ünï", Route: "/" + name, Display: "nav"})
		must(t, err)
		created = append(created, svc)
	}
	var err error
	created[0].Label = "changed" // which doesn't move it
	created[0], err = s.UpdateService(ctx, created[0])
	must(t, err)
	if got, err := open(t).ListServices(ctx); err != nil || !reflect.DeepEqual(got, created) {
		t.Errorf("got %+v, %v; want %+v, also with the same times", got, err, created)
	}
	// Records without a name don't collide.
	for _, url := range []string{"https://x.example.com", "https://y.example.com"} {
		if _, err := s.CreateService(ctx, domain.ServiceRecord{URL: url}); err != nil {
			t.Error(err)
		}
	}
}

func testSettings(t *testing.T, newDB New) {
	ctx, open := t.Context(), newDB(t)
	s := open(t)
	if set, err := s.SettingsSet(ctx); err != nil || len(set) != 0 {
		t.Fatalf("set at first: %v, %v", set, err)
	}
	if _, err := s.ImportSettings(ctx, domain.Settings{}, domain.SettingFortName); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("import before seeding: %v", err)
	}
	unnamed := seed
	unnamed.Settings.FortName = ""
	_, err := s.Seed(ctx, unnamed)
	must(t, err)
	if set, err := s.SettingsSet(ctx); err != nil || len(set) != 0 {
		t.Fatalf("set by seeding without a name: %v, %v", set, err)
	}

	// An empty value that somebody chose stays.
	cur, err := s.GetSettings(ctx)
	must(t, err)
	cur.PublicURL = "https://fort.example.com"
	must(t, s.PutSettings(ctx, cur, domain.SettingAppDomain))
	from := domain.Settings{FortName: "imported", RoutePrivateAddresses: []string{"10.0.0.1", "fd00::1"}, AppDomain: "apps.example", PollInterval: "99s"}
	all := []domain.SettingName{domain.SettingFortName, domain.SettingRoutePrivateAddresses, domain.SettingAppDomain}
	if _, err := s.ImportSettings(ctx, from, domain.SettingFortName, "no-such-setting"); err == nil {
		t.Error("imported an unknown setting")
	}
	got, err := s.ImportSettings(ctx, from, all...)
	if err != nil || !slices.Equal(got, all[:2]) {
		t.Errorf("imported %v, %v; want %v", got, err, all[:2])
	}
	want := domain.Settings{FortName: "imported", PollInterval: "10s", ProbeTimeout: "5s",
		RoutePrivateAddresses: from.RoutePrivateAddresses, PublicURL: cur.PublicURL}
	s = open(t)
	if got, err := s.GetSettings(ctx); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, %v; want %+v", got, err, want)
	}
	if got, err := s.ImportSettings(ctx, domain.Settings{FortName: "again"}, all...); err != nil || len(got) != 0 {
		t.Errorf("imported again: %v, %v", got, err)
	}
	if set, err := s.SettingsSet(ctx); err != nil || len(set) != 3 {
		t.Errorf("set: %v, %v", set, err)
	}
}

func testBootstrapAdmins(t *testing.T, newDB New) {
	ctx, open := t.Context(), newDB(t)
	s := open(t)
	admins := []domain.PrincipalRef{{Type: "user", Principal: "root"}, {Type: "mtls", Principal: "ci"}, {Type: "user", Principal: "root"}}
	imports := func(admins []domain.PrincipalRef, want bool, grants int) {
		t.Helper()
		if got, err := s.ImportBootstrapAdmins(ctx, admins); err != nil || got != want {
			t.Fatalf("imported = %v, %v; want %v", got, err, want)
		}
		if list, err := s.ListGrants(ctx); err != nil || len(list) != grants {
			t.Fatalf("grants = %+v, %v; want %d", list, err, grants)
		}
	}
	imports(nil, false, 0) // still open
	imports(admins, true, 2)
	s = open(t)
	imports([]domain.PrincipalRef{{Type: "user", Principal: "mallory"}}, false, 2)
	list, err := s.ListGrants(ctx)
	if err != nil || list[0].Principal != "root" || list[1].Principal != "ci" || list[0].CreatedAt.IsZero() {
		t.Errorf("grants = %+v, %v; want them in creation order", list, err)
	}

	// A super admin rules out a later import.
	s = newDB(t)(t)
	_, err = s.CreateGrant(ctx, domain.Grant{PrincipalType: "user", Principal: "alice", Role: "super_admin"})
	must(t, err)
	imports(nil, false, 1)
	imports(admins, false, 1)

	for _, g := range []domain.Grant{{PrincipalType: "robot", Principal: "x", Role: "operator"}, {PrincipalType: "user", Principal: "x", Role: "king"}} {
		if _, err := s.CreateGrant(ctx, g); err == nil || errors.Is(err, domain.ErrConflict) {
			t.Errorf("grant %+v: %v", g, err)
		}
	}
	if err := s.DeleteGrant(ctx, "grt_none", domain.RoleSuperAdmin, true); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("delete an unknown grant: %v", err)
	}
}

// Text sorts by bytes, whatever the locale of the database server.
func testGroupMemberOrder(t *testing.T, newDB New) {
	ctx, s := t.Context(), newDB(t)(t)
	want := []string{"B", "_x", "a", "a-b", "a.b", "ab", "é"}
	for _, group := range []string{"é", "ab", "a.b", "a-b", "a", "_x", "B"} {
		_, err := s.AddGroupMember(ctx, domain.GroupMember{Group: group, PrincipalType: "user", Principal: "p"}, domain.RoleSuperAdmin)
		must(t, err)
		must(t, s.AddInternalSuffix(ctx, group))
		must(t, s.PutHostGrant(ctx, domain.HostGrant{ProjectID: "p", Suffix: group}, nil))
		_, _, err = s.LockRouteCertificate(ctx, group, "h", time.Now(), time.Now())
		must(t, err)
		_, err = s.CreateCeremonyOrigin(ctx, domain.CeremonyOrigin{ID: group})
		must(t, err)
	}
	check := func(what string, got []string, err error) {
		t.Helper()
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %q, %v; want %q", what, got, err, want)
		}
	}
	members, err := s.ListGroupMembers(ctx)
	check("members", collect(members, func(m domain.GroupMember) string { return m.Group }), err)
	suffixes, err := s.ListInternalSuffixes(ctx)
	check("suffixes", suffixes, err)
	grants, err := s.ListHostGrants(ctx)
	check("host grants", collect(grants, func(g domain.HostGrant) string { return g.Suffix }), err)
	certs, err := s.ListRouteCertificates(ctx)
	check("certificates", collect(certs, func(c domain.RouteCertificate) string { return c.Host }), err)
	origins, err := s.ListCeremonyOrigins(ctx)
	check("ceremony origins", collect(origins, func(o domain.CeremonyOrigin) string { return o.ID }), err)
}

func collect[T any](list []T, f func(T) string) []string {
	out := make([]string, len(list))
	for i, v := range list {
		out[i] = f(v)
	}
	return out
}

func testHostNames(t *testing.T, newDB New) {
	ctx, s := t.Context(), newDB(t)(t)
	must(t, s.AddInternalSuffix(ctx, "corp.test"))
	must(t, s.AddInternalSuffix(ctx, "corp.test")) // again
	public := domain.HostGrant{ProjectID: "p", Suffix: "a.corp.test", Sources: []string{"internal", "public"}}
	stored := func(want ...string) func([]string) error {
		return func(got []string) error {
			if !slices.Equal(got, want) {
				t.Errorf("check got %q, want %q", got, want)
			}
			return nil
		}
	}
	must(t, s.PutHostGrant(ctx, public, stored()))
	refusal := errors.New("refused")
	if err := s.PutHostGrant(ctx, domain.HostGrant{ProjectID: "p", Suffix: "a.corp.test"}, func([]string) error { return refusal }); !errors.Is(err, refusal) {
		t.Errorf("refused grant: %v", err)
	}
	if list, err := s.ListHostGrants(ctx); err != nil || !reflect.DeepEqual(list, []domain.HostGrant{public}) {
		t.Errorf("grants = %+v, %v; want %+v", list, err, public)
	}

	var exposed *domain.ExposedNamesError
	if err := s.DeleteInternalSuffix(ctx, "corp.test"); !errors.As(err, &exposed) {
		t.Errorf("exposing removal: %v", err)
	}
	if list, err := s.ListInternalSuffixes(ctx); err != nil || len(list) != 1 {
		t.Errorf("suffixes after the refusal: %q, %v", list, err)
	}
	internal := public
	internal.Sources = []string{"internal"}
	must(t, s.PutHostGrant(ctx, internal, stored("internal", "public")))
	must(t, s.DeleteInternalSuffix(ctx, "corp.test"))
	must(t, s.DeleteHostGrant(ctx, "p", "a.corp.test"))
	if err := s.DeleteInternalSuffix(ctx, "corp.test"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("remove an unknown suffix: %v", err)
	}
	if err := s.DeleteHostGrant(ctx, "p", "a.corp.test"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("delete an unknown grant: %v", err)
	}
}

func testCertificateSettings(t *testing.T, newDB New) {
	ctx, open := t.Context(), newDB(t)
	s := open(t)
	if got, err := s.GetCertificateSettings(ctx); err != nil || got != (domain.CertificateSettings{PublicNamesPerWeek: 5, Revision: 1}) {
		t.Errorf("defaults = %+v, %v", got, err)
	}
	want := domain.CertificateSettings{InternalDirectory: "https://ca.test/dir", InternalKeyID: "kid", PublicEnabled: true,
		PublicDirectory: "https://pub.test/dir", PublicDNSProvider: "route53", PublicDNSZoneID: "Z1", PublicNamesPerWeek: 7, CheckHTTPNames: true}
	set := func(c *domain.CertificateSettings) error { *c = want; return nil }
	got, err := s.UpdateCertificateSettings(ctx, set)
	must(t, err)
	want.Revision, want.UpdatedAt = 2, got.UpdatedAt
	if got != want || got.UpdatedAt.IsZero() {
		t.Errorf("changed to %+v, want %+v", got, want)
	}
	if got, err := s.UpdateCertificateSettings(ctx, set); err != nil || got != want {
		t.Errorf("no change: %+v, %v; want %+v", got, err, want)
	}
	refusal := errors.New("refused")
	if _, err := s.UpdateCertificateSettings(ctx, func(c *domain.CertificateSettings) error { c.PublicEnabled = false; return refusal }); err != refusal { //nolint:errorlint // returned as is
		t.Errorf("refused change: %v", err)
	}
	if got, err := open(t).GetCertificateSettings(ctx); err != nil || got != want {
		t.Errorf("stored %+v, %v; want %+v", got, err, want)
	}
}

func testAccounts(t *testing.T, newDB New) {
	ctx, s := t.Context(), newDB(t)(t)
	key := []byte{0, 1, 0xff, 0}
	if _, err := s.GetACMEAccount(ctx, "d", ""); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("no account: %v", err)
	}
	for _, sealed := range [][]byte{key, {9}} {
		if got, err := s.AddACMEAccount(ctx, "d", "", sealed); err != nil || !slices.Equal(got, key) {
			t.Errorf("account = %v, %v; want the first, %v", got, err, key)
		}
		if got, err := s.CertificateKeyCheck(ctx, sealed); err != nil || !slices.Equal(got, key) {
			t.Errorf("key check = %v, %v; want the first, %v", got, err, key)
		}
	}
	if _, err := s.GetACMEAccount(ctx, "d", "kid"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("account with another key ID: %v", err)
	}

	now := time.Now()
	c, ok, err := s.LockRouteCertificate(ctx, "h.test", "a", now, now.Add(time.Minute))
	if err != nil || !ok || c.Host != "h.test" || c.Chain != "" || len(c.SealedKey) != 0 || !c.NotAfter.IsZero() {
		t.Errorf("new certificate %+v, %v, %v", c, ok, err)
	}
	if err := s.SetCertificateChallenge(ctx, "h.test", "b", key); !errors.Is(err, domain.ErrConflict) {
		t.Errorf("challenge without the lock: %v", err)
	}
	// A failed order has no key.
	failed := domain.RouteCertificate{Host: "h.test", OrderSource: "public", LastError: "no", Denied: true, Failures: 3, NextAttempt: time.UnixMilli(now.UnixMilli()).UTC()}
	must(t, s.FinishRouteCertificate(ctx, failed, "a"))
	list, err := s.ListRouteCertificates(ctx)
	must(t, err)
	list[0].SealedKey = nil
	if !reflect.DeepEqual(list, []domain.RouteCertificate{failed}) {
		t.Errorf("stored %+v, want %+v", list, failed)
	}
	_, _, err = s.LockRouteCertificate(ctx, "h.test", "a", now, now.Add(time.Minute))
	must(t, err)
	must(t, s.UnlockRouteCertificate(ctx, "h.test", "b")) // changes nothing
	if _, ok, err := s.LockRouteCertificate(ctx, "h.test", "b", now, now.Add(time.Minute)); err != nil || ok {
		t.Errorf("took a lock that is held: %v, %v", ok, err)
	}
	must(t, s.UnlockRouteCertificate(ctx, "h.test", "a"))
	if _, ok, err := s.LockRouteCertificate(ctx, "h.test", "b", now, now.Add(time.Minute)); err != nil || !ok {
		t.Errorf("didn't take a free lock: %v, %v", ok, err)
	}
}

func testRoutes(t *testing.T, newDB New) {
	ctx, open := t.Context(), newDB(t)
	s := open(t)
	at := time.Date(2026, 1, 2, 3, 4, 5, 678, time.UTC)
	record := func(id string, at time.Time) domain.RouteRecord {
		// The body is kept byte for byte.
		return domain.RouteRecord{ID: id, ProjectID: "p", Body: []byte(`{"b": 1,  "a":"\u0000é"}`), CreatedAt: at}
	}
	want := []domain.RouteRecord{record("r3", at.Add(time.Hour)), record("r2", at), record("r1", at)}
	for _, i := range []int{1, 0, 2} {
		must(t, s.CreateRoute(ctx, want[i], nil))
	}
	want[2].Body = []byte(`{}`)
	must(t, s.UpdateRoute(ctx, want[2], nil))
	s = open(t)
	if got, err := s.ListRoutes(ctx); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("routes = %+v, %v; want %+v", got, err, want)
	}
	if got, err := s.GetRoute(ctx, "r1"); err != nil || !reflect.DeepEqual(got, want[2]) {
		t.Errorf("route = %+v, %v; want %+v", got, err, want[2])
	}
	must(t, s.DeleteRoute(ctx, "r1"))
	if err := s.DeleteRoute(ctx, "r1"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("delete again: %v", err)
	}
	if err := s.UpdateRoute(ctx, want[2], nil); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("update a deleted route: %v", err)
	}
}

func testEndpoints(t *testing.T, newDB New) {
	ctx, open := t.Context(), newDB(t)
	s := open(t)
	at := time.Date(2026, 1, 2, 3, 4, 5, 678, time.UTC)
	must(t, s.CreateEndpoint(ctx, domain.Endpoint{ID: "e1", ProjectID: "p", URL: "http://10.0.0.1:80", CreatedAt: at}))
	vm := domain.Endpoint{ID: "e2", ProjectID: "p", URL: "tcp://", Source: "nexus", SourceRef: "vm", Name: "db", Roles: []string{"ui", "x"},
		State: domain.EndpointStopped, Disabled: true, Revision: 4, CreatedAt: at.Add(time.Second), UpdatedAt: at.Add(time.Hour)}
	must(t, s.CreateEndpoint(ctx, vm))
	twin := vm
	twin.ID = "e3"
	if err := s.CreateEndpoint(ctx, twin); !errors.Is(err, domain.ErrConflict) {
		t.Errorf("same source, ref and name: %v", err)
	}
	twin.ID, twin.Name = "e2", "other"
	if err := s.CreateEndpoint(ctx, twin); !errors.Is(err, domain.ErrConflict) {
		t.Errorf("same ID: %v", err)
	}
	want := []domain.Endpoint{vm, {ID: "e1", ProjectID: "p", URL: "http://10.0.0.1:80", Source: "operator", SourceRef: "e1", Name: "e1",
		Roles: []string{}, State: domain.EndpointAvailable, Revision: 1, CreatedAt: at, UpdatedAt: at}}
	if got, err := open(t).ListEndpoints(ctx); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("endpoints = %+v, %v; want %+v", got, err, want)
	}
	vm.URL, vm.Roles, vm.State, vm.Disabled, vm.Revision = "tcp://10.0.0.2:5432", []string{}, domain.EndpointAvailable, false, 5
	must(t, s.UpdateEndpoint(ctx, vm))
	if got, err := s.GetEndpoint(ctx, "e2"); err != nil || !reflect.DeepEqual(got, vm) {
		t.Errorf("endpoint = %+v, %v; want %+v", got, err, vm)
	}
	must(t, s.DeleteEndpoint(ctx, "e2"))
	if _, err := s.GetEndpoint(ctx, "e2"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("get a deleted endpoint: %v", err)
	}
	if err := s.UpdateEndpoint(ctx, vm); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("update a deleted endpoint: %v", err)
	}
	if err := s.DeleteEndpoint(ctx, "e2"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("delete again: %v", err)
	}
}

func testRouteAccess(t *testing.T, newDB New) {
	ctx, open := t.Context(), newDB(t)
	s := open(t)
	now := time.UnixMilli(time.Now().UnixMilli())
	state := domain.AppStateRef{Digest: "d", SlotID: "s"}
	ticket := domain.RouteTicket{Hash: "t1", RouteID: "r", Host: "h", User: "u", Pin: "pin", State: state, ExpiresAt: now.Add(time.Minute)}
	session := domain.RouteSession{Hash: "s1", RouteID: "r", Host: "h", User: "u", Pin: "pin", State: state, ExpiresAt: now.Add(time.Hour), UsedAt: now}
	must(t, s.AddRouteTicket(ctx, ticket, now))
	s = open(t)
	if got, err := s.GetRouteTicket(ctx, "t1", "r", "h", now); err != nil || got != ticket {
		t.Errorf("ticket = %+v, %v; want %+v", got, err, ticket)
	}
	for name, change := range map[string]func(*domain.RouteSession){
		"route": func(r *domain.RouteSession) { r.RouteID = "x" },
		"host":  func(r *domain.RouteSession) { r.Host = "x" },
		"user":  func(r *domain.RouteSession) { r.User = "x" },
	} {
		other := session
		change(&other)
		if err := s.RedeemRouteTicket(ctx, "t1", other, "", now); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("redeemed for another %s: %v", name, err)
		}
	}
	if err := s.RedeemRouteTicket(ctx, "t1", session, "", ticket.ExpiresAt); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("redeemed an expired ticket: %v", err)
	}
	must(t, s.RedeemRouteTicket(ctx, "t1", session, "", now))
	if err := s.RedeemRouteTicket(ctx, "t1", session, "", now); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("redeemed twice: %v", err)
	}

	must(t, s.UseRouteSession(ctx, "s1", now.Add(time.Second)))
	must(t, s.UseRouteSession(ctx, "s1", now)) // earlier: ignored
	must(t, s.UseRouteSession(ctx, "none", now))
	session.UsedAt = now.Add(time.Second)
	if got, err := s.GetRouteSession(ctx, "s1", "r", "h", now); err != nil || got != session {
		t.Errorf("session = %+v, %v; want %+v", got, err, session)
	}
	if _, err := s.GetRouteSession(ctx, "s1", "r", "h", session.ExpiresAt); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("expired session: %v", err)
	}

	// The next session replaces the first.
	ticket.Hash, session.Hash = "t2", "s2"
	must(t, s.AddRouteTicket(ctx, ticket, now))
	must(t, s.RedeemRouteTicket(ctx, "t2", session, "s1", now))
	if _, err := s.GetRouteSession(ctx, "s1", "r", "h", now); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("replaced session: %v", err)
	}
	ticket.Hash = "t3"
	must(t, s.AddRouteTicket(ctx, ticket, now))
	must(t, s.EndRouteSessions(ctx, "somebody"))
	if _, err := s.GetRouteSession(ctx, "s2", "r", "h", now); err != nil {
		t.Errorf("session after ending those of another user: %v", err)
	}
	must(t, s.EndRouteSessions(ctx, "u"))
	if _, err := s.GetRouteSession(ctx, "s2", "r", "h", now); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("ended session: %v", err)
	}
	if _, err := s.GetRouteTicket(ctx, "t3", "r", "h", now); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("ticket of an ended sign-in: %v", err)
	}
}

// Request paths can hold any bytes, also those that a database refuses in text.
func testUnknownKeys(t *testing.T, newDB New) {
	ctx, s := t.Context(), newDB(t)(t)
	for _, key := range []string{"none", "", "a\x00b", "\xff"} {
		for name, f := range map[string]func() error{
			"GetService":           func() error { _, err := s.GetService(ctx, key); return err },
			"UpdateService":        func() error { _, err := s.UpdateService(ctx, domain.ServiceRecord{ID: key}); return err },
			"DeleteService":        func() error { return s.DeleteService(ctx, key) },
			"DeleteGrant":          func() error { return s.DeleteGrant(ctx, key, domain.RoleSuperAdmin, true) },
			"RemoveGroupMember":    func() error { return s.RemoveGroupMember(ctx, key, "", key, domain.RoleSuperAdmin, true) },
			"GetJWKS":              func() error { _, err := s.GetJWKS(ctx, key); return err },
			"GetRoute":             func() error { _, err := s.GetRoute(ctx, key); return err },
			"DeleteRoute":          func() error { return s.DeleteRoute(ctx, key) },
			"GetEndpoint":          func() error { _, err := s.GetEndpoint(ctx, key); return err },
			"DeleteEndpoint":       func() error { return s.DeleteEndpoint(ctx, key) },
			"GetNetworkPolicy":     func() error { _, err := s.GetNetworkPolicy(ctx, key); return err },
			"DeleteNetworkPolicy":  func() error { return s.DeleteNetworkPolicy(ctx, key) },
			"GetCeremonyOrigin":    func() error { _, err := s.GetCeremonyOrigin(ctx, key); return err },
			"DeleteCeremonyOrigin": func() error { return s.DeleteCeremonyOrigin(ctx, key, 1) },
			"GetCatalogSource":     func() error { _, err := s.GetCatalogSource(ctx, key); return err },
			"UpdateCatalogSource": func() error {
				_, err := s.UpdateCatalogSource(ctx, key, domain.CatalogSourcePatch{Name: &key})
				return err
			},
			"DeleteCatalogSource":  func() error { return s.DeleteCatalogSource(ctx, key) },
			"DeleteInternalSuffix": func() error { return s.DeleteInternalSuffix(ctx, key) },
			"DeleteHostGrant":      func() error { return s.DeleteHostGrant(ctx, key, key) },
			"GetRouteTicket":       func() error { _, err := s.GetRouteTicket(ctx, key, key, key, time.Now()); return err },
			"GetRouteSession":      func() error { _, err := s.GetRouteSession(ctx, key, key, key, time.Now()); return err },
			"GetChallenge":         func() error { _, err := s.GetCertificateChallenge(ctx, key, time.Now()); return err },
		} {
			if err := f(); !errors.Is(err, domain.ErrNotFound) {
				t.Errorf("%s(%q): %v, want ErrNotFound", name, key, err)
			}
		}
	}
}
