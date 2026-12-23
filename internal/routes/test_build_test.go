// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// team owns the project prj. Its members can change during a test.
type team struct {
	mu      sync.Mutex
	members map[string]bool
}

func newTeam(members ...string) *team {
	t := &team{members: map[string]bool{}}
	for _, m := range members {
		t.members[m] = true
	}
	return t
}

func (t *team) AllowsProject(c domain.Claims, project string) bool {
	kind, id, ok := c.TeamMember()
	t.mu.Lock()
	defer t.mu.Unlock()
	return ok && kind == domain.MemberUser && project == "prj" && t.members[id]
}

func (t *team) remove(user string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.members, user)
}

// setDigest changes the live build of the route r.
func (f *ticketFixture) setDigest(r *pylonv1.Route, digest string) {
	f.t.Helper()
	cur, err := f.g.Get(context.Background(), r.GetId(), operator)
	if err != nil {
		f.t.Fatal(err)
	}
	next := proto.Clone(cur).(*pylonv1.Route)
	next.GetUpstream().GetStaticBundle().Digest = digest
	if _, err := f.g.Update(context.Background(), next.GetId(), next, next.GetRevision(), nil, operator); err != nil {
		f.t.Fatal(err)
	}
}

func (f *ticketFixture) wantPage(what, token, want string) {
	f.t.Helper()
	for _, path := range []string{"/", "/index.html"} {
		if a := f.do("GET", bundleHost, path, "", cookie(token)); a.StatusCode != 200 || a.body != want {
			f.t.Errorf("%s: %s = %d %q, want %q", what, path, a.StatusCode, a.body, want)
		}
	}
}

// lastManifest returns the digest of the last manifest asked of Combine.
func lastManifest(m *mockCombine) string {
	last := ""
	for _, r := range m.requests() {
		if d, ok := strings.CutPrefix(r.URL.Path, "/api/v1/bundles/manifests/prj/app/"); ok {
			last = d
		}
	}
	return last
}

func TestTestBuildIsPinnedToItsSession(t *testing.T) {
	f, m := newBundleFixture(t)
	m.set(func() { m.users["bob"] = true })
	ann, bob := f.openBuild("ann", f.route, buildB), f.open("bob", f.route)
	f.wantPage("pinned", ann, "page of B")
	f.wantPage("live", bob, "page of A")
	f.want("file of the test build only", f.do("GET", bundleHost, "/only-b", "", cookie(ann)), 200, "")
	f.want("the same file, live", f.do("GET", bundleHost, "/only-b", "", cookie(bob)), 404, "no_access")

	f.want("reload", f.redeem(bundleHost, "", cookie(ann)), 200, "")
	if d := lastManifest(m); d != buildB {
		t.Errorf("the reload read the metadata of build %.8s, want the pinned one", d)
	}
	f.want("live reload", f.redeem(bundleHost, "", cookie(bob)), 200, "")
	if d := lastManifest(m); d != buildA {
		t.Errorf("the live reload read the metadata of build %.8s, want the route's", d)
	}

	// Naming the live build pins nothing.
	named := f.openBuild("bob", f.route, buildA)

	// Now B is live, and then a build without files.
	f.setDigest(f.route, buildB)
	f.wantPage("pinned, now live", ann, "page of B")
	f.wantPage("live after the change", bob, "page of B")
	f.wantPage("live by name after the change", named, "page of B")
	f.setDigest(f.route, strings.Repeat("c", 64))
	f.wantPage("pinned after another change", ann, "page of B")
	f.want("live without a build", f.do("GET", bundleHost, "/", "", cookie(bob)), 404, "no_access")

	// A launch without a digest ends the pin.
	f.setDigest(f.route, buildA)
	again := f.redeem(bundleHost, f.launch("ann", f.route), cookie(ann))
	f.want("open the live build again", again, 200, "")
	f.wantPage("live again", again.session(), "page of A")
	f.want("replaced session", f.do("GET", bundleHost, "/", "", cookie(ann)), 401, "session_expired")
}

func TestTestBuildNeedsMembership(t *testing.T) {
	f, m := newBundleFixture(t)
	m.set(func() { m.users["bob"] = true }) // Combine would let bob open every build
	unknown := strings.Repeat("c", 64)
	for _, digest := range []string{buildB, unknown} {
		if _, err := f.g.Launch(context.Background(), "bob", f.route.GetId(), digest); !errors.Is(err, ErrNoAppAccess) {
			t.Errorf("launch by route of %.8s without permission: %v", digest, err)
		}
		if _, err := f.g.LaunchApp(context.Background(), "bob", "prj", "app", digest); !errors.Is(err, ErrNoAppAccess) {
			t.Errorf("launch by app of %.8s without permission: %v", digest, err)
		}
	}
	if n := len(m.requests()); n != 0 {
		t.Errorf("Combine was asked %d times about builds the user may not test", n)
	}
	if _, err := f.g.Launch(context.Background(), "ann", f.route.GetId(), unknown); !errors.Is(err, ErrBuildGone) {
		t.Errorf("a member's launch of an unknown build: %v", err)
	}

	// Leaving the team ends a pinned session's access, but not a live one's.
	ticket := f.launchBuild("ann", f.route, buildB)
	pinned, live := f.openBuild("ann", f.route, buildB), f.open("ann", f.route)
	f.team.remove("ann")
	f.want("ticket after leaving", f.redeem(bundleHost, ticket), 404, "no_access")
	f.want("page after leaving", f.do("GET", bundleHost, "/", "", cookie(pinned)), 404, "no_access")
	f.want("reload after leaving", f.redeem(bundleHost, "", cookie(pinned)), 404, "no_access")
	f.wantPage("live after leaving", live, "page of A")
}

func TestTestBuildNeedsKnownTeams(t *testing.T) {
	f, _ := newBundleFixture(t)
	f.tickets.projects = nil
	if _, err := f.g.Launch(context.Background(), "ann", f.route.GetId(), buildB); !errors.Is(err, ErrNoAppAccess) {
		t.Errorf("launch without a project directory: %v", err)
	}
}

func TestTestBuildRemoved(t *testing.T) {
	f, m := newBundleFixture(t)
	ticket := f.launchBuild("ann", f.route, buildB)
	token := f.openBuild("ann", f.route, buildB)
	m.set(func() { m.gone = buildB })
	f.want("ticket", f.redeem(bundleHost, ticket), http.StatusConflict, "build_not_available")
	f.want("reload", f.redeem(bundleHost, "", cookie(token)), http.StatusConflict, "build_not_available")
	a := f.do("GET", bundleHost, "/", "", cookie(token))
	f.want("page", a, 404, "no_access")

	// A test build opens even when the live one is gone.
	m.set(func() { m.gone = buildA })
	f.wantPage("without a live build", f.openBuild("ann", f.route, buildB), "page of B")

	m.set(func() { m.status = 503 })
	if _, err := f.g.Launch(context.Background(), "ann", f.route.GetId(), buildB); !errors.Is(err, domain.ErrUnreachable) {
		t.Errorf("launch with Combine down: %v", err)
	}
}

func TestTestBuildAppState(t *testing.T) {
	f := newStateFixture(t)
	members := newTeam("ann")
	f.tickets.projects = members
	pin := strings.Repeat("2", 64)
	l, err := f.g.LaunchApp(context.Background(), "ann", "prj", "app", pin, WithAppState("slot-1"))
	if err != nil {
		t.Fatal(err)
	}
	_, ticket, _ := strings.Cut(l.URL, "#")
	token := f.redeem(stateHost, ticket).session()
	f.call(token, "POST", "load", "{}")
	f.setDigest(f.app, strings.Repeat("3", 64))
	f.call(token, "POST", "load", "{}")
	calls := f.m.seen()
	if len(calls) != 2 {
		t.Fatalf("%d state calls, want 2", len(calls))
	}
	for _, c := range calls {
		if d := c.grant.GetBuild().GetBundleDigest(); d != pin {
			t.Errorf("grant for build %.8s, want the pinned one", d)
		}
	}
	members.remove("ann")
	f.want("after leaving", f.call(token, "POST", "load", "{}"), 404, stateNotFound)
	if n := len(f.m.seen()); n != 2 {
		t.Error("a request was passed on after the user left the team")
	}
}
