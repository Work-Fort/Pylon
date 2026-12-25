// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
	"github.com/Work-Fort/Pylon/internal/routes"
)

const checksPath = "/v1/browser-checks"

func getAs(h http.Handler, path, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func readProto(t *testing.T, rr *httptest.ResponseRecorder, status int, m proto.Message) {
	t.Helper()
	if rr.Code != status {
		t.Fatalf("status %d %s, want %d", rr.Code, rr.Body, status)
	}
	if err := strictProtoJSON.Unmarshal(rr.Body.Bytes(), m); err != nil {
		t.Fatal(err)
	}
}

func TestBrowserCheckAPI(t *testing.T) {
	ctx := context.Background()
	store, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint32(ln.Addr().(*net.TCPAddr).Port)
	ln.Close()
	tickets, err := routes.NewTickets(routes.TicketConfig{
		Local: &routes.LocalOrigins{Port: port, Addresses: []string{"127.0.0.1"}, PublicPort: port},
		Store: store, Access: &fakeAppAccess{}, Files: noFiles{},
	})
	if err != nil {
		t.Fatal(err)
	}
	reg := routes.New(routes.Config{PublicURL: "https://pylon.test", Store: store, Tickets: tickets})
	t.Cleanup(reg.Close)
	h := launchHandler(t, daemon.ServerConfig{
		Registry: daemon.NewRegistry(&fakeProber{}, nil),
		Routes:   reg,
		Validator: tokens{
			"alice": {Subject: "sub-1", Username: "alice"},
			"bot":   {Subject: "client-ci", Username: "client-ci", Machine: true},
		},
	})

	wantLaunchError(t, postTo(h, checksPath, "alice", "{}"), 409, "no_apps")
	if _, err := reg.Create(ctx, &pylonv1.Route{
		ProjectId: "prj",
		Listener: &pylonv1.Listener{Protocol: pylonv1.RouteProtocol_ROUTE_PROTOCOL_HTTP, Port: port,
			Match: &pylonv1.ListenerMatch{Host: "one.localhost"}},
		Upstream: &pylonv1.Upstream{Kind: &pylonv1.Upstream_StaticBundle{
			StaticBundle: &pylonv1.StaticBundle{AppId: "app", Digest: launchDigest}}},
		Access: &pylonv1.Access{Mode: pylonv1.RouteAccessMode_ROUTE_ACCESS_MODE_TICKET},
	}, routes.Caller{Operator: true}); err != nil {
		t.Fatal(err)
	}

	var created pylonv1.CreateBrowserCheckResponse
	readProto(t, postTo(h, checksPath, "alice", "{}"), 201, &created)
	path := checksPath + "/" + created.GetCheck().GetId()
	var got pylonv1.GetBrowserCheckResponse
	readProto(t, getAs(h, path, "alice"), 200, &got)
	if !proto.Equal(created.GetCheck(), got.GetCheck()) || got.GetCheck().GetState() != pylonv1.BrowserCheckState_BROWSER_CHECK_STATE_PENDING {
		t.Errorf("created %v, then got %v", created.GetCheck(), got.GetCheck())
	}

	for name, rr := range map[string]*httptest.ResponseRecorder{
		"create": postTo(h, checksPath, "", "{}"), "get": getAs(h, path, ""),
	} {
		if rr.Code != 401 {
			t.Errorf("%s without sign-in = %d, want 401", name, rr.Code)
		}
	}
	wantLaunchError(t, postTo(h, checksPath, "bot", "{}"), 403, "people_only")
	wantLaunchError(t, getAs(h, path, "bot"), 403, "people_only")
	wantLaunchError(t, getAs(h, checksPath+"/chk_x", "alice"), 404, "not_found")
	for _, body := range []string{"nope", strings.Repeat(" ", 1<<20)} {
		wantLaunchError(t, postTo(h, checksPath, "alice", body), 400, "invalid_request")
	}

	// The body has nothing in it, so it may be missing. 32 checks can run.
	for range 31 {
		readProto(t, postTo(h, checksPath, "alice", ""), 201, &created)
	}
	wantLaunchError(t, postTo(h, checksPath, "alice", "{}"), 429, "rate_limited")
}

func TestBrowserCheckAPIOnlyForLocalApps(t *testing.T) {
	for _, access := range []routes.AppAccess{nil, &fakeAppAccess{}} {
		h := launchHandler(t, newLaunchFixture(t, access).cfg)
		if rr := postTo(h, checksPath, "alice", "{}"); rr.Code != 404 {
			t.Errorf("create = %d, want 404", rr.Code)
		}
		if rr := getAs(h, checksPath+"/chk_x", "alice"); rr.Code != 404 {
			t.Errorf("get = %d, want 404", rr.Code)
		}
	}
}
