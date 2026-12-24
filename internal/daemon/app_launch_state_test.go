// SPDX-License-Identifier: Apache-2.0
package daemon_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	combinev1 "github.com/Work-Fort/Proto/gen/go/workfort/combine/v1"
	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/proto"
)

// fakeAppState stands in for Combine: it answers every load and write and keeps
// the grants it was sent.
type fakeAppState struct {
	mu     sync.Mutex
	grants []*combinev1.AppStateGrant
}

func (s *fakeAppState) SendAppState(_ context.Context, _, path string, _ http.Header, body io.Reader, _ int64) (*http.Response, error) {
	raw, err := io.ReadAll(body)
	if err != nil {
		return nil, err
	}
	var in combinev1.LoadAppStateRequest // every JSON body has the grant at field 1
	if err := wire.Unmarshal(raw, &in); err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.grants = append(s.grants, in.GetGrant())
	s.mu.Unlock()

	snapshot := &combinev1.AppStateSnapshot{Id: "snap-1", SlotId: in.GetGrant().GetSlotId()}
	var out proto.Message
	switch path {
	case "load":
		out = &combinev1.LoadAppStateResponse{Snapshot: snapshot}
	case "writes":
		out = &combinev1.BeginAppStateWriteResponse{WriteId: "write-1"}
	case "writes/write-1/complete":
		out = &combinev1.CompleteAppStateWriteResponse{Snapshot: snapshot}
	default:
		return nil, fmt.Errorf("unexpected path %q", path)
	}
	answer, err := wire.Marshal(out)
	if err != nil {
		return nil, err
	}
	rr := httptest.NewRecorder()
	rr.Write(answer) //nolint:errcheck // never fails
	return rr.Result(), nil
}

// slots returns the slot of every request so far.
func (s *fakeAppState) slots() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, g := range s.grants {
		out = append(out, g.GetSlotId())
	}
	return strings.Join(out, " ")
}

// browser is the cookie jar that all tabs on launchHost share.
type browser struct {
	t       *testing.T
	f       launchFixture
	h       http.Handler
	session *http.Cookie
}

// post sends body to a path below /.well-known/workfort/ from the app's origin.
func (b *browser) post(path, body string) (int, []byte) {
	b.t.Helper()
	req, err := http.NewRequest("POST", fmt.Sprintf("http://127.0.0.1:%d/.well-known/workfort/%s", b.f.port, path), strings.NewReader(body))
	if err != nil {
		b.t.Fatal(err)
	}
	req.Host = launchHost
	req.Header.Set("Origin", "https://"+launchHost)
	if b.session != nil {
		req.AddCookie(b.session)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	if cookies := resp.Cookies(); len(cookies) > 0 {
		b.session = cookies[0]
	}
	return resp.StatusCode, raw
}

// redeem returns the slot in the answer to a ticket, or to a reload without one.
func (b *browser) redeem(body string) string {
	b.t.Helper()
	status, raw := b.post("app-launch/redeem", body)
	var app pylonv1.RedeemAppTicketResponse
	if err := strictProtoJSON.Unmarshal(raw, &app); err != nil || status != 200 || app.GetEntryPoint() != "index.html" {
		b.t.Fatalf("redeem = %d %s, %v", status, raw, err)
	}
	return app.GetSlotId()
}

// launch opens the app in a new tab as alice, and returns the slot the tab got.
func (b *browser) launch(body string) string {
	b.t.Helper()
	rr := postLaunch(b.h, "alice", body)
	var resp pylonv1.CreateAppLaunchResponse
	if err := strictProtoJSON.Unmarshal(rr.Body.Bytes(), &resp); err != nil || rr.Code != 200 {
		b.t.Fatalf("launch = %d, %v", rr.Code, err)
	}
	_, ticket, _ := strings.Cut(resp.GetLaunchUrl(), "#")
	return b.redeem(`{"ticket":"` + ticket + `"}`)
}

// wantState sends an app state call that names slot, or no grant without one.
func (b *browser) wantState(path, slot string, want int) {
	b.t.Helper()
	body := "{}"
	if slot != "" {
		body = `{"grant":{"slot_id":"` + slot + `"}}`
	}
	status, raw := b.post("app-state/"+path, body)
	if status != want {
		b.t.Errorf("%s with slot %q = %d %s, want %d", path, slot, status, raw, want)
	}
	if want == http.StatusOK {
		return
	}
	var refused combinev1.AppStateError
	if err := wire.Unmarshal(raw, &refused); err != nil || refused.GetCode() != "not_found" {
		b.t.Errorf("%s with slot %q: %s, %v; want not_found", path, slot, raw, err)
	}
}

const completeWrite = "writes/write-1/complete"

func newBrowser(t *testing.T) *browser {
	t.Helper()
	f := newLaunchFixture(t, &fakeAppAccess{})
	return &browser{t: t, f: f, h: launchHandler(t, f.cfg)}
}

func withSlot(body, slot string) string {
	return strings.Replace(body, "{", `{"slot_id":"`+slot+`",`, 1)
}

func TestLaunchWithSlot(t *testing.T) {
	for name, tc := range map[string]struct{ body, digest string }{
		"by app":       {launchBody, launchDigest},
		"a test build": {strings.Replace(launchBody, launchDigest, testDigest, 1), testDigest},
		"by route":     {"", launchDigest},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBrowser(t)
			if tc.body == "" {
				tc.body = `{"route_id":"` + b.f.appRoute + `"}`
			}
			if slot := b.launch(withSlot(tc.body, "slot-1")); slot != "slot-1" {
				t.Errorf("redeem answered slot %q", slot)
			}
			if slot := b.redeem("{}"); slot != "slot-1" {
				t.Errorf("reload answered slot %q", slot)
			}
			b.wantState("load", "", 200)
			b.wantState("load", "slot-1", 200)
			b.wantState("writes", "slot-1", 200)
			b.wantState(completeWrite, "slot-1", 200)
			want := &combinev1.AppStateGrant{
				UserId: "sub-1", SlotId: "slot-1", Host: launchHost,
				Build: &combinev1.AppStateBuild{ProjectId: "prj", AppId: "app", BundleDigest: tc.digest},
			}
			if len(b.f.state.grants) != 4 {
				t.Errorf("%d calls passed on, want 4", len(b.f.state.grants))
			}
			for _, g := range b.f.state.grants {
				if !proto.Equal(g, want) {
					t.Errorf("grant %v, want %v", g, want)
				}
			}
		})
	}
}

// Both tabs share the session of the later launch, so the first one must not
// write what it has into the slot of the second.
func TestTwoTabsWithOwnSlots(t *testing.T) {
	b := newBrowser(t)
	first := b.launch(withSlot(launchBody, "slot-1"))
	b.wantState("writes", first, 200)
	second := b.launch(withSlot(launchBody, "slot-2"))
	if first != "slot-1" || second != "slot-2" {
		t.Fatalf("tabs got slots %q and %q", first, second)
	}

	for _, path := range []string{"load", "writes", completeWrite} {
		b.wantState(path, first, 404)
	}
	b.wantState("writes", "", 404)
	b.wantState(completeWrite, "", 404)
	b.wantState("writes", second, 200)
	b.wantState(completeWrite, second, 200)
	if got := b.f.state.slots(); got != "slot-1 slot-2 slot-2" {
		t.Errorf("requests passed on for slots %q", got)
	}
	// The first tab learns of its new slot when it reloads.
	if slot := b.redeem("{}"); slot != "slot-2" {
		t.Errorf("reload answered slot %q", slot)
	}
}

func TestLaunchWithoutSlot(t *testing.T) {
	b := newBrowser(t)
	b.launch(withSlot(launchBody, "slot-1"))
	// Takes the slot of the earlier launch away again.
	if slot := b.launch(launchBody); slot != "" {
		t.Errorf("redeem answered slot %q", slot)
	}
	if slot := b.redeem("{}"); slot != "" {
		t.Errorf("reload answered slot %q", slot)
	}
	for _, path := range []string{"load", "writes", completeWrite} {
		b.wantState(path, "", 404)
		b.wantState(path, "slot-1", 404)
	}
	if got := b.f.state.slots(); got != "" {
		t.Errorf("requests passed on for slots %q", got)
	}
}
