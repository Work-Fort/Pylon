// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"testing"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// Changes of grants and internal suffixes reach stored routes at once.
func TestNameChangesReachStoredRoutes(t *testing.T) {
	ctx, superAdmin := context.Background(), Caller{Operator: true, SuperAdmin: true}
	store := openStore(t)
	g := New(Config{PublicURL: ownURL, Store: store})
	defer g.Close()
	addEndpoint(t, store, "ep_1", "prj", "http://127.0.0.1:1")
	grant := func(sources ...string) func() error {
		return func() error {
			_, err := g.PutHostGrant(ctx, domain.HostGrant{ProjectID: "prj", Suffix: "in.test", Sources: sources}, superAdmin)
			return err
		}
	}
	for _, change := range []func() error{
		func() error { return g.AddInternalSuffix(ctx, "in.test", operator) },
		grant("internal"),
	} {
		if err := change(); err != nil {
			t.Fatal(err)
		}
	}
	r, err := g.Create(ctx, secured(freePort(t), "a.in.test", "internal"), operator)
	if err != nil {
		t.Fatal(err)
	}

	const failed, pending = pylonv1.RouteState_ROUTE_STATE_FAILED, pylonv1.RouteState_ROUTE_STATE_PENDING // no issuer here
	for _, step := range []struct {
		what   string
		change func() error
		want   pylonv1.RouteState
	}{
		{"only public", grant("public"), failed},
		{"internal again", grant("internal"), pending},
		{"revoked", func() error { return g.DeleteHostGrant(ctx, "prj", "in.test", operator) }, failed},
		{"both sources", grant("public", "internal"), pending},
		{"internal only", grant("internal"), pending},
		{"not an internal name", func() error { return g.DeleteInternalSuffix(ctx, "in.test", superAdmin) }, failed},
		{"internal name again", func() error { return g.AddInternalSuffix(ctx, "in.test", operator) }, pending},
	} {
		if err := step.change(); err != nil {
			t.Fatalf("%s: %v", step.what, err)
		}
		got, err := g.Get(ctx, r.GetId(), operator)
		if err != nil || got.GetStatus().GetState() != step.want {
			t.Errorf("%s: %v, %v; want %v", step.what, got.GetStatus(), err, step.want)
		}
	}
}
