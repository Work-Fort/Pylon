// SPDX-License-Identifier: Apache-2.0
package assembly

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
)

func TestImportNetworkPoliciesOnce(t *testing.T) {
	ctx, path := t.Context(), filepath.Join(t.TempDir(), "pylon.db")
	// start imports flag as a daemon start does and returns the stored policies.
	start := func(flag string) string {
		t.Helper()
		store, err := sqlite.Open(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		if err := importNetworkPolicies(ctx, store, Options{RoutePolicies: flag}); err != nil {
			t.Fatal(err)
		}
		list, err := store.ListNetworkPolicies(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, p := range list {
			for _, n := range p.Networks {
				out = append(out, p.Name+"="+n.String())
			}
		}
		return strings.Join(out, ",")
	}

	if got := start(""); got != "" {
		t.Fatalf("no flag stored %q", got)
	}
	const want = "lab=10.1.0.0/16,lab=127.0.0.1/32,office=192.168.1.0/24"
	if got := start("office=192.168.1.0/24,lab=10.1.0.0/16|127.0.0.1"); got != want {
		t.Fatalf("imported %q, want %q", got, want)
	}
	if got := start("lab=10.9.0.0/16,new=10.0.0.0/8"); got != want {
		t.Errorf("a later start changed the policies to %q", got)
	}

	store, err := sqlite.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"lab", "office"} {
		if err := store.DeleteNetworkPolicy(ctx, name); err != nil {
			t.Fatal(err)
		}
	}
	store.Close()
	if got := start("lab=10.1.0.0/16"); got != "" {
		t.Errorf("a later start brought back deleted policies: %q", got)
	}
}
