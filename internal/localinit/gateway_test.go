// SPDX-License-Identifier: Apache-2.0
package localinit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const combineURL = "http://combine:23235/api"

func withGateway(f Flags) Flags {
	f.AppGateway = true
	return f
}

func gatewayKey(t *testing.T, store domain.Store) string {
	t.Helper()
	k, err := store.GetLocalGatewayKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if k.BaseURL != combineURL || !regexp.MustCompile(`^cbk_[A-Za-z0-9_-]{43}$`).MatchString(k.Key) {
		t.Fatalf("stored base URL %s, or the key is not in Combine's format", k.BaseURL)
	}
	return k.Key
}

// state is everything that an update must leave alone.
func state(t *testing.T, store domain.Store) []any {
	t.Helper()
	ctx := context.Background()
	auth, err1 := store.GetLocalAuth(ctx)
	services, err2 := store.ListServices(ctx)
	grants, err3 := store.ListGrants(ctx)
	settings, err4 := store.GetSettings(ctx)
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		t.Fatal(err)
	}
	return []any{auth, services, grants, settings}
}

// checkUpdate verifies that out holds an update with key and nothing else.
func checkUpdate(t *testing.T, out, key string) {
	t.Helper()
	if entries, err := os.ReadDir(out); err != nil || len(entries) != 1 || entries[0].Name() != combine {
		t.Fatalf("seed directories = %v, %v; want only combine", entries, err)
	}
	for path, want := range map[string]os.FileMode{combine: 0o500, filepath.Join(combine, seedName): 0o400} {
		if info, err := os.Stat(filepath.Join(out, path)); err != nil || info.Mode().Perm() != want {
			t.Errorf("%s: %v, %v; want mode %o", path, info, err, want)
		}
	}
	data, err := os.ReadFile(filepath.Join(out, combine, seedName))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	delete(got, "generated_at")
	want := map[string]any{
		"schema": "workfort.local-seed/v1", "service": "combine", "update": true,
		"identities": []any{map[string]any{
			"username": "pylon", "type": "service", "display_name": "Pylon", "role": "app-gateway", "keys": []any{key},
		}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Error("the update is not just Pylon's identity with the stored key")
	}
}

func TestFreshInstallWithGateway(t *testing.T) {
	ctx, f, logs := context.Background(), withGateway(testFlags(t)), captureLog(t)
	f.PeerURLs = append(f.PeerURLs, flowPeerURL)
	store := openStore(t, f.DBPath)
	if err := Run(ctx, store, parse(t, f)); err != nil {
		t.Fatal(err)
	}
	key, raw := gatewayKey(t, store), readSeeds(t, f.SeedOut)
	ids := decode(t, raw[combine]).Identities
	if len(ids) != 2 || ids[0].Username != flow || !reflect.DeepEqual(ids[1], gatewayIdentity(key)) {
		t.Fatal("combine: want flow's identity and then Pylon's with the stored key")
	}
	if ids[0].Keys[0] == key {
		t.Error("Pylon shares Flow's admin key")
	}
	for c, data := range raw {
		want := 0
		if c == combine {
			want = 1
		}
		if n := bytes.Count(data, []byte(key)); n != want {
			t.Errorf("%s: seed holds the key %d times, want %d", c, n, want)
		}
	}

	// Combine may not have read its first seed yet, so a rerun must keep it.
	if err := Run(ctx, store, parse(t, f)); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(raw, readSeeds(t, f.SeedOut)) || gatewayKey(t, store) != key {
		t.Error("a rerun changed the seeds or the key")
	}
	if strings.Contains(logs.String(), key) {
		t.Error("the key was logged")
	}
}

func TestGatewayKeyIsRolledBackWithTheInstall(t *testing.T) {
	ctx, f := context.Background(), withGateway(testFlags(t))
	captureLog(t)
	store := openStore(t, f.DBPath)
	if err := Run(ctx, crashStore{store}, parse(t, f)); !errors.Is(err, errCrash) {
		t.Fatalf("error = %v, want the crash", err)
	}
	if _, err := store.GetLocalGatewayKey(ctx); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("key after the crash: %v, want ErrNotFound", err)
	}
	if err := Run(ctx, store, parse(t, f)); err != nil {
		t.Fatal(err)
	}
	if ids := decode(t, readSeeds(t, f.SeedOut)[combine]).Identities; len(ids) != 2 || ids[1].Keys[0] != gatewayKey(t, store) {
		t.Error("combine's seed does not have the stored key")
	}
}

func TestWithoutGateway(t *testing.T) {
	ctx, f := context.Background(), testFlags(t)
	captureLog(t)
	store := openStore(t, f.DBPath)
	for range 2 {
		if err := Run(ctx, store, parse(t, f)); err != nil {
			t.Fatal(err)
		}
		if _, err := store.GetLocalGatewayKey(ctx); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("key = %v, want ErrNotFound", err)
		}
		for c, data := range readSeeds(t, f.SeedOut) {
			if bytes.Contains(data, []byte("app-gateway")) || bytes.Contains(data, []byte(`"update"`)) {
				t.Errorf("%s: seed mentions the gateway", c)
			}
		}
	}
}

// crashAfterSave fails between saving the key and writing the update.
type crashAfterSave struct{ domain.LocalStore }

func (s crashAfterSave) AddLocalGatewayKey(ctx context.Context, k domain.LocalGatewayKey) (domain.LocalGatewayKey, bool, error) {
	if _, _, err := s.LocalStore.AddLocalGatewayKey(ctx, k); err != nil {
		return domain.LocalGatewayKey{}, false, err
	}
	return domain.LocalGatewayKey{}, false, errCrash
}

func TestUpdateAddsGateway(t *testing.T) {
	ctx, f, logs := context.Background(), testFlags(t), captureLog(t)
	store := openStore(t, f.DBPath)
	if err := Run(ctx, store, parse(t, f)); err != nil {
		t.Fatal(err)
	}
	before, first := state(t, store), readSeeds(t, f.SeedOut)

	// Without an empty directory, Combine's first seed would be lost.
	g := withGateway(f)
	g.UserName = "somebody-else"
	if err := Run(ctx, store, parse(t, g)); err == nil || !strings.Contains(err.Error(), "use an empty --seed-out") {
		t.Fatalf("error = %v, want a refusal to replace the first seed", err)
	}
	if _, err := store.GetLocalGatewayKey(ctx); !errors.Is(err, domain.ErrNotFound) || !reflect.DeepEqual(first, readSeeds(t, f.SeedOut)) {
		t.Fatalf("the refused run changed something: %v", err)
	}

	g.SeedOut = filepath.Join(t.TempDir(), "seed")
	t.Cleanup(func() { os.Chmod(filepath.Join(g.SeedOut, combine), 0o700) })
	if err := Run(ctx, crashAfterSave{store}, parse(t, g)); !errors.Is(err, errCrash) {
		t.Fatalf("error = %v, want the crash", err)
	}
	if _, err := os.Stat(g.SeedOut); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the interrupted run wrote a seed: %v", err)
	}
	key := gatewayKey(t, store)
	for range 2 {
		if err := Run(ctx, store, parse(t, g)); err != nil {
			t.Fatal(err)
		}
		checkUpdate(t, g.SeedOut, key)
	}
	if gatewayKey(t, store) != key {
		t.Error("a repeated run changed the key")
	}
	if !reflect.DeepEqual(before, state(t, store)) {
		t.Error("the update changed the user, sign-in, services, grants or settings")
	}

	// Without the flag nothing is written, also when there is a key.
	f.SeedOut = filepath.Join(filepath.Dir(f.SeedOut), "none")
	if err := Run(ctx, store, parse(t, f)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(f.SeedOut); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a run without the flag wrote seeds: %v", err)
	}
	if strings.Contains(logs.String(), key) {
		t.Error("the key was logged")
	}
}

func TestUpdateRefusesDaemonDatabase(t *testing.T) {
	ctx, f := context.Background(), withGateway(testFlags(t))
	store := openStore(t, f.DBPath)
	if _, err := store.Seed(ctx, domain.Seed{}); err != nil {
		t.Fatal(err)
	}
	if err := Run(ctx, store, parse(t, f)); !errors.Is(err, domain.ErrNotLocal) {
		t.Fatalf("error = %v, want ErrNotLocal", err)
	}
	if _, err := store.GetLocalGatewayKey(ctx); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("key = %v, want ErrNotFound", err)
	}
}

func TestFirstSeedErrorsQuoteNothing(t *testing.T) {
	out := t.TempDir()
	path := filepath.Join(out, combine, seedName)
	if err := errors.Join(os.Mkdir(filepath.Dir(path), 0o700), os.WriteFile(path, []byte("cbk_secret"), 0o400)); err != nil {
		t.Fatal(err)
	}
	if s, err := firstSeed(out); err == nil || s != nil || strings.Contains(err.Error(), "cbk_") {
		t.Errorf("firstSeed = %v, %v", s, err)
	}
}
