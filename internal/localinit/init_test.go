// SPDX-License-Identifier: Apache-2.0
package localinit

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
)

var consumers = []string{sharkfin, hive, flow, combine, scope}

func openStore(t *testing.T, path string) domain.Store {
	t.Helper()
	s, err := sqlite.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func parse(t *testing.T, f Flags) Options {
	t.Helper()
	o, err := f.Parse()
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := log.Default()
	log.SetDefault(log.New(&buf))
	t.Cleanup(func() { log.SetDefault(old) })
	return &buf
}

func readSeeds(t *testing.T, out string) map[string][]byte {
	t.Helper()
	seeds := map[string][]byte{}
	for _, c := range consumers {
		data, err := os.ReadFile(filepath.Join(out, c, seedName))
		if err != nil {
			t.Fatal(err)
		}
		seeds[c] = data
	}
	return seeds
}

func decode(t *testing.T, data []byte) seedFile {
	t.Helper()
	var s seedFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

func localSubject(t *testing.T, path string) string {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var sub string
	if err := db.QueryRow(`SELECT sub FROM local_user`).Scan(&sub); err != nil {
		t.Fatal(err)
	}
	return sub
}

// databaseHolds looks for text in the files of the database.
func databaseHolds(t *testing.T, path, text string) bool {
	t.Helper()
	files, err := filepath.Glob(path + "*")
	if err != nil || len(files) == 0 {
		t.Fatalf("no database at %s: %v", path, err)
	}
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte(text)) {
			return true
		}
	}
	return false
}

func TestRunWritesSeedsAndDatabase(t *testing.T) {
	ctx, f, logs := context.Background(), testFlags(t), captureLog(t)
	store := openStore(t, f.DBPath)
	if err := Run(ctx, store, parse(t, f)); err != nil {
		t.Fatal(err)
	}

	raw := readSeeds(t, f.SeedOut)
	flowSeed := decode(t, raw[flow])
	var clientSecret string
	for _, c := range consumers {
		for path, want := range map[string]os.FileMode{c: 0o500, filepath.Join(c, seedName): 0o400} {
			info, err := os.Stat(filepath.Join(f.SeedOut, path))
			if err != nil || info.Mode().Perm() != want {
				t.Errorf("%s: %v, %v; want mode %o", path, info, err, want)
			}
		}
		if entries, _ := os.ReadDir(filepath.Join(f.SeedOut, c)); len(entries) != 1 {
			t.Errorf("%s: directory holds %v, want only the seed", c, entries)
		}

		s := decode(t, raw[c])
		if secret := s.OIDC.ClientSecret; c == scope {
			clientSecret = secret
		} else if secret != "" || bytes.Contains(raw[c], []byte("client_secret")) {
			t.Errorf("%s: seed has a client secret", c)
		}
		s.OIDC.ClientSecret = ""
		if s.Schema != seedSchema || s.Service != c || s.OIDC != flowSeed.OIDC || s.Human != flowSeed.Human {
			t.Errorf("%s: unexpected header, oidc or human", c)
		}
		if (s.WorkerPolicy == nil) != (c == scope) {
			t.Errorf("%s: worker_policy = %v", c, s.WorkerPolicy)
		}
		if c == flow || c == scope {
			if !bytes.Contains(raw[c], []byte(`"identities": []`)) {
				t.Errorf("%s: identities is not []", c)
			}
			continue
		}
		if !bytes.Contains(raw[c], []byte(`"peers": {}`)) {
			t.Errorf("%s: peers is not {}", c)
		}
		peer, ok := flowSeed.Peers[c]
		if !ok || len(s.Identities) != 1 || s.Identities[0].Username != flow || len(s.Identities[0].Keys) != 1 {
			t.Fatalf("%s: want one flow identity with one key and a peer entry", c)
		}
		if s.Identities[0].Keys[0] != peer.AdminKey {
			t.Errorf("%s: flow's admin key differs from the seeded one", c)
		}
		if strings.Contains(logs.String(), peer.AdminKey) {
			t.Errorf("%s: key was logged", c)
		}
	}
	if !regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`).MatchString(clientSecret) {
		t.Error("scope: client secret is not 256 bits in base64url")
	}
	for c, data := range raw {
		if c != scope && bytes.Contains(data, []byte(clientSecret)) {
			t.Errorf("%s: seed holds the client secret", c)
		}
	}
	if strings.Contains(logs.String(), clientSecret) {
		t.Error("the client secret was logged")
	}
	sum := sha256.Sum256([]byte(clientSecret))
	if hash, err := store.ClientSecretHash(ctx); err != nil || hash != hex.EncodeToString(sum[:]) {
		t.Errorf("stored secret is not the SHA-256 hash: %v", err)
	}
	if databaseHolds(t, f.DBPath, clientSecret) {
		t.Error("the database holds the client secret")
	}
	if got := flowSeed.Peers[hive]; got.BaseURL != "http://hive:17000" || !reflect.DeepEqual(got.WorkerScopes, []string{"role:read", "memory:read"}) {
		t.Errorf("hive peer = %s %v", got.BaseURL, got.WorkerScopes)
	}
	if h := flowSeed.Human; h.Username != "john-doe" || h.DisplayName != "john.doe" || h.Role != "super_admin" {
		t.Errorf("human = %+v", h)
	}

	services, err := store.ListServices(ctx)
	if err != nil || len(services) != 4 || services[0].Name != sharkfin ||
		services[0].URL != "http://127.0.0.1:16181" || services[0].ProbeURL != "http://sharkfin:16000" {
		t.Errorf("services = %+v, %v", services, err)
	}
	settings, err := store.GetSettings(ctx)
	if want := (domain.Settings{PollInterval: "10s", ProbeTimeout: "5s", RoutePrivateAddresses: []string{}}); err != nil || !reflect.DeepEqual(settings, want) {
		t.Errorf("settings = %+v, %v", settings, err)
	}
	grants, err := store.ListGrants(ctx)
	if err != nil || len(grants) != 1 || grants[0].PrincipalType != "user" ||
		grants[0].Principal != "sub:"+flowSeed.Human.Sub || grants[0].Role != "super_admin" {
		t.Errorf("grants = %+v, %v", grants, err)
	}
	if seeded, err := store.Seed(ctx, domain.Seed{}); err != nil || seeded {
		t.Errorf("a daemon would seed again: %v, %v", seeded, err)
	}

	db, err := sql.Open("sqlite", f.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var auth domain.LocalAuth
	if err := db.QueryRow(`SELECT issuer, audience, client_id, key_id, signing_key_pem, sub, username, display_name
		FROM local_auth JOIN local_user USING (id)`).Scan(&auth.Issuer, &auth.Audience, &auth.ClientID, &auth.KeyID,
		&auth.SigningKeyPEM, &auth.User.Subject, &auth.User.Username, &auth.User.DisplayName); err != nil {
		t.Fatal(err)
	}
	if auth.Issuer != f.Issuer || auth.Audience != "workfort-local" || auth.ClientID != "workfort-app" || auth.KeyID == "" ||
		auth.User != (domain.LocalUser{Subject: flowSeed.Human.Sub, Username: "john-doe", DisplayName: "john.doe"}) {
		t.Errorf("stored local auth does not match the seeds: user %+v", auth.User)
	}
	block, _ := pem.Decode([]byte(auth.SigningKeyPEM))
	if block == nil {
		t.Fatal("signing key is not PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if k, ok := key.(*rsa.PrivateKey); !ok || k.N.BitLen() != 2048 {
		t.Error("signing key is not RSA 2048")
	}
}

func TestRerunChangesNothing(t *testing.T) {
	ctx, f, logs := context.Background(), testFlags(t), captureLog(t)
	store := openStore(t, f.DBPath)
	if err := Run(ctx, store, parse(t, f)); err != nil {
		t.Fatal(err)
	}
	before, sub := readSeeds(t, f.SeedOut), localSubject(t, f.DBPath)

	f.UserName = "somebody-else"
	if err := Run(ctx, store, parse(t, f)); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, readSeeds(t, f.SeedOut)) || localSubject(t, f.DBPath) != sub {
		t.Error("rerun changed the seeds or the database")
	}
	if !strings.Contains(logs.String(), "already initialized") {
		t.Errorf("log = %s", logs)
	}
}

var errCrash = errors.New("crash")

// crashStore fails between writing the seeds and committing the database.
type crashStore struct{ domain.LocalStore }

func (s crashStore) InitLocal(ctx context.Context, seed domain.Seed, auth domain.LocalAuth, gateway *domain.LocalGatewayKey, beforeCommit func() error) (bool, error) {
	return s.LocalStore.InitLocal(ctx, seed, auth, gateway, func() error {
		if err := beforeCommit(); err != nil {
			return err
		}
		return errCrash
	})
}

func TestRerunAfterCrashBeforeCommit(t *testing.T) {
	ctx, f := context.Background(), testFlags(t)
	captureLog(t)
	store := openStore(t, f.DBPath)
	if err := Run(ctx, crashStore{store}, parse(t, f)); !errors.Is(err, errCrash) {
		t.Fatalf("error = %v, want the crash", err)
	}
	leftover := readSeeds(t, f.SeedOut)
	if services, err := store.ListServices(ctx); err != nil || len(services) != 0 {
		t.Fatalf("services after crash = %v, %v; want none", services, err)
	}
	// A crash in the middle of writing also leaves a temporary file.
	dir := filepath.Join(f.SeedOut, hive)
	if err := errors.Join(os.Chmod(dir, 0o700), os.WriteFile(filepath.Join(dir, tempName), nil, 0o400)); err != nil {
		t.Fatal(err)
	}

	if err := Run(ctx, store, parse(t, f)); err != nil {
		t.Fatal(err)
	}
	sub := localSubject(t, f.DBPath)
	for c, data := range readSeeds(t, f.SeedOut) {
		if bytes.Equal(data, leftover[c]) || decode(t, data).Human.Sub != sub {
			t.Errorf("%s: seed is left over from the crashed run", c)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("hive: directory holds %v, want only the seed", entries)
	}
}

func TestFailedChownLeavesNothingUsable(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root may give files away")
	}
	ctx, f := context.Background(), testFlags(t)
	f.Owners[3] = "flow=0:0"
	store := openStore(t, f.DBPath)
	if err := Run(ctx, store, parse(t, f)); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("error = %v, want permission denied", err)
	}
	if entries, err := os.ReadDir(filepath.Join(f.SeedOut, flow)); err != nil || len(entries) != 0 {
		t.Errorf("flow: directory holds %v, %v; want nothing", entries, err)
	}
	if seeded, err := store.Seed(ctx, domain.Seed{}); err != nil || !seeded {
		t.Errorf("database was initialized despite the failure: %v", err)
	}
}

func TestRunRefusesDaemonDatabase(t *testing.T) {
	ctx, f := context.Background(), testFlags(t)
	store := openStore(t, f.DBPath)
	if _, err := store.Seed(ctx, domain.Seed{}); err != nil {
		t.Fatal(err)
	}
	if err := Run(ctx, store, parse(t, f)); !errors.Is(err, domain.ErrNotLocal) {
		t.Fatalf("error = %v, want ErrNotLocal", err)
	}
	if _, err := os.Stat(f.SeedOut); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("seeds were written: %v", err)
	}
}

func TestRunWithFlowPeerURL(t *testing.T) {
	ctx, f, logs := context.Background(), testFlags(t), captureLog(t)
	f.PeerURLs = append(f.PeerURLs, flowPeerURL)
	if err := Run(ctx, openStore(t, f.DBPath), parse(t, f)); err != nil {
		t.Fatal(err)
	}

	raw := readSeeds(t, f.SeedOut)
	flowSeed, hiveSeed := decode(t, raw[flow]), decode(t, raw[hive])
	if len(flowSeed.Identities) != 1 || len(flowSeed.Identities[0].Keys) != 1 {
		t.Fatal("flow: want one identity with one key")
	}
	id := flowSeed.Identities[0]
	key := id.Keys[0]
	if id.Username != "hive" || id.Type != "service" || id.DisplayName != "Hive" || id.Role != "agent-runtime" {
		t.Errorf("flow: identity = %s, %s, %s, %s", id.Username, id.Type, id.DisplayName, id.Role)
	}
	if !regexp.MustCompile(`^flk_[0-9a-f]{64}$`).MatchString(key) {
		t.Error("flow: key is not in Flow's format")
	}

	// Compare the raw object: Hive's peer has no admin key and no scopes.
	var hiveRaw struct {
		Peers map[string]map[string]any `json:"peers"`
	}
	if err := json.Unmarshal(raw[hive], &hiveRaw); err != nil {
		t.Fatal(err)
	}
	if want := map[string]map[string]any{flow: {"base_url": "http://flow:17200", "key": key}}; !reflect.DeepEqual(hiveRaw.Peers, want) {
		t.Error("hive: peers is not just flow with its base_url and the key in flow's seed")
	}
	if len(hiveSeed.Identities) != 1 || hiveSeed.Identities[0].Username != flow {
		t.Error("hive: lost its flow identity")
	}
	if _, ok := flowSeed.Peers[flow]; ok || len(flowSeed.Peers) != len(peerServices) {
		t.Errorf("flow: got %d peers, want only %v", len(flowSeed.Peers), peerServices)
	}

	for c, data := range raw {
		want := 0
		if c == flow || c == hive {
			want = 1
		}
		if n := bytes.Count(data, []byte(key)); n != want {
			t.Errorf("%s: seed holds the key %d times, want %d", c, n, want)
		}
	}
	if strings.Contains(logs.String(), key) {
		t.Error("the key was logged")
	}
	if databaseHolds(t, f.DBPath, key) {
		t.Error("the database holds the key")
	}
}

func TestRunWithoutFlow(t *testing.T) {
	ctx, f := context.Background(), testFlags(t)
	captureLog(t)
	f.Services = "hive"
	f.ServiceURLs, f.ProbeURLs, f.PeerURLs = f.ServiceURLs[1:2], f.ProbeURLs[1:2], f.PeerURLs[1:2]
	f.WorkerScopes = f.WorkerScopes[1:2]
	f.Owners = []string{f.Owners[0], f.Owners[2], f.Owners[5]}
	if err := Run(ctx, openStore(t, f.DBPath), parse(t, f)); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(f.SeedOut, hive, seedName))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte(`"identities": []`)) {
		t.Error("hive got an identity for a flow that is not installed")
	}
}

// withAuthKeeper selects the auth keeper and hands its seed to the current user.
func withAuthKeeper(f Flags) Flags {
	f.AuthKeeper = true
	f.Owners = append(f.Owners, fmt.Sprintf("auth-keeper=%d:%d", os.Getuid(), os.Getgid()))
	return f
}

func TestRunWithAuthKeeper(t *testing.T) {
	onlyHive := func(f *Flags) {
		f.Services = "hive"
		f.ServiceURLs, f.ProbeURLs, f.PeerURLs = f.ServiceURLs[1:2], f.ProbeURLs[1:2], f.PeerURLs[1:2]
		f.WorkerScopes = f.WorkerScopes[1:2]
		f.Owners = []string{f.Owners[0], f.Owners[2], f.Owners[5]}
	}
	for _, tt := range []struct {
		name       string
		edit       func(*Flags)
		seeds      []string
		identities []string // in Hive's seed
		hivePeers  int
	}{
		{"all services", func(*Flags) {}, consumers, []string{flow, authKeeper}, 0},
		{"with flow peer url", func(f *Flags) { f.PeerURLs = append(f.PeerURLs, flowPeerURL) }, consumers, []string{flow, authKeeper}, 1},
		{"without flow", onlyHive, []string{hive, scope}, []string{authKeeper}, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, logs := testFlags(t), captureLog(t)
			tt.edit(&f)
			f = withAuthKeeper(f)
			if err := Run(context.Background(), openStore(t, f.DBPath), parse(t, f)); err != nil {
				t.Fatal(err)
			}
			raw := map[string][]byte{}
			for _, c := range append([]string{authKeeper}, tt.seeds...) {
				data, err := os.ReadFile(filepath.Join(f.SeedOut, c, seedName))
				if err != nil {
					t.Fatal(err)
				}
				raw[c] = data
			}
			if entries, err := os.ReadDir(f.SeedOut); err != nil || len(entries) != len(raw) {
				t.Errorf("seed directories = %v, %v; want %d", entries, err, len(raw))
			}

			hiveSeed := decode(t, raw[hive])
			var names []string
			for _, id := range hiveSeed.Identities {
				names = append(names, id.Username)
			}
			if !slices.Equal(names, tt.identities) {
				t.Fatalf("hive: identities = %v, want %v", names, tt.identities)
			}
			id := hiveSeed.Identities[len(names)-1]
			if id.Type != "service" || id.DisplayName != "Auth keeper" || id.Role != "auth-keeper" || len(id.Keys) != 1 {
				t.Fatalf("hive: identity = %s, %s, %s with %d keys", id.Type, id.DisplayName, id.Role, len(id.Keys))
			}
			key := id.Keys[0]
			if !regexp.MustCompile(`^hvk_[0-9a-f]{64}$`).MatchString(key) {
				t.Error("hive: key is not in Hive's format")
			}
			if len(hiveSeed.Peers) != tt.hivePeers {
				t.Errorf("hive: %d peers, want %d", len(hiveSeed.Peers), tt.hivePeers)
			}

			for path, want := range map[string]os.FileMode{authKeeper: 0o500, filepath.Join(authKeeper, seedName): 0o400} {
				info, err := os.Stat(filepath.Join(f.SeedOut, path))
				if err != nil || info.Mode().Perm() != want {
					t.Errorf("%s: %v, %v; want mode %o", path, info, err, want)
				}
			}
			keeper := decode(t, raw[authKeeper])
			if keeper.Schema != seedSchema || keeper.Service != "auth-keeper" || keeper.OIDC != hiveSeed.OIDC || keeper.Human != hiveSeed.Human {
				t.Error("auth-keeper: unexpected header, oidc or human")
			}
			if len(keeper.Identities) != 0 || keeper.WorkerPolicy != nil || bytes.Contains(raw[authKeeper], []byte("client_secret")) {
				t.Error("auth-keeper: seed has identities, a worker policy or a client secret")
			}
			// Compare the raw object: the peer has no admin key and no scopes.
			var keeperRaw struct {
				Peers map[string]map[string]any `json:"peers"`
			}
			if err := json.Unmarshal(raw[authKeeper], &keeperRaw); err != nil {
				t.Fatal(err)
			}
			if want := map[string]map[string]any{hive: {"base_url": "http://hive:17000", "key": key}}; !reflect.DeepEqual(keeperRaw.Peers, want) {
				t.Error("auth-keeper: peers is not just hive with its base_url and the key in hive's seed")
			}

			for c, data := range raw {
				want := 0
				if c == hive || c == authKeeper {
					want = 1
				}
				if n := bytes.Count(data, []byte(key)); n != want {
					t.Errorf("%s: seed holds the key %d times, want %d", c, n, want)
				}
			}
			if strings.Contains(logs.String(), key) {
				t.Error("the key was logged")
			}
			if databaseHolds(t, f.DBPath, key) {
				t.Error("the database holds the key")
			}
		})
	}
}

func TestRunWithoutAuthKeeper(t *testing.T) {
	f := testFlags(t)
	captureLog(t)
	if err := Run(context.Background(), openStore(t, f.DBPath), parse(t, f)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(f.SeedOut, authKeeper)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("auth-keeper got a seed: %v", err)
	}
	for c, data := range readSeeds(t, f.SeedOut) {
		if bytes.Contains(data, []byte(authKeeper)) {
			t.Errorf("%s: seed mentions the auth keeper", c)
		}
	}
}

// withKeepers selects the keepers and hands their seeds to the current user.
func withKeepers(f Flags, auth, login bool) Flags {
	f.AuthKeeper, f.LoginKeeper = auth, login
	for name, on := range map[string]bool{authKeeper: auth, loginKeeper: login} {
		if on {
			f.Owners = append(f.Owners, fmt.Sprintf("%s=%d:%d", name, os.Getuid(), os.Getgid()))
		}
	}
	return f
}

func TestRunKeeperCombinations(t *testing.T) {
	for _, tt := range []struct {
		name        string
		auth, login bool
	}{
		{"neither", false, false},
		{"auth keeper only", true, false},
		{"login keeper only", false, true},
		{"both", true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, logs := testFlags(t), captureLog(t)
			f = withKeepers(f, tt.auth, tt.login)
			if err := Run(context.Background(), openStore(t, f.DBPath), parse(t, f)); err != nil {
				t.Fatal(err)
			}
			raw := readSeeds(t, f.SeedOut)
			for _, k := range []string{authKeeper, loginKeeper} {
				if data, err := os.ReadFile(filepath.Join(f.SeedOut, k, seedName)); err == nil {
					raw[k] = data
				}
			}
			want := map[string]string{authKeeper: "Auth keeper", loginKeeper: "Login keeper"}
			enabled := map[string]bool{authKeeper: tt.auth, loginKeeper: tt.login}

			hiveSeed := decode(t, raw[hive])
			keys := map[string]string{}
			var names []string
			for _, id := range hiveSeed.Identities {
				names = append(names, id.Username)
				if display, ok := want[id.Username]; ok {
					if !enabled[id.Username] || id.Type != "service" || id.DisplayName != display || id.Role != "auth-keeper" || len(id.Keys) != 1 {
						t.Errorf("hive: unexpected identity %+v", id)
					}
					keys[id.Username] = id.Keys[0]
				}
			}
			var wantNames []string
			wantNames = append(wantNames, flow)
			for _, k := range []string{authKeeper, loginKeeper} {
				if enabled[k] {
					wantNames = append(wantNames, k)
				}
			}
			if !slices.Equal(names, wantNames) {
				t.Fatalf("hive: identities = %v, want %v", names, wantNames)
			}

			for _, k := range []string{authKeeper, loginKeeper} {
				data, seeded := raw[k]
				if seeded != enabled[k] {
					t.Fatalf("%s: seeded = %v, want %v", k, seeded, enabled[k])
				}
				if !enabled[k] {
					if _, err := os.Stat(filepath.Join(f.SeedOut, k)); !errors.Is(err, os.ErrNotExist) {
						t.Errorf("%s got a seed: %v", k, err)
					}
					continue
				}
				key := keys[k]
				if !regexp.MustCompile(`^hvk_[0-9a-f]{64}$`).MatchString(key) {
					t.Errorf("%s: key is not in Hive's format", k)
				}
				for path, mode := range map[string]os.FileMode{k: 0o500, filepath.Join(k, seedName): 0o400} {
					if info, err := os.Stat(filepath.Join(f.SeedOut, path)); err != nil || info.Mode().Perm() != mode {
						t.Errorf("%s: %v, %v; want mode %o", path, info, err, mode)
					}
				}
				seed := decode(t, data)
				if seed.Schema != seedSchema || seed.Service != k || seed.OIDC != hiveSeed.OIDC || seed.Human != hiveSeed.Human {
					t.Errorf("%s: unexpected header, oidc or human", k)
				}
				if len(seed.Identities) != 0 || seed.WorkerPolicy != nil || bytes.Contains(data, []byte("client_secret")) {
					t.Errorf("%s: seed has identities, a worker policy or a client secret", k)
				}
				var parsed struct {
					Peers map[string]map[string]any `json:"peers"`
				}
				if err := json.Unmarshal(data, &parsed); err != nil {
					t.Fatal(err)
				}
				if w := map[string]map[string]any{hive: {"base_url": "http://hive:17000", "key": key}}; !reflect.DeepEqual(parsed.Peers, w) {
					t.Errorf("%s: peers is not just hive with its base_url and its own key", k)
				}
				// The key is in Hive's seed and the keeper's own, nowhere else.
				for c, d := range raw {
					n := 0
					if c == hive || c == k {
						n = 1
					}
					if got := bytes.Count(d, []byte(key)); got != n {
						t.Errorf("%s: seed holds the %s key %d times, want %d", c, k, got, n)
					}
				}
				if strings.Contains(logs.String(), key) {
					t.Errorf("the %s key was logged", k)
				}
				if databaseHolds(t, f.DBPath, key) {
					t.Errorf("the database holds the %s key", k)
				}
			}
			if tt.auth && tt.login && keys[authKeeper] == keys[loginKeeper] {
				t.Error("the keepers share a key")
			}
			if entries, err := os.ReadDir(f.SeedOut); err != nil || len(entries) != len(raw) {
				t.Errorf("seed directories = %v, %v; want %d", entries, err, len(raw))
			}
			if !tt.login {
				for c, d := range raw {
					if bytes.Contains(d, []byte(loginKeeper)) {
						t.Errorf("%s: seed mentions the login keeper", c)
					}
				}
			}
		})
	}
}
