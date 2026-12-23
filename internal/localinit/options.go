// SPDX-License-Identifier: Apache-2.0

// Package localinit sets up a new single-host install: Pylon's own database and
// one seed file (workfort.local-seed/v1) for each consumer.
package localinit

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/Work-Fort/Pylon/internal/localauth"
)

// Consumers of seed files. Pylon itself only appears in --owner.
const (
	pylon       = "pylon"
	sharkfin    = "sharkfin"
	hive        = "hive"
	flow        = "flow"
	combine     = "combine"
	scope       = "scope"
	authKeeper  = "auth-keeper"  // optional, see Flags.AuthKeeper
	loginKeeper = "login-keeper" // optional, see Flags.LoginKeeper
)

// keeper is an optional consumer that calls Hive with a key of its own, limited
// by Hive's auth-keeper role.
type keeper struct{ name, displayName string }

var (
	authKeeperSpec  = keeper{authKeeper, "Auth keeper"}
	loginKeeperSpec = keeper{loginKeeper, "Login keeper"}
)

var (
	// knownServices may be listed in --services. Scope is a client: it always
	// gets a seed, but it is not in the registry.
	knownServices = []string{sharkfin, hive, flow, combine}
	// peerServices are the services Flow mints worker keys on.
	peerServices = []string{sharkfin, hive, combine}
)

// Flags holds the raw command line values. The slices hold <key>=<value> items.
type Flags struct {
	DBPath          string
	SeedOut         string
	Issuer          string
	JWKSURL         string
	UserName        string
	UserDisplayName string
	Services        string
	PeerURLs        []string
	WorkerScopes    []string
	ServiceURLs     []string
	ProbeURLs       []string
	Owners          []string
	// AuthKeeper adds a Hive key and a seed for the local auth keeper.
	AuthKeeper bool
	// LoginKeeper adds a Hive key and a seed for the local login keeper. It is
	// independent of AuthKeeper.
	LoginKeeper bool
	// AppGateway gives Pylon a key of its own for Combine, also on an install
	// that was set up without one.
	AppGateway bool
}

type owner struct{ uid, gid int }

// Options is a validated set of Flags.
type Options struct {
	dbPath, seedOut string
	issuer, jwksURL string
	username        string
	displayName     string
	services        []string
	peerURLs        map[string]string
	workerScopes    map[string][]string
	serviceURLs     map[string]string
	probeURLs       map[string]string
	owners          map[string]owner
	keepers         []keeper
	appGateway      bool
}

// Parse validates f without touching the file system.
func (f Flags) Parse() (Options, error) {
	o := Options{dbPath: f.DBPath, seedOut: f.SeedOut, issuer: f.Issuer, jwksURL: f.JWKSURL}
	if f.DBPath == "" {
		return Options{}, errors.New("--db must not be empty")
	}
	if f.SeedOut == "" {
		return Options{}, errors.New("--seed-out must not be empty")
	}
	if err := localauth.CheckIssuer(f.Issuer); err != nil {
		return Options{}, fmt.Errorf("--issuer %w", err)
	}
	if _, err := parseURL(f.JWKSURL); err != nil {
		return Options{}, fmt.Errorf("--jwks-url %w", err)
	}

	var err error
	if o.services, err = parseServices(f.Services); err != nil {
		return Options{}, err
	}
	if f.AppGateway && !slices.Contains(o.services, combine) {
		return Options{}, errors.New("--app-gateway needs combine in --services")
	}
	o.appGateway = f.AppGateway
	var peers []string
	for _, svc := range o.services {
		if slices.Contains(peerServices, svc) {
			peers = append(peers, svc)
		}
	}
	if o.serviceURLs, err = parsePairs("--service-url", f.ServiceURLs, o.services, parseURL); err != nil {
		return Options{}, err
	}
	// The registry does not accept two services with one URL.
	seen := map[string]string{}
	for _, svc := range o.services {
		if other, ok := seen[o.serviceURLs[svc]]; ok {
			return Options{}, fmt.Errorf("--service-url: %s and %s have the same URL", other, svc)
		}
		seen[o.serviceURLs[svc]] = svc
	}
	if o.probeURLs, err = parsePairs("--probe-url", f.ProbeURLs, o.services, parseURL); err != nil {
		return Options{}, err
	}
	// Flow's own entry is optional: it gives Hive a key for Flow's runtime API.
	peerURLKeys := peers
	if slices.ContainsFunc(f.PeerURLs, func(item string) bool { return strings.HasPrefix(item, flow+"=") }) {
		if !slices.Contains(o.services, hive) || !slices.Contains(o.services, flow) {
			return Options{}, errors.New("--peer-url flow needs both hive and flow in --services")
		}
		peerURLKeys = append(slices.Clone(peers), flow)
	}
	if o.peerURLs, err = parsePairs("--peer-url", f.PeerURLs, peerURLKeys, parseURL); err != nil {
		return Options{}, err
	}
	if o.workerScopes, err = parsePairs("--worker-scopes", f.WorkerScopes, peers, parseScopes); err != nil {
		return Options{}, err
	}
	owned := append([]string{pylon, scope}, o.services...)
	for _, k := range []struct {
		on   bool
		flag string
		keeper
	}{{f.AuthKeeper, "--auth-keeper", authKeeperSpec}, {f.LoginKeeper, "--login-keeper", loginKeeperSpec}} {
		if !k.on {
			continue
		}
		if !slices.Contains(o.services, hive) {
			return Options{}, fmt.Errorf("%s needs hive in --services", k.flag)
		}
		o.keepers = append(o.keepers, k.keeper)
		owned = append(owned, k.name)
	}
	if o.owners, err = parsePairs("--owner", f.Owners, owned, parseOwner); err != nil {
		return Options{}, err
	}

	o.username = normalizeUsername(f.UserName)
	for _, name := range []string{f.UserDisplayName, f.UserName, o.username} {
		if o.displayName = strings.TrimSpace(strings.ToValidUTF8(name, "�")); o.displayName != "" {
			break
		}
	}
	return o, nil
}

func parseServices(list string) ([]string, error) {
	var out []string
	for _, svc := range strings.Split(list, ",") {
		svc = strings.TrimSpace(svc)
		if !slices.Contains(knownServices, svc) {
			return nil, fmt.Errorf("--services: unknown service %q (want a list of %s)", svc, strings.Join(knownServices, ", "))
		}
		if slices.Contains(out, svc) {
			return nil, fmt.Errorf("--services: duplicate service %q", svc)
		}
		out = append(out, svc)
	}
	return out, nil
}

// parsePairs parses <key>=<value> items that must name each of want exactly once.
func parsePairs[T any](flag string, items, want []string, parse func(string) (T, error)) (map[string]T, error) {
	out := make(map[string]T, len(want))
	for _, item := range items {
		key, raw, ok := strings.Cut(item, "=")
		if !ok {
			return nil, fmt.Errorf("%s %q: want <service>=<value>", flag, item)
		}
		if !slices.Contains(want, key) {
			return nil, fmt.Errorf("%s: unexpected service %q (want %s)", flag, key, strings.Join(want, ", "))
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("%s: duplicate entry for %s", flag, key)
		}
		value, err := parse(raw)
		if err != nil {
			return nil, fmt.Errorf("%s %s %w", flag, key, err)
		}
		out[key] = value
	}
	for _, key := range want {
		if _, ok := out[key]; !ok {
			return nil, fmt.Errorf("%s: missing entry for %s", flag, key)
		}
	}
	return out, nil
}

func parseURL(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("must be an absolute http or https URL without credentials, query or fragment")
	}
	return s, nil
}

func parseScopes(s string) ([]string, error) {
	scopes := strings.Split(s, ",")
	for i := range scopes {
		if scopes[i] = strings.TrimSpace(scopes[i]); scopes[i] == "" {
			return nil, errors.New("must be a comma-separated list of scopes without empty items")
		}
	}
	return scopes, nil
}

func parseOwner(s string) (owner, error) {
	uidText, gidText, _ := strings.Cut(s, ":")
	// 31 bits keep out -1, which chown takes as "unchanged".
	uid, uidErr := strconv.ParseUint(uidText, 10, 31)
	gid, gidErr := strconv.ParseUint(gidText, 10, 31)
	if uidErr != nil || gidErr != nil {
		return owner{}, errors.New("must be a numeric <uid>:<gid>")
	}
	return owner{uid: int(uid), gid: int(gid)}, nil
}
