// SPDX-License-Identifier: Apache-2.0
package localinit

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"time"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const (
	seedSchema = "workfort.local-seed/v1"
	audience   = "workfort-local"
	clientID   = "workfort-app"
)

// seedFile is the workfort.local-seed/v1 document; see docs/local-seed-schema.md.
type seedFile struct {
	Schema       string              `json:"schema"`
	Service      string              `json:"service"`
	GeneratedAt  string              `json:"generated_at"`
	OIDC         seedOIDC            `json:"oidc"`
	Human        seedHuman           `json:"human"`
	Identities   []seedIdentity      `json:"identities"` // [] rather than null when empty
	WorkerPolicy *seedWorkerPolicy   `json:"worker_policy,omitempty"`
	Peers        map[string]seedPeer `json:"peers"`
	Config       struct{}            `json:"config"`
}

// updateFile is a seed for a Combine that is already set up. It adds Pylon's
// identity or replaces its key.
type updateFile struct {
	Schema      string         `json:"schema"`
	Service     string         `json:"service"`
	Update      bool           `json:"update"` // always true
	GeneratedAt string         `json:"generated_at"`
	Identities  []seedIdentity `json:"identities"`
}

func newUpdate(gatewayKey string, generated time.Time) updateFile {
	return updateFile{
		Schema: seedSchema, Service: combine, Update: true, GeneratedAt: generated.UTC().Format(time.RFC3339),
		Identities: []seedIdentity{gatewayIdentity(gatewayKey)},
	}
}

// gatewayIdentity is Pylon's identity on Combine, which decides what the role
// allows.
func gatewayIdentity(key string) seedIdentity {
	return seedIdentity{Username: pylon, Type: "service", DisplayName: "Pylon", Role: "app-gateway", Keys: []string{key}}
}

type seedOIDC struct {
	Issuer   string `json:"issuer"`
	JWKSURL  string `json:"jwks_url"`
	Audience string `json:"audience"`
	ClientID string `json:"client_id"`
	// ClientSecret lets its holder sign in as the local user, so only Scope,
	// the client, gets it.
	ClientSecret string `json:"client_secret,omitempty"`
}

type seedHuman struct {
	Sub         string `json:"sub"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	Role        string `json:"role"`
}

type seedIdentity struct {
	Username    string   `json:"username"`
	Type        string   `json:"type"`
	DisplayName string   `json:"display_name"`
	Role        string   `json:"role"`
	Keys        []string `json:"keys"`
}

type seedWorkerPolicy struct {
	PrincipalPrefix string `json:"principal_prefix"`
	Role            string `json:"role"`
}

// seedPeer holds AdminKey and WorkerScopes in Flow's seed, and Key in Hive's and
// the keepers'.
type seedPeer struct {
	BaseURL      string   `json:"base_url"`
	AdminKey     string   `json:"admin_key,omitempty"`
	WorkerScopes []string `json:"worker_scopes,omitempty"`
	// Key is not an admin key: its identity has a narrow role, agent-runtime on
	// Flow or auth-keeper on Hive.
	Key string `json:"key,omitempty"`
}

// newKey returns a random API key in the native format of service.
func newKey(service string) string {
	b := make([]byte, 32)
	rand.Read(b) //nolint:errcheck // never fails
	switch service {
	case sharkfin:
		return "sfk_" + hex.EncodeToString(b)
	case hive:
		return "hvk_" + hex.EncodeToString(b)
	case flow:
		return "flk_" + hex.EncodeToString(b)
	case combine:
		return "cbk_" + base64.RawURLEncoding.EncodeToString(b)
	}
	panic("no key format for " + service)
}

// buildSeeds returns one seed for each selected service, one for Scope and, if
// selected, one for each keeper. gateway is nil without --app-gateway.
func (o Options) buildSeeds(user domain.LocalUser, clientSecret string, gateway *domain.LocalGatewayKey, generated time.Time) []seedFile {
	base := seedFile{
		Schema:      seedSchema,
		GeneratedAt: generated.UTC().Format(time.RFC3339),
		OIDC:        seedOIDC{Issuer: o.issuer, JWKSURL: o.jwksURL, Audience: audience, ClientID: clientID},
		Human: seedHuman{
			Sub: user.Subject, Username: user.Username, DisplayName: user.DisplayName, Role: domain.RoleNameSuperAdmin,
		},
		Identities: []seedIdentity{},
		Peers:      map[string]seedPeer{},
	}

	// Without Flow there is nobody to hand the admin keys to.
	peers := map[string]seedPeer{}
	if slices.Contains(o.services, flow) {
		for svc, peerURL := range o.peerURLs {
			if svc == flow {
				continue // Hive's peer, see below.
			}
			peers[svc] = seedPeer{BaseURL: peerURL, AdminKey: newKey(svc), WorkerScopes: o.workerScopes[svc]}
		}
	}

	// Parse accepts a peer URL for Flow only if both Hive and Flow are selected.
	var runtimeKey string
	runtimeURL, hiveCallsFlow := o.peerURLs[flow]
	if hiveCallsFlow {
		runtimeKey = newKey(flow)
	}

	// Each keeper has a key of its own. Parse accepts keepers only if Hive is selected.
	keeperKeys := make([]string, len(o.keepers))
	for i := range o.keepers {
		keeperKeys[i] = newKey(hive)
	}

	var seeds []seedFile
	for _, svc := range o.services {
		s := base
		s.Service = svc
		s.WorkerPolicy = &seedWorkerPolicy{PrincipalPrefix: workerPrefix, Role: "local-worker"}
		if svc == flow {
			s.Peers = peers
		} else if peer, ok := peers[svc]; ok {
			s.Identities = []seedIdentity{{
				Username: flow, Type: "service", DisplayName: "Flow", Role: "admin", Keys: []string{peer.AdminKey},
			}}
		}
		if hiveCallsFlow && svc == flow {
			s.Identities = []seedIdentity{{
				Username: hive, Type: "service", DisplayName: "Hive", Role: "agent-runtime", Keys: []string{runtimeKey},
			}}
		}
		if hiveCallsFlow && svc == hive {
			s.Peers = map[string]seedPeer{flow: {BaseURL: runtimeURL, Key: runtimeKey}}
		}
		if svc == hive {
			for i, k := range o.keepers {
				s.Identities = append(s.Identities, seedIdentity{
					Username: k.name, Type: "service", DisplayName: k.displayName, Role: "auth-keeper", Keys: []string{keeperKeys[i]},
				})
			}
		}
		if svc == combine && gateway != nil {
			s.Identities = append(s.Identities, gatewayIdentity(gateway.Key))
		}
		seeds = append(seeds, s)
	}
	for i, k := range o.keepers {
		s := base
		s.Service = k.name
		s.Peers = map[string]seedPeer{hive: {BaseURL: o.peerURLs[hive], Key: keeperKeys[i]}}
		seeds = append(seeds, s)
	}
	s := base
	s.Service = scope
	s.OIDC.ClientSecret = clientSecret
	return append(seeds, s)
}
