// SPDX-License-Identifier: Apache-2.0
package domain

import "time"

// HealthManifest is the JSON body returned by a service's GET /ui/health.
type HealthManifest struct {
	Name               string            `json:"name"`
	Label              string            `json:"label"`
	Route              string            `json:"route"`
	SetupMode          bool              `json:"setup_mode"`
	AdminOnly          bool              `json:"admin_only"`
	Display            string            `json:"display"`
	WSPaths            []string          `json:"ws_paths"`
	NotificationPath   *string           `json:"notification_path,omitempty"`
	Version            string            `json:"version,omitempty"`
	UIHash             string            `json:"ui_hash,omitempty"`
	CommandsPath       string            `json:"commands_path,omitempty"`
	NotificationSounds map[string]string `json:"notification_sounds,omitempty"`
	// Capabilities lists the shared contracts the service serves.
	Capabilities []string `json:"capabilities,omitempty"`
	// CapabilityBasePaths maps a capability to its base path on the service.
	CapabilityBasePaths map[string]string `json:"capability_base_paths,omitempty"`
	// EntityPrefixes lists the prefixes of the entity IDs the service resolves,
	// such as "wi_". Always empty in the ServiceEntry of a hosted service.
	EntityPrefixes []string `json:"entity_prefixes,omitempty"`
	// Icon is the symbolic key of the service's icon, never markup or a URL.
	Icon string `json:"icon,omitempty"`
}

// ProbeResult is the outcome of probing a single service.
type ProbeResult struct {
	Manifest  HealthManifest
	Connected bool
	UI        bool
	// HardFailure marks a failed probe that is not a passing outage, such as a
	// server that failed TLS verification. It disconnects the service at once.
	HardFailure bool

	// ProbeURL is the resolved URL actually probed.
	ProbeURL string
	// StatusCode is the HTTP status received; 0 on request-build or transport error.
	StatusCode int
	// HasManifest reports whether Manifest was decoded from the response.
	HasManifest bool
	// Error is a human-readable diagnostic; empty on a healthy probe.
	Error string
}

// ServiceEntry is the aggregated view of a service, ready to serve to Scope.
type ServiceEntry struct {
	Name               string            `json:"name"`
	Label              string            `json:"label"`
	Route              string            `json:"route"`
	BaseURL            string            `json:"base_url"`
	UI                 bool              `json:"ui"`
	Connected          bool              `json:"connected"`
	SetupMode          bool              `json:"setup_mode"`
	AdminOnly          bool              `json:"admin_only"`
	Display            string            `json:"display"`
	WSPaths            []string          `json:"ws_paths"`
	NotificationPath   *string           `json:"notification_path,omitempty"`
	Version            string            `json:"version,omitempty"`
	UIHash             string            `json:"ui_hash,omitempty"`
	CommandsPath       string            `json:"commands_path,omitempty"`
	NotificationSounds map[string]string `json:"notification_sounds,omitempty"`
	// Capabilities lists the shared contracts the service serves.
	Capabilities []string `json:"capabilities,omitempty"`
	// CapabilityBasePaths maps a capability to its base path on the service.
	CapabilityBasePaths map[string]string `json:"capability_base_paths,omitempty"`
	// EntityPrefixes lists the prefixes of the entity IDs the service resolves,
	// such as "wi_". Always empty in the ServiceEntry of a hosted service.
	EntityPrefixes []string `json:"entity_prefixes,omitempty"`
	// Icon is the symbolic key of the service's icon, never markup or a URL.
	Icon string `json:"icon,omitempty"`
	// ProjectID is the Hive project of a hosted service; empty means that the
	// service is fort-wide.
	ProjectID string `json:"project_id,omitempty"`
	// RouteID is the ticket route that opens a hosted service. Pylon sets it,
	// never the service's manifest, and only for callers who may launch it.
	RouteID string `json:"route_id,omitempty"`
}

// ServiceTarget describes a configured service to probe and advertise.
type ServiceTarget struct {
	ID         string // Stable identity used to key cached manifests.
	URL        string // Advertised base_url returned to callers in ServiceEntry.BaseURL; empty for a hosted service.
	ProbeURL   string // Internal URL to probe; defaults to URL when empty. May include a full path.
	HealthPath string // Optional health path appended to ProbeURL (default "/ui/health").
	Name       string // Optional fallback service name if the health endpoint returns no manifest.
	Label      string // Optional fallback display label.
	Route      string // Optional fallback route.
	Display    string // Optional fallback display mode (default "nav").
	// CommandsPath is an optional fallback commands_path, advertised when the
	// health response does not carry one (for example headless services on a
	// custom HealthPath that return no full ServiceManifest).
	CommandsPath string
	// ProjectID is set for a hosted service; see ServiceEntry.
	ProjectID string
}

// Claims represents a verified caller identity from a bearer JWT or a client
// certificate.
type Claims struct {
	AuthMethod string // AuthOIDC or AuthMTLS.
	Subject    string
	Issuer     string
	Username   string
	Groups     []string
	// Machine is set when the token was issued to an OIDC client itself, not to
	// a person who signed in through it.
	Machine bool
	// Class is the class of the issuer policy that accepted a client
	// certificate, such as ClassService. It is empty for tokens, and without
	// issuer policies.
	Class string
	// ExpiresAt is when the token expires. It is zero for a token without an
	// expiry and for a client certificate.
	ExpiresAt time.Time
}

// OIDCDiscovery is the public OIDC sign-in configuration served by GET /api/discovery.
type OIDCDiscovery struct {
	IssuerURL string   `json:"issuer_url"`
	ClientID  string   `json:"client_id"`
	Scopes    []string `json:"scopes"`
}

// DiscoveryResponse is the JSON payload returned by GET /api/discovery.
type DiscoveryResponse struct {
	Fort string        `json:"fort,omitempty"`
	OIDC OIDCDiscovery `json:"oidc"`
}
