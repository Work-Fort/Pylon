// SPDX-License-Identifier: GPL-3.0-or-later
package domain

// HealthManifest is the JSON body returned by a service's GET /ui/health.
type HealthManifest struct {
	Name             string   `json:"name"`
	Label            string   `json:"label"`
	Route            string   `json:"route"`
	SetupMode        bool     `json:"setup_mode"`
	AdminOnly        bool     `json:"admin_only"`
	Display          string   `json:"display"`
	WSPaths          []string `json:"ws_paths"`
	NotificationPath *string  `json:"notification_path,omitempty"`
}

// ProbeResult is the outcome of probing a single service.
type ProbeResult struct {
	Manifest  HealthManifest
	Connected bool
	UI        bool
}

// ServiceEntry is the aggregated view of a service, ready to serve to Scope.
type ServiceEntry struct {
	Name             string   `json:"name"`
	Label            string   `json:"label"`
	Route            string   `json:"route"`
	BaseURL          string   `json:"base_url"`
	UI               bool     `json:"ui"`
	Connected        bool     `json:"connected"`
	SetupMode        bool     `json:"setup_mode"`
	AdminOnly        bool     `json:"admin_only"`
	Display          string   `json:"display"`
	WSPaths          []string `json:"ws_paths"`
	NotificationPath *string  `json:"notification_path,omitempty"`
}

// ServiceTarget describes a configured service to probe and advertise.
type ServiceTarget struct {
	URL      string // Advertised base_url returned to callers in ServiceEntry.BaseURL.
	ProbeURL string // Internal URL polled at /ui/health; defaults to URL when empty.
}

// Claims represents verified identity claims extracted from a bearer JWT.
type Claims struct {
	Subject  string
	Issuer   string
	Username string
	Groups   []string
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
