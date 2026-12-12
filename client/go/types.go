// SPDX-License-Identifier: Apache-2.0
package client

// Service represents a discovered WorkFort service.
type Service struct {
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
	Version          string   `json:"version,omitempty"`
	UIHash           string   `json:"ui_hash,omitempty"`
}

// OIDCDiscovery is the public OIDC configuration returned by GET /api/discovery.
type OIDCDiscovery struct {
	IssuerURL string   `json:"issuer_url"`
	ClientID  string   `json:"client_id"`
	Scopes    []string `json:"scopes"`
}

// Discovery is the fort's public sign-in discovery payload returned by GET /api/discovery.
type Discovery struct {
	Fort string        `json:"fort,omitempty"`
	OIDC OIDCDiscovery `json:"oidc"`
}

// servicesResponse is the JSON envelope returned by GET /api/services.
type servicesResponse struct {
	Services []Service `json:"services"`
}
