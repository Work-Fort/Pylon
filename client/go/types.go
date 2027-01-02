// SPDX-License-Identifier: Apache-2.0
package client

import "time"

// Service represents a discovered WorkFort service.
type Service struct {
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
	// such as "wi_". Pylon lists none for a service hosted for a project.
	EntityPrefixes []string `json:"entity_prefixes,omitempty"`
	// Icon is the symbolic key of the service's icon, never markup or a URL.
	Icon string `json:"icon,omitempty"`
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

// ServiceSpec is the writable part of a configured service. Only URL is
// required.
type ServiceSpec struct {
	Name       string `json:"name"`
	URL        string `json:"url"`
	ProbeURL   string `json:"probe_url"`
	HealthPath string `json:"health_path"`
	Label      string `json:"label"`
	Route      string `json:"route"`
	Display    string `json:"display"`
	// CommandsPath is an optional fallback commands_path, a same-service
	// relative path advertised when the service's health response omits one.
	CommandsPath string `json:"commands_path,omitempty"`
}

// ServiceRecord is a configured service in the catalog.
type ServiceRecord struct {
	ID string `json:"id"`
	ServiceSpec
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Settings holds some of Pylon's runtime settings. Durations are Go duration
// strings.
//
// Deprecated: Use GetSettings, which returns the generated pylon.v1 Settings.
type Settings struct {
	FortName     string `json:"fort_name"`
	PollInterval string `json:"poll_interval"`
	ProbeTimeout string `json:"probe_timeout"`
}

// SettingsPatch is a partial settings update; nil fields are left unchanged.
//
// Deprecated: Use PatchSettings, which takes the generated pylon.v1
// PatchSettingsRequest.
type SettingsPatch struct {
	FortName     *string `json:"fort_name,omitempty"`
	PollInterval *string `json:"poll_interval,omitempty"`
	ProbeTimeout *string `json:"probe_timeout,omitempty"`
}

// Grant binds a principal to a role ("operator", "super_admin", "fort_icon",
// "certificate_renewal" or "maintenance_notice").
type Grant struct {
	ID            string    `json:"id"`
	PrincipalType string    `json:"principal_type"`
	Principal     string    `json:"principal"`
	Role          string    `json:"role"`
	CreatedAt     time.Time `json:"created_at"`
}

// PrincipalRef names a principal.
type PrincipalRef struct {
	PrincipalType string `json:"principal_type"`
	Principal     string `json:"principal"`
}

// PolicyGrants is the grant listing. BootstrapAdmins are super admins that
// hold no grant and can't be removed: the user of a --local-auth install.
// Entries of --bootstrap-admin are imported into Grants instead.
type PolicyGrants struct {
	Grants          []Grant        `json:"grants"`
	BootstrapAdmins []PrincipalRef `json:"bootstrap_admins"`
}

// GroupMember is a locally managed group membership.
type GroupMember struct {
	Group         string    `json:"group"`
	PrincipalType string    `json:"principal_type"`
	Principal     string    `json:"principal"`
	CreatedAt     time.Time `json:"created_at"`
}

// HealthManifest is the /ui/health manifest a service returned to a probe.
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
	// such as "wi_". Pylon lists none for a service hosted for a project.
	EntityPrefixes []string `json:"entity_prefixes,omitempty"`
	// Icon is the symbolic key of the service's icon, never markup or a URL.
	Icon string `json:"icon,omitempty"`
}

// ServiceProbeSpec describes a prospective service to probe. At least one of
// URL or ProbeURL is required.
type ServiceProbeSpec struct {
	URL        string `json:"url,omitempty"`
	ProbeURL   string `json:"probe_url,omitempty"`
	HealthPath string `json:"health_path,omitempty"`
}

// ServiceProbeResult is the outcome of a one-off pre-flight probe.
type ServiceProbeResult struct {
	ProbeURL   string          `json:"probe_url"`
	Connected  bool            `json:"connected"`
	UI         bool            `json:"ui"`
	StatusCode int             `json:"status_code,omitempty"`
	Manifest   *HealthManifest `json:"manifest,omitempty"`
	Error      string          `json:"error,omitempty"`
}
