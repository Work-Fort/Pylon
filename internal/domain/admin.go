// SPDX-License-Identifier: Apache-2.0
package domain

import "time"

// ServiceRecord is a service catalog entry persisted in the runtime store.
type ServiceRecord struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	URL          string    `json:"url"`
	ProbeURL     string    `json:"probe_url"`
	HealthPath   string    `json:"health_path"`
	Label        string    `json:"label"`
	Route        string    `json:"route"`
	Display      string    `json:"display"`
	CommandsPath string    `json:"commands_path,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// Target converts the record into a probe target.
func (s ServiceRecord) Target() ServiceTarget {
	return ServiceTarget{
		ID:           s.ID,
		URL:          s.URL,
		ProbeURL:     s.ProbeURL,
		HealthPath:   s.HealthPath,
		Name:         s.Name,
		Label:        s.Label,
		Route:        s.Route,
		Display:      s.Display,
		CommandsPath: s.CommandsPath,
	}
}

// Settings holds the runtime daemon settings. Durations are Go duration strings.
type Settings struct {
	FortName     string
	PollInterval string
	ProbeTimeout string
	// RoutePrivateAddresses are the private IP addresses that route listeners
	// may bind besides loopback.
	RoutePrivateAddresses []string
	// AppDomain is the parent of the hosts of ticket routes. Empty turns
	// launching apps off.
	AppDomain string
}

// SettingName names a setting that a startup flag can import once.
type SettingName string

// The settings whose first value may come from a startup flag.
const (
	SettingFortName              SettingName = "fort_name"
	SettingRoutePrivateAddresses SettingName = "route_private_addresses"
	SettingAppDomain             SettingName = "app_domain"
)

// Seed is the one-time content written into an empty store.
type Seed struct {
	Services []ServiceRecord
	Settings Settings
	Grants   []Grant
}
