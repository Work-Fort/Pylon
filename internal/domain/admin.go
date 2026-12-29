// SPDX-License-Identifier: Apache-2.0
package domain

import "time"

// ServiceRecord is a service catalog entry persisted in the runtime store.
type ServiceRecord struct {
	ID           string
	Name         string
	URL          string
	ProbeURL     string
	HealthPath   string
	Label        string
	Route        string
	Display      string
	CommandsPath string
	CreatedAt    time.Time
	UpdatedAt    time.Time

	// SeedKey names the startup service that the record was seeded from, and is
	// empty for all others. Only Seed and a reconciled restore set it and the two
	// below: CreateService and UpdateService ignore them.
	SeedKey string
	// SeededURL and SeededProbeURL are the addresses that the startup
	// configuration gave. SeededURL without SeedKey marks a seeded record whose
	// startup service had no key.
	SeededURL      string
	SeededProbeURL string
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
	// PublicURL is where people and clients reach Pylon, as an https origin.
	// Empty means that Pylon doesn't know its own address.
	PublicURL string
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
