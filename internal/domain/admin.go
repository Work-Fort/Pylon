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
	FortName     string `json:"fort_name"`
	PollInterval string `json:"poll_interval"`
	ProbeTimeout string `json:"probe_timeout"`
}

// Seed is the one-time content written into an empty store.
type Seed struct {
	Services []ServiceRecord
	Settings Settings
	Grants   []Grant
}
