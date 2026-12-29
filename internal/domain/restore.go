// SPDX-License-Identifier: Apache-2.0
package domain

// RestoreState is what a restored database holds that says which addresses may
// change, or limits what they can be.
type RestoreState struct {
	Services []ServiceRecord
	Settings Settings
	// SeededPublicURL is the public_url that the startup configuration gave, or
	// empty if it gave none.
	SeededPublicURL string
	CeremonyOrigins []CeremonyOrigin
	Routes          []RouteRecord
}

// RestoreChanges are the addresses to store in a restored database. They also
// become the seeded ones, which the next restore compares with.
type RestoreChanges struct {
	Services []ServiceAddresses
	// PublicURL is nil to leave the setting alone.
	PublicURL *string
}

// ServiceAddresses are the new addresses of the stored service with ID.
type ServiceAddresses struct {
	ID       string
	SeedKey  string
	URL      string
	ProbeURL string
}

// PlanRestore works out the changes. It runs in the transaction that stores
// them, while other writers are locked out. Its error rolls everything back,
// also the upgrade of the schema.
type PlanRestore func(RestoreState) (RestoreChanges, error)
