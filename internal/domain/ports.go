// SPDX-License-Identifier: Apache-2.0
package domain

import "context"

// Prober probes a service's /ui/health endpoint and returns the result.
type Prober interface {
	Probe(ctx context.Context, baseURL string) ProbeResult
}

// TokenValidator validates a raw OIDC bearer JWT and returns its verified claims.
type TokenValidator interface {
	Validate(ctx context.Context, rawToken string) (Claims, error)
}

// ServiceStore persists the service catalog.
type ServiceStore interface {
	ListServices(ctx context.Context) ([]ServiceRecord, error)
	GetService(ctx context.Context, id string) (ServiceRecord, error)
	// CreateService and UpdateService return ErrConflict when the url or a
	// non-empty name is already used by another record.
	CreateService(ctx context.Context, svc ServiceRecord) (ServiceRecord, error)
	UpdateService(ctx context.Context, svc ServiceRecord) (ServiceRecord, error)
	DeleteService(ctx context.Context, id string) error
}

// SettingsStore persists runtime settings.
type SettingsStore interface {
	GetSettings(ctx context.Context) (Settings, error)
	// PutSettings replaces the settings. set names those that the caller chose
	// a value for, also an empty one: ImportSettings leaves them alone.
	PutSettings(ctx context.Context, s Settings, set ...SettingName) error
	// SettingsSet returns the settings that have ever been set.
	SettingsSet(ctx context.Context) (map[SettingName]bool, error)
	// ImportSettings copies the named settings from s, except those that have
	// ever been set, and returns the ones it copied.
	ImportSettings(ctx context.Context, s Settings, names ...SettingName) ([]SettingName, error)
}

// ThemeStore persists the fort-wide theme payload. The payload is an opaque
// compact JSON object that Pylon never interprets.
type ThemeStore interface {
	// GetTheme returns ErrNotFound when no theme is set.
	GetTheme(ctx context.Context) ([]byte, error)
	PutTheme(ctx context.Context, payload []byte) error
	// DeleteTheme clears the theme. Clearing an unset theme is not an error.
	DeleteTheme(ctx context.Context) error
}

// FortIconStore persists the custom icon of the fort.
type FortIconStore interface {
	// GetFortIcon returns ErrNotFound when no icon is set.
	GetFortIcon(ctx context.Context) (FortIcon, error)
	// GetFortIconImage returns the PNG in one of FortIconSizes, and the SHA256 of
	// the icon that it belongs to. It returns ErrNotFound when no icon is set.
	GetFortIconImage(ctx context.Context, size int) (png []byte, sha256 string, err error)
	// PutFortIcon replaces the whole icon at once, and sets the time.
	PutFortIcon(ctx context.Context, sha256, updatedBy string, images FortIconImages) (FortIcon, error)
	// DeleteFortIcon removes the icon. Removing an unset icon is not an error.
	DeleteFortIcon(ctx context.Context) error
}

// CertificateRenewalStore persists how to renew the CA certificates of the fort:
// a common.v1 CertificateRenewalDescriptor, as ProtoJSON.
type CertificateRenewalStore interface {
	// GetCertificateRenewal returns ErrNotFound when no descriptor is set.
	GetCertificateRenewal(ctx context.Context) ([]byte, error)
	// PutCertificateRenewal creates or replaces the descriptor.
	PutCertificateRenewal(ctx context.Context, descriptor []byte) error
	// DeleteCertificateRenewal returns ErrNotFound when no descriptor is set.
	DeleteCertificateRenewal(ctx context.Context) error
}

// JWKSStore keeps the last JWKS fetched from an OIDC issuer, as it was received.
type JWKSStore interface {
	// GetJWKS returns ErrNotFound when nothing is stored for key.
	GetJWKS(ctx context.Context, key string) ([]byte, error)
	// PutJWKS creates or replaces the JWKS for key.
	PutJWKS(ctx context.Context, key string, jwks []byte) error
}

// PolicyStore persists policy grants and group memberships.
type PolicyStore interface {
	ListGrants(ctx context.Context) ([]Grant, error)
	// ImportBootstrapAdmins grants super_admin to admins, once per store, and
	// reports whether it did. Existing grants are kept. Without admins it only
	// rules out a later import, and only if there is a super_admin grant: a
	// store that has none can still be bootstrapped.
	ImportBootstrapAdmins(ctx context.Context, admins []PrincipalRef) (bool, error)
	CreateGrant(ctx context.Context, g Grant) (Grant, error)
	// DeleteGrant returns ErrSuperAdminRequired, deleting nothing, for a
	// super_admin grant unless by is RoleSuperAdmin.
	// It returns ErrLastSuperAdmin, deleting nothing, when
	// keepSuperAdmin is set and removing a super_admin grant would leave no
	// effective super admin: a user or mtls grant, or a grant to a group with
	// at least one stored member.
	DeleteGrant(ctx context.Context, id string, by Role, keepSuperAdmin bool) error
	ListGroupMembers(ctx context.Context) ([]GroupMember, error)
	// AddGroupMember returns ErrSuperAdminRequired for a group with a
	// super_admin grant unless by is RoleSuperAdmin.
	AddGroupMember(ctx context.Context, m GroupMember, by Role) (GroupMember, error)
	// RemoveGroupMember matches any principal type when principalType is empty.
	// Removals from a super_admin group are guarded by by and keepSuperAdmin
	// like DeleteGrant.
	RemoveGroupMember(ctx context.Context, group, principalType, principal string, by Role, keepSuperAdmin bool) error
}

// CeremonyOriginReader lists the registered ceremony origins.
type CeremonyOriginReader interface {
	// ListCeremonyOrigins returns every ceremony origin, by ID.
	ListCeremonyOrigins(ctx context.Context) ([]CeremonyOrigin, error)
}

// CeremonyOriginStore persists ceremony origins. One counter gives every create,
// update and delete a higher revision, so that none is ever used twice.
type CeremonyOriginStore interface {
	CeremonyOriginReader
	// GetCeremonyOrigin returns ErrNotFound for an unknown ID.
	GetCeremonyOrigin(ctx context.Context, id string) (CeremonyOrigin, error)
	// CreateCeremonyOrigin assigns the revision and times. It returns
	// ErrConflict when the ID is taken.
	CreateCeremonyOrigin(ctx context.Context, o CeremonyOrigin) (CeremonyOrigin, error)
	// UpdateCeremonyOrigin replaces the origin and RP ID of o.ID. It returns
	// ErrNotFound for an unknown ID, and ErrStaleRevision, changing nothing,
	// unless expected is the stored revision.
	UpdateCeremonyOrigin(ctx context.Context, o CeremonyOrigin, expected int64) (CeremonyOrigin, error)
	// DeleteCeremonyOrigin fails like UpdateCeremonyOrigin.
	DeleteCeremonyOrigin(ctx context.Context, id string, expected int64) error
}

// CatalogSourceStore persists the app catalogs that the fort approves. A new
// store has the official one; it never comes back once it is deleted.
type CatalogSourceStore interface {
	// ListCatalogSources returns every catalog source, oldest first.
	ListCatalogSources(ctx context.Context) ([]CatalogSource, error)
	// GetCatalogSource returns ErrNotFound for an unknown ID.
	GetCatalogSource(ctx context.Context, id string) (CatalogSource, error)
	// CreateCatalogSource assigns the ID and times. It returns ErrConflict when
	// the URL is taken.
	CreateCatalogSource(ctx context.Context, name, url string) (CatalogSource, error)
	// UpdateCatalogSource changes the fields in p, and nothing for an empty p,
	// and returns the result. It returns ErrNotFound for an unknown ID and
	// ErrConflict when another source has the URL.
	UpdateCatalogSource(ctx context.Context, id string, p CatalogSourcePatch) (CatalogSource, error)
	// DeleteCatalogSource returns ErrNotFound for an unknown ID.
	DeleteCatalogSource(ctx context.Context, id string) error
}

// LocalStore sets up single-host installs.
type LocalStore interface {
	// InitLocal writes the initial content and the identity provider state of a
	// single-host install in one transaction. beforeCommit runs last inside it,
	// while other writers are locked out; its error rolls everything back.
	// InitLocal reports false, changing nothing and not calling beforeCommit,
	// when it has completed before, and returns ErrNotLocal when the store was
	// seeded by Seed. gateway is optional.
	InitLocal(ctx context.Context, seed Seed, auth LocalAuth, gateway *LocalGatewayKey, beforeCommit func() error) (bool, error)
	// AddLocalGatewayKey stores k unless there is a key already, and returns the
	// stored one. It reports whether that is k.
	AddLocalGatewayKey(ctx context.Context, k LocalGatewayKey) (LocalGatewayKey, bool, error)
	// GetLocalGatewayKey returns ErrNotFound when the install has no key.
	GetLocalGatewayKey(ctx context.Context) (LocalGatewayKey, error)
	// ResetClientSecret replaces the hash of the client secret and deletes all
	// refresh tokens in one transaction, with beforeCommit as in InitLocal. It
	// returns ErrNotFound, not calling beforeCommit, when InitLocal never
	// completed.
	ResetClientSecret(ctx context.Context, hash string, beforeCommit func() error) error
}

// LocalAuthStore backs the built-in sign-in provider of a single-host install.
type LocalAuthStore interface {
	// GetLocalAuth returns ErrNotFound when InitLocal never completed.
	GetLocalAuth(ctx context.Context) (LocalAuth, error)
	// ClientSecretHash returns the current hash, which another process may
	// replace at any time, so callers must not keep it.
	ClientSecretHash(ctx context.Context) (string, error)
	AddRefreshToken(ctx context.Context, t LocalRefreshToken) error
	// RotateRefreshToken marks the token with oldHash as used and stores next
	// in the same family; next.Family is ignored. It returns ErrNotFound for an
	// unknown or expired token. For a used one it returns ErrTokenReused and
	// deletes the whole family, because one of the two holders stole it.
	RotateRefreshToken(ctx context.Context, oldHash string, next LocalRefreshToken) error
	DeleteRefreshFamily(ctx context.Context, family string) error
}

// Store is the complete runtime store.
type Store interface {
	ServiceStore
	SettingsStore
	ThemeStore
	FortIconStore
	CertificateRenewalStore
	JWKSStore
	MaintenanceNoticeStore
	UpdateNoticeStore
	TelemetryStore
	PolicyStore
	CeremonyOriginStore
	CatalogSourceStore
	LocalStore
	LocalAuthStore
	RouteStore
	RouteTicketStore
	PreviewStore
	CertificateStore
	// Seed writes the initial content once. It reports false, changing
	// nothing, when the store was seeded before.
	Seed(ctx context.Context, seed Seed) (bool, error)
	// Ping checks that the database answers a query.
	Ping(ctx context.Context) error
	Close() error
}

// RouteStore persists routes (pylon.v1 Route, stored as ProtoJSON) and the
// service endpoints routes may name.
type RouteStore interface {
	HostNameStore
	// Routes can't have the hosts of ceremony origins.
	CeremonyOriginReader

	// ListServices returns the service catalog, whose addresses only super
	// admins may route.
	ListServices(ctx context.Context) ([]ServiceRecord, error)

	// ListRoutes returns every route, newest first.
	ListRoutes(ctx context.Context) ([]RouteRecord, error)
	// GetRoute returns ErrNotFound for an unknown ID.
	GetRoute(ctx context.Context, id string) (RouteRecord, error)
	// CreateRoute stores a route and, unless take is nil, counts its public
	// name. It does both or neither: over the limit it returns a
	// *PublicNameLimitError.
	CreateRoute(ctx context.Context, r RouteRecord, take *PublicNameTake) error
	// UpdateRoute returns ErrNotFound for an unknown ID. It handles take as
	// CreateRoute does.
	UpdateRoute(ctx context.Context, r RouteRecord, take *PublicNameTake) error
	// DeleteRoute returns ErrNotFound for an unknown ID.
	DeleteRoute(ctx context.Context, id string) error

	// ListEndpoints returns every endpoint, newest first.
	ListEndpoints(ctx context.Context) ([]Endpoint, error)
	// GetEndpoint returns ErrNotFound for an unknown ID.
	GetEndpoint(ctx context.Context, id string) (Endpoint, error)
	// CreateEndpoint returns ErrConflict when the ID, or the source, source_ref
	// and name, are taken.
	CreateEndpoint(ctx context.Context, e Endpoint) error
	// UpdateEndpoint stores the URL, roles, state, disabled, revision and update
	// time of e. It returns ErrNotFound for an unknown ID.
	UpdateEndpoint(ctx context.Context, e Endpoint) error
	// DeleteEndpoint returns ErrNotFound for an unknown ID. Routes that name
	// the endpoint stay.
	DeleteEndpoint(ctx context.Context, id string) error

	// ListNetworkPolicies returns every network policy, newest first.
	ListNetworkPolicies(ctx context.Context) ([]NetworkPolicy, error)
	// GetNetworkPolicy returns ErrNotFound for an unknown name.
	GetNetworkPolicy(ctx context.Context, name string) (NetworkPolicy, error)
	// CreateNetworkPolicy returns ErrConflict when the name is taken.
	CreateNetworkPolicy(ctx context.Context, p NetworkPolicy) error
	// UpdateNetworkPolicy returns ErrNotFound for an unknown name.
	UpdateNetworkPolicy(ctx context.Context, p NetworkPolicy) error
	// DeleteNetworkPolicy returns ErrNotFound for an unknown name.
	DeleteNetworkPolicy(ctx context.Context, name string) error
	// ImportNetworkPolicies stores policies if the store never held any. It
	// reports false, changing nothing, once a policy was created or imported,
	// even if all were deleted since.
	ImportNetworkPolicies(ctx context.Context, policies []NetworkPolicy) (bool, error)
}
