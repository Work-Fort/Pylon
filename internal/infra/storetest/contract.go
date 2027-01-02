// SPDX-License-Identifier: Apache-2.0

// Package storetest is the contract of domain.Store. The tests of each adapter
// run it, so that they all behave the same. What only single-host installs use
// is tested in internal/infra/sqlite, the only adapter that has it.
package storetest

import (
	"testing"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// Open opens the same database each time, as another instance of Pylon or one
// started later would. The store is closed at the end of the test at the latest.
type Open func(t *testing.T) domain.Store

// New makes an empty database.
type New func(t *testing.T) Open

// Run checks the stores of newDB against the contract.
func Run(t *testing.T, newDB New) {
	for _, tc := range []struct {
		name string
		test func(*testing.T, New)
	}{
		{"SeedOnceAndPersist", testSeedOnceAndPersist},
		{"SeedOwnership", testSeedOwnership},
		{"ServiceConflictsAndNotFound", testServiceConflictsAndNotFound},
		{"PolicyRecords", testPolicyRecords},
		{"SuperAdminGuard", testSuperAdminGuard},
		{"SuperAdminBoundary", testSuperAdminBoundary},
		{"ThemeRoundTrip", testThemeRoundTrip},
		{"FortIcon", testFortIcon},
		{"NarrowGrants", testNarrowGrants},
		{"CertificateRenewal", testCertificateRenewal},
		{"JWKS", testJWKS},
		{"MaintenanceNotices", testMaintenanceNotices},
		{"MaintenanceNoticeDismissals", testMaintenanceNoticeDismissals},
		{"ServiceCommandsPathRoundTrip", testServiceCommandsPathRoundTrip},
		{"Ping", testPing},
		{"SettingsBeforeSeed", testSettingsBeforeSeed},
		{"RouteCertificateLock", testRouteCertificateLock},
		{"TakePublicName", testTakePublicName},
		{"DestinationRevisions", testDestinationRevisions},
		{"DestinationsAreIndependent", testDestinationsAreIndependent},
		{"CeremonyOriginRevisionsAreNeverReused", testCeremonyOriginRevisionsAreNeverReused},
		{"NetworkPolicyRecords", testNetworkPolicyRecords},
		{"ImportNetworkPoliciesAfterCreate", testImportNetworkPoliciesAfterCreate},
		{"CatalogSourceRecords", testCatalogSourceRecords},
		{"CatalogSourceSeedIsOnce", testCatalogSourceSeedIsOnce},
		{"Telemetry", testTelemetry},
		{"UpdateNotices", testUpdateNotices},
		{"ServiceOrder", testServiceOrder},
		{"Settings", testSettings},
		{"BootstrapAdmins", testBootstrapAdmins},
		{"GroupMemberOrder", testGroupMemberOrder},
		{"HostNames", testHostNames},
		{"CertificateSettings", testCertificateSettings},
		{"Accounts", testAccounts},
		{"Routes", testRoutes},
		{"Endpoints", testEndpoints},
		{"RouteAccess", testRouteAccess},
		{"Previews", testPreviews},
		{"UnknownKeys", testUnknownKeys},
		{"ConcurrentWriters", testConcurrentWriters},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.test(t, newDB)
		})
	}
}

var seed = domain.Seed{
	Services: []domain.ServiceRecord{{URL: "https://b.example.com", Name: "b"}, {URL: "https://a.example.com"}},
	Settings: domain.Settings{FortName: "fort", PollInterval: "10s", ProbeTimeout: "5s"},
	Grants:   []domain.Grant{{PrincipalType: "group", Principal: "agent-operations", Role: "operator"}},
}

// must stops the test on an error.
func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
