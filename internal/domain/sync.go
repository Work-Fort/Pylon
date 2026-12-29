// SPDX-License-Identifier: Apache-2.0
package domain

import "time"

// SyncStatus is the state of a copy that Pylon keeps of another service's data.
type SyncStatus struct {
	// LastSync is when the service last confirmed the copy; zero before the
	// first successful sync.
	LastSync time.Time
	// Fresh reports whether the copy still counts.
	Fresh bool
	// Failure says in a few words, without addresses, why the last sync failed.
	// It is empty when that succeeded or none has ended yet.
	Failure string
	// Failures counts the failed syncs since the start.
	Failures uint64
}

// RevocationListStatus is the state of the revocation list of one issuer of
// client certificates.
type RevocationListStatus struct {
	// SyncStatus has as LastSync when a source last had the list in use or a
	// newer one. With two sources, Failure can be about the other one.
	SyncStatus
	// Issuer is the name of the issuer policy.
	Issuer string
	// NextUpdate is when the list in use expires; zero without one. It can
	// become stale sooner, by the maximum age of the policy.
	NextUpdate time.Time
}

// CallStatus is the result of the most recent call to another service.
type CallStatus struct {
	// At is when the call ended; zero before the first.
	At time.Time
	// Failure says in a few words, without addresses, why the call failed. It is
	// empty when it succeeded.
	Failure string
}
