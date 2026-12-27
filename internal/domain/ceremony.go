// SPDX-License-Identifier: Apache-2.0
package domain

import "time"

// CeremonyOrigin is an isolated https origin on which people use a hardware
// key. Its host serves nothing else.
type CeremonyOrigin struct {
	ID     string
	Origin string
	// RPID is the WebAuthn RP ID, which is exactly the host in Origin.
	RPID string
	// Revision is unique in the fort: no other write of any ceremony origin has
	// or gets the same one.
	Revision  int64
	CreatedAt time.Time
	UpdatedAt time.Time
}
