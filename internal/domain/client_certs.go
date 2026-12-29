// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"errors"
	"math/big"
)

// Classes of client certificates. The issuer policy that a certificate matches
// sets the class; a caller never moves from one to another.
const (
	// ClassAgent callers must be active agents in Hive.
	ClassAgent = "agent"
	// ClassService and ClassOperator callers must be listed in their issuer
	// policy. They don't depend on Hive.
	ClassService  = "service"
	ClassOperator = "operator"
)

// AgentAccess says whether agents may act.
type AgentAccess interface {
	// AgentActive reports whether Hive currently lists the agent with this ID as
	// explicitly active. It says no when that isn't known.
	AgentActive(id string) bool
}

// Reasons why a CertRevocation doesn't clear a certificate.
var (
	ErrCertRevoked       = errors.New("certificate is revoked")
	ErrRevocationUnknown = errors.New("revocation status is unknown")
)

// CertRevocation knows which certificates of one issuer are revoked.
type CertRevocation interface {
	// CheckSerial returns nil only if the issuer's current revocation list is
	// known and doesn't have the serial number. Otherwise it returns
	// ErrCertRevoked or ErrRevocationUnknown. It doesn't wait for the network.
	CheckSerial(serial *big.Int) error
}
