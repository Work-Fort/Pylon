// SPDX-License-Identifier: Apache-2.0
package domain

// LocalUser is the single person who signs in to a single-host install.
type LocalUser struct {
	Subject     string
	Username    string
	DisplayName string
}

// LocalAuth is the identity provider state of a single-host install.
type LocalAuth struct {
	Issuer   string
	Audience string
	ClientID string
	KeyID    string
	// SigningKeyPEM is the PKCS #8 private key. Never log it.
	SigningKeyPEM string
	User          LocalUser
}
