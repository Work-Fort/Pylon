// SPDX-License-Identifier: Apache-2.0
package domain

import "time"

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
	// ClientSecretHash is empty in a database from before there was a secret.
	ClientSecretHash string
	User             LocalUser
}

// LocalGatewayKey is how Pylon signs in to Combine on a single-host install,
// where it has no client certificate.
type LocalGatewayKey struct {
	// BaseURL is Combine's address on the container network.
	BaseURL string
	// Key is the plaintext API key. Never log it or return it from an API.
	Key string
}

// LocalRefreshToken is an issued refresh token. Only its hash is ever stored.
type LocalRefreshToken struct {
	Hash string
	// Family groups all tokens that descend from one sign-in.
	Family    string
	ExpiresAt time.Time
}
