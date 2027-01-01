// SPDX-License-Identifier: Apache-2.0

// Package renewaltest gives tests valid certificate renewal descriptors.
package renewaltest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/proto"
)

// Certificate returns the DER of a new self-signed certificate.
func Certificate(t testing.TB, name string, isCA bool) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: isCA, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// Descriptor returns a valid descriptor with two keys and two profiles, of which
// only the first has max_validity_secs.
func Descriptor(t testing.TB) *commonv1.CertificateRenewalDescriptor {
	t.Helper()
	return &commonv1.CertificateRenewalDescriptor{
		Fort: "example", Api: "https://issuer.example.com:8443/base", Issuer: "fort-ca",
		IdentityIssuer: "https://id.example.com", ClientId: "renewal-client",
		RedirectUri: "http://127.0.0.1:8765/callback", Audience: "renewal-api", Scopes: []string{"renew", "profile"},
		SigningKeys: []*commonv1.CertificateRenewalSigningKey{
			{KeyId: "primary", Label: "YubiKey 1", Serial: 12345678, Slot: "83", IssuerCertDer: Certificate(t, "issuer 1", true)},
			{KeyId: "backup", Label: "YubiKey 2", Serial: 4294967295, Slot: "9c", IssuerCertDer: Certificate(t, "issuer 2", true)},
		},
		Profiles: []*commonv1.CertificateRenewalProfileDescriptor{
			{Name: "online", CurrentCertDer: Certificate(t, "online CA", true), MaxValiditySecs: proto.Int64(7776000)},
			{Name: "agent", CurrentCertDer: Certificate(t, "agent CA", true)},
		},
	}
}

// JSON returns d as Pylon stores and sends it.
func JSON(t testing.TB, d *commonv1.CertificateRenewalDescriptor) string {
	t.Helper()
	raw, err := wire.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
