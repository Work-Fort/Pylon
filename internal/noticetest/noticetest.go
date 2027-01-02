// SPDX-License-Identifier: Apache-2.0

// Package noticetest signs maintenance notices for tests.
package noticetest

import (
	"crypto/ed25519"
	"testing"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// FortID is the fort that Publish and Revoke are for.
const FortID = "fort-example"

// Signer signs as one issuer with one key.
type Signer struct {
	domain.MaintenanceNoticeKey
	private ed25519.PrivateKey
}

// NewSigner returns a Signer with a new key.
func NewSigner(t testing.TB, keyID, issuer string) Signer {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return Signer{domain.MaintenanceNoticeKey{KeyID: keyID, Issuer: issuer, PublicKey: public}, private}
}

// Publish returns the payload of a valid notice, without key and issuer.
func Publish(id string, revision uint64) *pylonv1.MaintenanceNoticePayload {
	p := Revoke(id, revision)
	p.Action = pylonv1.MaintenanceNoticeAction_MAINTENANCE_NOTICE_ACTION_PUBLISH
	p.Kind = pylonv1.MaintenanceNoticeKind_MAINTENANCE_NOTICE_KIND_SCHEDULED_ROLLOUT
	p.Severity = pylonv1.MaintenanceNoticeSeverity_MAINTENANCE_NOTICE_SEVERITY_INFO
	p.Title, p.Body = "Planned update", "The fort restarts once.\nWork continues after it."
	p.StartsAt, p.EndsAt = timestamppb.New(time.Now().Add(30*time.Minute)), timestamppb.New(time.Now().Add(40*time.Minute))
	return p
}

// Revoke returns the payload of a valid revocation, without key and issuer.
func Revoke(id string, revision uint64) *pylonv1.MaintenanceNoticePayload {
	return &pylonv1.MaintenanceNoticePayload{
		Version: 1, FortId: FortID, NoticeId: id, Revision: revision,
		Action:      pylonv1.MaintenanceNoticeAction_MAINTENANCE_NOTICE_ACTION_REVOKE,
		PublishedAt: timestamppb.Now(), ExpiresAt: timestamppb.New(time.Now().Add(time.Hour)),
	}
}

// Payload fills in the key and, if it is missing, the issuer of p, and returns the
// bytes to sign.
func (s Signer) Payload(t testing.TB, p *pylonv1.MaintenanceNoticePayload) []byte {
	t.Helper()
	p.KeyId = s.KeyID
	if p.Issuer == "" {
		p.Issuer = s.Issuer
	}
	return marshal(t, p)
}

// Sign returns the signed notice with exactly these payload bytes.
func (s Signer) Sign(payload []byte) *pylonv1.SignedMaintenanceNotice {
	signed := append([]byte("workfort-maintenance-notice-v1\n"), payload...)
	return &pylonv1.SignedMaintenanceNotice{KeyId: s.KeyID, Payload: payload, Signature: ed25519.Sign(s.private, signed)}
}

// Body returns the request body that sends p.
func (s Signer) Body(t testing.TB, p *pylonv1.MaintenanceNoticePayload) string {
	t.Helper()
	return string(marshal(t, s.Sign(s.Payload(t, p))))
}

func marshal(t testing.TB, m proto.Message) []byte {
	t.Helper()
	raw, err := wire.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
