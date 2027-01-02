// SPDX-License-Identifier: Apache-2.0

// Package maintenance verifies signed maintenance notices
// (workfort.pylon.v1 maintenance_notices.proto).
package maintenance

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const (
	// signaturePrefix separates these signatures from any other use of the keys.
	signaturePrefix = "workfort-maintenance-notice-v1\n"

	payloadVersion = 1
	everyFort      = "*"

	maxPayload = 16 << 10 // bytes
	maxTitle   = 120      // characters
	maxBody    = 500      // characters
)

// ErrNoFortID is returned for every notice while the fort has no ID.
var ErrNoFortID = errors.New("this fort has no ID for maintenance notices, so it accepts none")

// UntrustedError says why a notice isn't from a trusted key, or not for this fort.
type UntrustedError string

func (e UntrustedError) Error() string { return string(e) }

// InvalidError says what is wrong with the content of a notice.
type InvalidError string

func (e InvalidError) Error() string { return string(e) }

func invalid(format string, args ...any) error { return InvalidError(fmt.Sprintf(format, args...)) }

var noticeID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// ValidID reports whether id can be the ID of a notice.
func ValidID(id string) bool { return noticeID.MatchString(id) }

// Verifier checks notices against the trusted keys and the ID of the fort.
type Verifier struct {
	fortID string
	keys   map[string]domain.MaintenanceNoticeKey
}

// New returns nil without keys: then there is nothing to accept a notice with.
// Without a fort ID, the Verifier refuses every notice.
func New(fortID string, keys []domain.MaintenanceNoticeKey) (*Verifier, error) {
	if fortID == everyFort {
		return nil, errors.New(`the fort ID must not be "*", which stands for every fort`)
	}
	if fortID != "" && !plainLine(fortID) {
		return nil, errors.New("the fort ID must not have spaces around it or invisible characters")
	}
	if len(keys) == 0 {
		return nil, nil
	}
	v := &Verifier{fortID: fortID, keys: map[string]domain.MaintenanceNoticeKey{}}
	for i, k := range keys {
		_, taken := v.keys[k.KeyID]
		switch {
		case !plainLine(k.KeyID):
			return nil, fmt.Errorf("key %d: the key ID is missing, or has spaces around it or invisible characters", i+1)
		case taken:
			return nil, fmt.Errorf("the key ID %q is used twice", k.KeyID)
		case !plainLine(k.Issuer):
			return nil, fmt.Errorf("key %q: the issuer is missing, or has spaces around it or invisible characters", k.KeyID)
		case len(k.PublicKey) != ed25519.PublicKeySize:
			return nil, fmt.Errorf("key %q: an Ed25519 public key has %d bytes, not %d", k.KeyID, ed25519.PublicKeySize, len(k.PublicKey))
		case k.PublicKey.Equal(make(ed25519.PublicKey, ed25519.PublicKeySize)):
			return nil, fmt.Errorf("key %q: the public key is all zeros", k.KeyID)
		}
		v.keys[k.KeyID] = k
	}
	return v, nil
}

// Verify returns what the signed notice for the path ID id changes. It checks the
// signature over the payload as it arrived before it decodes any of it.
func (v *Verifier) Verify(id string, in *pylonv1.SignedMaintenanceNotice, now time.Time) (domain.MaintenanceNoticeChange, error) {
	change, err := v.verify(id, in, now)
	if err != nil {
		return domain.MaintenanceNoticeChange{}, err
	}
	return change, nil
}

func (v *Verifier) verify(id string, in *pylonv1.SignedMaintenanceNotice, now time.Time) (c domain.MaintenanceNoticeChange, err error) {
	if v.fortID == "" {
		return c, ErrNoFortID
	}
	raw := in.GetPayload()
	if len(raw) == 0 || len(raw) > maxPayload {
		return c, invalid("payload must have 1 to %d bytes", maxPayload)
	}
	key, ok := v.keys[in.GetKeyId()]
	if !ok {
		return c, UntrustedError("key_id is not a trusted key")
	}
	if !ed25519.Verify(key.PublicKey, append([]byte(signaturePrefix), raw...), in.GetSignature()) {
		return c, UntrustedError("the signature is not valid")
	}

	var p pylonv1.MaintenanceNoticePayload
	if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(raw, &p); err != nil {
		return c, invalid("invalid payload: %v", err)
	}
	switch {
	case p.GetVersion() != payloadVersion:
		return c, invalid("version must be %d", payloadVersion)
	case p.GetKeyId() != in.GetKeyId():
		return c, UntrustedError("key_id of the payload is not the key that signed it")
	case p.GetIssuer() != key.Issuer:
		return c, UntrustedError("issuer is not the issuer of the key")
	case p.GetFortId() == everyFort && !key.AllowWildcard:
		return c, UntrustedError("the key may not sign notices for every fort")
	case p.GetFortId() != everyFort && p.GetFortId() != v.fortID:
		return c, UntrustedError("the notice is for another fort")
	case !ValidID(id):
		return c, invalid("the notice ID must be 1 to 128 letters, digits, '.', '_' or '-', and start with a letter or digit")
	case p.GetNoticeId() != id:
		return c, invalid("notice_id is not the ID in the path")
	case p.GetRevision() == 0:
		return c, invalid("revision must be greater than 0")
	}
	sum := sha256.Sum256(raw)
	c.PayloadSHA256 = hex.EncodeToString(sum[:])
	c.ID, c.Issuer, c.Revision = id, key.Issuer, p.GetRevision()

	switch p.GetAction() {
	case pylonv1.MaintenanceNoticeAction_MAINTENANCE_NOTICE_ACTION_PUBLISH:
		return c, readContent(&c.MaintenanceNotice, &p, now)
	case pylonv1.MaintenanceNoticeAction_MAINTENANCE_NOTICE_ACTION_REVOKE:
		// Whatever its expires_at: a revocation that comes late still counts.
		if p.GetKind() != 0 || p.GetSeverity() != 0 || p.GetTitle() != "" || p.GetBody() != "" || p.StartsAt != nil || p.EndsAt != nil {
			return c, invalid("a revocation must not have kind, severity, title, body, starts_at or ends_at")
		}
		c.Revoked = true
		return c, nil
	}
	return c, invalid("action must be MAINTENANCE_NOTICE_ACTION_PUBLISH or MAINTENANCE_NOTICE_ACTION_REVOKE")
}

// readContent checks what p publishes and copies it to n.
func readContent(n *domain.MaintenanceNotice, p *pylonv1.MaintenanceNoticePayload, now time.Time) error {
	// Decoding takes any number as an enum value.
	kind, known := pylonv1.MaintenanceNoticeKind_name[int32(p.GetKind())]
	if !known || p.GetKind() == pylonv1.MaintenanceNoticeKind_MAINTENANCE_NOTICE_KIND_UNSPECIFIED {
		return invalid("kind is missing or unknown")
	}
	severity, known := pylonv1.MaintenanceNoticeSeverity_name[int32(p.GetSeverity())]
	if !known || p.GetSeverity() == pylonv1.MaintenanceNoticeSeverity_MAINTENANCE_NOTICE_SEVERITY_UNSPECIFIED {
		return invalid("severity is missing or unknown")
	}
	if err := checkText("title", p.GetTitle(), maxTitle, false); err != nil {
		return err
	}
	if err := checkText("body", p.GetBody(), maxBody, true); err != nil {
		return err
	}
	if p.PublishedAt == nil || p.ExpiresAt == nil {
		return invalid("published_at and expires_at are required")
	}
	if !p.ExpiresAt.AsTime().After(now) {
		return invalid("expires_at must be in the future")
	}
	if p.StartsAt != nil && p.EndsAt != nil && p.EndsAt.AsTime().Before(p.StartsAt.AsTime()) {
		return invalid("ends_at must not be before starts_at")
	}
	n.Kind, n.Severity, n.Title, n.Body = kind, severity, p.GetTitle(), p.GetBody()
	n.StartsAt, n.EndsAt = optionalTime(p.StartsAt), optionalTime(p.EndsAt)
	n.PublishedAt, n.ExpiresAt = p.PublishedAt.AsTime(), p.ExpiresAt.AsTime()
	return nil
}

func optionalTime(t *timestamppb.Timestamp) time.Time {
	if t == nil {
		return time.Time{}
	}
	return t.AsTime()
}

func checkText(name, s string, limit int, lines bool) error {
	switch {
	case strings.TrimSpace(s) == "":
		return invalid("%s is required", name)
	case utf8.RuneCountInString(s) > limit:
		return invalid("%s must have at most %d characters", name, limit)
	}
	for _, r := range s {
		if hidden(r) && (r != '\n' || !lines) {
			return invalid("%s must be plain text, without the character %U", name, r)
		}
	}
	return nil
}

// hidden reports whether r is a control character, or one that people can't see
// but that can change how the text around it reads, such as a bidi override. This
// includes the joiner inside some emoji.
func hidden(r rune) bool {
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Other_Default_Ignorable_Code_Point)
}

func plainLine(s string) bool {
	return s != "" && strings.TrimSpace(s) == s && utf8.ValidString(s) && !strings.ContainsFunc(s, hidden)
}
