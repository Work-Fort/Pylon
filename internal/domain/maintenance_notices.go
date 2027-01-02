// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"crypto/ed25519"
	"errors"
	"time"
)

// MaxMaintenanceNotices limits the published notices that are not expired yet,
// of all issuers together.
const MaxMaintenanceNotices = 10

var (
	// ErrNoticeRevision is returned for a maintenance notice whose revision is
	// older than the stored one, or the same with another payload.
	ErrNoticeRevision = errors.New("the notice already has this revision with other content, or a higher one")
	// ErrTooManyNotices is returned when MaxMaintenanceNotices are active.
	ErrTooManyNotices = errors.New("too many active maintenance notices: revoke one, or wait until one expires")
)

// MaintenanceNoticeKey is a public key that the fort trusts for signed
// maintenance notices.
type MaintenanceNoticeKey struct {
	KeyID string
	// Issuer is the stable name of who signs with it, the same for all keys of
	// one issuer.
	Issuer    string
	PublicKey ed25519.PublicKey
	// AllowWildcard accepts notices for every fort ("*") too.
	AllowWildcard bool
}

// MaintenanceNotice is a published notice: passive plain text. Issuer and ID
// identify it together.
type MaintenanceNotice struct {
	ID       string
	Issuer   string
	Revision uint64
	Kind     string // name of a pylon.v1 MaintenanceNoticeKind
	Severity string // name of a pylon.v1 MaintenanceNoticeSeverity
	Title    string
	Body     string
	// StartsAt and EndsAt are zero if they aren't known.
	StartsAt, EndsAt       time.Time
	PublishedAt, ExpiresAt time.Time
}

// MaintenanceNoticeChange is a verified revision of a notice. If Revoked is set,
// only ID, Issuer and Revision of the notice count.
type MaintenanceNoticeChange struct {
	MaintenanceNotice
	Revoked bool
	// PayloadSHA256 tells the signed payload from any other one, in hex.
	PayloadSHA256 string
}

// Supersedes checks c against the highest revision accepted so far and the hash
// of its payload. It reports false for the same payload again, which changes
// nothing, and returns ErrNoticeRevision for a replay or a conflict.
func (c MaintenanceNoticeChange) Supersedes(maxRevision uint64, payloadSHA256 string) (bool, error) {
	switch {
	case c.Revision > maxRevision:
		return true, nil
	case c.Revision == maxRevision && c.PayloadSHA256 == payloadSHA256:
		return false, nil
	}
	return false, ErrNoticeRevision
}

// MaintenanceNoticeStore persists maintenance notices and who dismissed them. For
// each issuer and ID it keeps the highest accepted revision for good, also after
// the notice was revoked or expired, so that an old signed notice can't come back.
type MaintenanceNoticeStore interface {
	// PutMaintenanceNotice stores a verified change, unless the stored revision
	// rules it out; see Supersedes. It returns ErrTooManyNotices for one active
	// notice too many. Dismissals of earlier revisions are forgotten.
	PutMaintenanceNotice(ctx context.Context, c MaintenanceNoticeChange, now time.Time) error
	// ListMaintenanceNotices returns the notices that are active at now and that
	// caller didn't dismiss, newest first. expired reports whether there is
	// something to prune.
	ListMaintenanceNotices(ctx context.Context, caller string, now time.Time) (notices []MaintenanceNotice, expired bool, err error)
	// DismissMaintenanceNotice hides the notice from caller until it has a higher
	// revision. It returns ErrNotFound unless the notice is active at now with
	// exactly this revision.
	DismissMaintenanceNotice(ctx context.Context, caller, issuer, id string, revision uint64, now time.Time) error
	// PruneMaintenanceNotices forgets the content and the dismissals of expired
	// notices, but never their highest revision.
	PruneMaintenanceNotices(ctx context.Context, now time.Time) error
}
