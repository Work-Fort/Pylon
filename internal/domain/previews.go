// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// PreviewTarget is what a Live Design preview shows: an endpoint of a VM, or an
// endpoint registered in Pylon. Viewers only ever name its Ref.
type PreviewTarget struct {
	Ref string
	// VMID and EndpointName are set for an endpoint of a Nexus VM.
	VMID, EndpointName string
	// EndpointID is set for an endpoint registered in Pylon.
	EndpointID string
	CreatedAt  time.Time
}

// PreviewSession is one viewer's preview of a target. Only the hashes of its
// ticket and cookie are ever stored.
type PreviewSession struct {
	ID  string
	Ref string // of the target
	// Issuer and Subject are the verified identity of the viewer.
	Issuer, Subject string
	// Host is the preview's own host and ParentOrigin the only origin that may
	// frame it. Both are empty for a preview that is only relayed.
	Host, ParentOrigin string
	TicketHash         string // empty once used
	TicketExpiresAt    time.Time
	CookieHash         string // empty until the ticket is used
	ExpiresAt          time.Time
}

// PreviewStore persists preview targets and sessions.
type PreviewStore interface {
	CreatePreviewTarget(ctx context.Context, t PreviewTarget) error
	// GetPreviewTarget returns ErrNotFound for an unknown ref.
	GetPreviewTarget(ctx context.Context, ref string) (PreviewTarget, error)
	// DeletePreviewTarget deletes the target with its sessions, whose IDs it
	// returns. It returns ErrNotFound for an unknown ref.
	DeletePreviewTarget(ctx context.Context, ref string) (sessions []string, err error)
	// CreatePreviewSession stores s and drops the sessions that have expired at
	// now. It returns ErrNotFound when the target is gone.
	CreatePreviewSession(ctx context.Context, s PreviewSession, now time.Time) error
	// GetPreviewSession returns a session and its target, or ErrNotFound when it
	// is unknown or expired, or its target is gone.
	GetPreviewSession(ctx context.Context, id string, now time.Time) (PreviewSession, PreviewTarget, error)
	// RedeemPreviewTicket uses up the ticket of the session with this ID on host
	// and gives the session a cookie. Of several simultaneous calls exactly one
	// succeeds. The others, and those with a ticket that is expired or of another
	// session, get ErrNotFound and change nothing.
	RedeemPreviewTicket(ctx context.Context, id, host, ticketHash, cookieHash string, now time.Time) error
	// DeletePreviewSession returns ErrNotFound for an unknown ID.
	DeletePreviewSession(ctx context.Context, id string) error
}

// PreviewAccess decides who may see a preview target.
type PreviewAccess interface {
	// MaySeePreview reports whether the person with this verified issuer and
	// subject may see the target now. Any error means no.
	MaySeePreview(ctx context.Context, ref, issuer, subject string) (bool, error)
}

// VMEndpoints reaches the named endpoints of VMs.
type VMEndpoints interface {
	// VMEndpoint returns the URL below which the endpoint is, and the transport
	// that signs Pylon in there. It returns ErrNotFound when it doesn't know
	// where the VM runs.
	VMEndpoint(vmID, endpointName string) (*url.URL, http.RoundTripper, error)
}
