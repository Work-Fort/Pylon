// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"errors"
	"time"
)

// ErrTelemetryConsent is returned when a request doesn't express a valid
// consent to usage telemetry, or doesn't withdraw it properly.
var ErrTelemetryConsent = errors.New("invalid telemetry consent")

// Telemetry is the consent to usage telemetry and what was sent under it. The
// zero value is off.
type Telemetry struct {
	Consent TelemetryConsent
	// Sent is zero when nothing was sent since telemetry was turned on.
	Sent TelemetrySent
}

// Enabled reports whether an admin turned telemetry on.
func (t Telemetry) Enabled() bool { return t.Consent.InstallID != "" }

// TelemetryConsent is what an admin agreed to.
type TelemetryConsent struct {
	// InstallID is a random UUID made when telemetry was turned on.
	InstallID string
	// Version is that of the consent text. It fixes what may be sent.
	Version uint32
	At      time.Time
	// ReceiverURL is where the reports go. The consent is only for this address.
	// It is empty in what Pylon v0.54.0 stored.
	ReceiverURL string
}

// TelemetrySent is the last report that the receiver took.
type TelemetrySent struct {
	At time.Time
	// ISOWeek is the week of the report, such as 2026-W53.
	ISOWeek string
	// Report is the body, byte for byte.
	Report []byte
}

// TelemetryStore persists usage telemetry. While telemetry is off, it holds
// nothing about it.
type TelemetryStore interface {
	// GetTelemetry returns the zero value while telemetry is off.
	GetTelemetry(ctx context.Context) (Telemetry, error)
	// BindTelemetry makes receiverURL the configured receiver, where "" means
	// none, and returns its revision, or "" for none. The revision stays the same
	// for as long as the receiver does. If it was another one, or the consent is
	// for another one, BindTelemetry also does what DeleteTelemetry does, in the
	// same step. ended reports whether that ended a consent.
	BindTelemetry(ctx context.Context, receiverURL string) (revision string, ended bool, err error)
	// PutTelemetryConsent turns telemetry on or replaces the consent. It keeps
	// what was sent under the same install ID. In the same step it checks that
	// the receiver of c is the configured one and has this revision: if not, it
	// returns ErrDestinationChanged and changes nothing.
	PutTelemetryConsent(ctx context.Context, c TelemetryConsent, revision string) error
	// PutTelemetrySent replaces the last sent report. It changes nothing unless
	// telemetry is on with this install ID.
	PutTelemetrySent(ctx context.Context, installID string, s TelemetrySent) error
	// DeleteTelemetry turns telemetry off and forgets everything about it.
	DeleteTelemetry(ctx context.Context) error
}

// SmallCount is the range of a count of people or agents, as the number of its
// workfort.common.v1.SmallCountBucket. 0 is unknown, not a count of zero.
type SmallCount int32

// ActivityCount is the range of a count of work items or step changes, as the
// number of its workfort.common.v1.FlowActivityBucket. 0 is unknown, not a count
// of zero.
type ActivityCount int32

// UsageWindow is the time from Start up to, but without, End.
type UsageWindow struct{ Start, End time.Time }

// AgentUsage says how many agents are configured.
type AgentUsage interface {
	ConfiguredAgents(ctx context.Context) (SmallCount, error)
}

// ChatUsage says how many people and agents sent chat messages.
type ChatUsage interface {
	ChatSenders(ctx context.Context, w UsageWindow) (ChatSenders, error)
}

// ChatSenders are the senders of at least one message.
type ChatSenders struct{ People, Agents SmallCount }

// WorkUsage says how much happened to work items.
type WorkUsage interface {
	WorkActivity(ctx context.Context, w UsageWindow) (WorkActivity, error)
}

// WorkActivity is what happened to work items.
type WorkActivity struct{ ItemsCreated, ItemsWorkedOn, StepChanges ActivityCount }

// TelemetrySender delivers usage reports.
type TelemetrySender interface {
	// Send returns nil once the receiver took report, which it sends as it is.
	Send(ctx context.Context, report []byte) error
}
