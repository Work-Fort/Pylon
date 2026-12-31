// SPDX-License-Identifier: Apache-2.0

// Package telemetry reports once a week how much the fort is used, but only
// after an admin agreed to it. While that isn't so, it has no goroutine, timer,
// connection or install ID, and asks no other service.
package telemetry

import (
	"context"
	"fmt"
	"sync"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/charmbracelet/log"
	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const (
	// newestConsent is the newest version of the consent text. A report never
	// has more than the version that was agreed to allows.
	newestConsent = 1

	week = 7 * 24 * time.Hour
	// A report that couldn't be sent is tried again after firstRetry, and then
	// after twice as long each time, up to maxRetry.
	firstRetry = time.Minute
	maxRetry   = 6 * time.Hour
	// maxWait limits how long a changed clock goes unnoticed.
	maxWait = time.Hour
)

// Config is what telemetry works with.
type Config struct {
	Store domain.TelemetryStore
	// Services lists what Pylon advertises.
	Services func() []domain.ServiceEntry
	// Agents, Chat and Work are optional: without one, its fields are left out.
	Agents domain.AgentUsage
	Chat   domain.ChatUsage
	Work   domain.WorkUsage
	// Sender delivers the reports to ReceiverURL. Without that URL, Start ends
	// any consent and none can be given. The two must be set together.
	Sender      domain.TelemetrySender
	ReceiverURL string
	// Version is Pylon's own. One that isn't a release version becomes "dev".
	Version string
	// BundleVersion is that of the official release bundle that Pylon is part
	// of, or empty. It must be a valid release version.
	BundleVersion string
}

// Telemetry is the consent to usage telemetry, and the reports under it.
type Telemetry struct {
	cfg       Config
	available uint32
	dest      domain.Destination // of cfg.ReceiverURL; set by Start

	mu     sync.Mutex // serialises changes, and guards the fields below
	base   context.Context
	cancel context.CancelFunc // ends all work for good
	active *activity          // nil: nothing is collected or sent
}

// activity is all work under one consent.
type activity struct {
	ctx    context.Context
	cancel context.CancelFunc
	work   sync.WaitGroup // Add only with Telemetry.mu held
}

// New returns the telemetry. It does nothing until Start.
func New(cfg Config) *Telemetry {
	if !domain.ValidReleaseVersion(cfg.Version) {
		cfg.Version = "dev"
	}
	return &Telemetry{cfg: cfg, available: newestConsent}
}

// Start begins reporting if telemetry is on, until ctx ends or Close. A consent
// for another receiver than the configured one is deleted first, with all that
// was stored under it, so that an admin has to agree again. Start must return
// before any other method is called.
func (t *Telemetry) Start(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cfg.ReceiverURL != "" {
		origin, err := domain.ParseHTTPSOrigin(t.cfg.ReceiverURL)
		if err != nil {
			return fmt.Errorf("telemetry receiver: %w", err)
		}
		t.dest.Origin = origin
	}
	revision, ended, err := t.cfg.Store.BindTelemetry(ctx, t.cfg.ReceiverURL)
	if err != nil {
		return err
	}
	if ended {
		log.Warn("turned usage telemetry off, because --telemetry-url isn't the address that an admin agreed to")
	}
	t.dest.Revision = revision
	cur, err := t.cfg.Store.GetTelemetry(ctx)
	if err != nil {
		return err
	}
	t.base, t.cancel = context.WithCancel(ctx)
	t.begin(cur.Consent)
	return nil
}

// Close ends all work and waits for it.
func (t *Telemetry) Close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cancel != nil {
		t.cancel()
	}
	t.halt()
}

// begin starts the work under c, if that is a consent. The caller holds mu.
func (t *Telemetry) begin(c domain.TelemetryConsent) {
	if c.InstallID == "" || t.base == nil || t.base.Err() != nil {
		return
	}
	if c.Version > t.available {
		log.Warn("usage telemetry is paused: an admin agreed to a version that this Pylon doesn't know", "consent_version", c.Version)
		return
	}
	a := &activity{}
	a.ctx, a.cancel = context.WithCancel(t.base)
	t.active = a
	a.work.Go(func() { t.loop(a.ctx) })
}

// halt cancels the work under the current consent, with any report that waits
// for another try, and returns after it ended. The caller holds mu.
func (t *Telemetry) halt() {
	if t.active != nil {
		t.active.cancel()
		t.active.work.Wait()
		t.active = nil
	}
}

// Patch applies a change of the settings, where nil means absent, and returns
// the settings after it. With a revision, it turns telemetry on only if that is
// the current one; nil means whichever receiver is configured. An error that is
// domain.ErrTelemetryConsent, domain.ErrDestinationRevision or
// domain.ErrDestinationChanged changed nothing.
func (t *Telemetry) Patch(ctx context.Context, enabled *bool, version *uint32, revision *string) (*pylonv1.TelemetrySettings, error) {
	// A caller that goes away must not leave the work out of step with the store.
	if err := t.change(context.WithoutCancel(ctx), enabled, version, revision); err != nil {
		return nil, err
	}
	return t.Get(ctx)
}

func (t *Telemetry) change(ctx context.Context, enabled *bool, version *uint32, revision *string) error {
	on := enabled != nil && *enabled
	switch {
	case !on && version != nil:
		return fmt.Errorf("%w: consent_version is only for enabled true", domain.ErrTelemetryConsent)
	case on && (version == nil || *version == 0):
		return fmt.Errorf("%w: enabled true needs the consent_version that the admin agreed to", domain.ErrTelemetryConsent)
	}
	if err := domain.CheckExpectedRevision(on, revision); err != nil {
		return err
	}
	if enabled == nil {
		return nil
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	cur, err := t.cfg.Store.GetTelemetry(ctx)
	if err != nil {
		return err
	}
	if on {
		stored := cur.Enabled() && *version == cur.Consent.Version
		switch {
		case t.cfg.ReceiverURL == "":
			return fmt.Errorf("%w: there is no receiver to agree to", domain.ErrTelemetryConsent)
		case !stored && (*version != t.available || *version < cur.Consent.Version):
			return fmt.Errorf("%w: consent_version %d can't be agreed to; the available one is %d", domain.ErrTelemetryConsent, *version, t.available)
		case revision != nil && *revision != t.dest.Revision: // last, as an invalid request is never a conflict
			return domain.ErrDestinationChanged
		}
	}
	var apply func() error
	next := domain.TelemetryConsent{}
	switch {
	case !on:
		if !cur.Enabled() {
			return nil
		}
		apply = func() error { return t.cfg.Store.DeleteTelemetry(ctx) }
	case cur.Enabled() && *version == cur.Consent.Version && cur.Consent.ReceiverURL == t.cfg.ReceiverURL:
		return nil
	default:
		next = domain.TelemetryConsent{InstallID: cur.Consent.InstallID, Version: *version, At: time.Now().UTC(), ReceiverURL: t.cfg.ReceiverURL}
		if next.InstallID == "" {
			id, err := uuid.NewRandom()
			if err != nil {
				return fmt.Errorf("make an install ID: %w", err)
			}
			next.InstallID = id.String()
		}
		apply = func() error { return t.cfg.Store.PutTelemetryConsent(ctx, next, t.dest.Revision) }
	}
	// First, so that nothing of the old consent goes out after the change.
	t.halt()
	if err := apply(); err != nil {
		t.begin(cur.Consent)
		return err
	}
	t.begin(next)
	return nil
}

// Get returns the settings. While telemetry is on, it puts together the report
// as it would be sent now, so it asks the other services.
func (t *Telemetry) Get(ctx context.Context) (*pylonv1.TelemetrySettings, error) {
	for {
		cur, a, err := t.join(ctx)
		if err != nil {
			return nil, err
		}
		out, err := t.settings(cur)
		if err != nil || a == nil {
			if a != nil {
				a.work.Done()
			}
			return out, err
		}
		collect, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(a.ctx, cancel)
		out.Preview = t.report(collect, cur.Consent, time.Now().UTC())
		stop()
		cancel()
		a.work.Done()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if a.ctx.Err() == nil {
			return out, nil
		}
		// The consent changed meanwhile, or Pylon stops.
		if err := t.base.Err(); err != nil {
			return nil, err
		}
	}
}

// join returns what is stored, and the work under that consent, if there is
// any. The caller must call Done on its work.
func (t *Telemetry) join(ctx context.Context) (domain.Telemetry, *activity, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	cur, err := t.cfg.Store.GetTelemetry(ctx)
	if err != nil {
		return domain.Telemetry{}, nil, err
	}
	if t.active != nil {
		t.active.work.Add(1)
	}
	return cur, t.active, nil
}

// settings returns the settings without the preview of a report that would be
// sent.
func (t *Telemetry) settings(cur domain.Telemetry) (*pylonv1.TelemetrySettings, error) {
	out := &pylonv1.TelemetrySettings{
		AvailableConsentVersion: t.available,
		DestinationOrigin:       t.dest.Origin,
		DestinationRevision:     t.dest.Revision,
	}
	if !cur.Enabled() {
		out.Preview, out.PreviewIsExample = example(), true
		return out, nil
	}
	out.Enabled = true
	out.ConsentVersion = cur.Consent.Version
	out.ConsentedAt = timestamppb.New(cur.Consent.At)
	if !cur.Sent.At.IsZero() {
		out.LastSentAt = timestamppb.New(cur.Sent.At)
		out.LastSentReport = &pylonv1.TelemetryReport{}
		if err := wire.Unmarshal(cur.Sent.Report, out.LastSentReport); err != nil {
			return nil, fmt.Errorf("stored telemetry report: %w", err)
		}
	}
	return out, nil
}

// pending is a report on its way.
type pending struct {
	domain.TelemetrySent // At is zero until the receiver took it
}

// loop sends the weekly reports under one consent.
func (t *Telemetry) loop(ctx context.Context) {
	var p *pending
	retry := firstRetry
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if ctx.Err() != nil {
			return // select picks either when both are ready
		}
		wait, err := t.dispatch(ctx, &p)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			log.Warn("send usage telemetry failed", "err", err, "retry_in", retry)
			timer.Reset(retry)
			retry = min(2*retry, maxRetry)
		default:
			retry = firstRetry
			timer.Reset(min(wait, maxWait))
		}
	}
}

// dispatch sends a report if one is due, and returns how long to wait for the
// next one. After an error, p is the report to try again.
func (t *Telemetry) dispatch(ctx context.Context, p **pending) (time.Duration, error) {
	cur, err := t.cfg.Store.GetTelemetry(ctx)
	if err != nil {
		return 0, err
	}
	if !cur.Enabled() || cur.Consent.ReceiverURL != t.cfg.ReceiverURL {
		// Only something else than Patch can cause this, such as another Pylon
		// with the same database.
		*p = nil
		return maxWait, nil
	}
	if *p == nil || (*p).At.IsZero() {
		now := time.Now().UTC()
		if at := nextReport(cur, now); at.After(now) {
			*p = nil
			return at.Sub(now), nil
		}
		// A try in the same week sends the same report again, which the receiver
		// can tell. A report of a past week is out of date.
		if *p == nil || (*p).ISOWeek != isoWeek(now) {
			r := t.report(ctx, cur.Consent, now)
			body, err := wire.Marshal(r)
			if err != nil {
				return 0, err
			}
			*p = &pending{domain.TelemetrySent{ISOWeek: r.IsoWeek, Report: body}}
		}
		// Collecting took a while.
		again, err := t.cfg.Store.GetTelemetry(ctx)
		if err != nil {
			return 0, err
		}
		if again.Consent != cur.Consent {
			*p = nil
			return 0, nil
		}
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if err := t.cfg.Sender.Send(ctx, (*p).Report); err != nil {
			return 0, err
		}
		(*p).At = time.Now().UTC()
	}
	// It was sent, so a change of the consent must not keep that from being
	// stored. If storing fails, only that is tried again.
	if err := t.cfg.Store.PutTelemetrySent(context.WithoutCancel(ctx), cur.Consent.InstallID, (*p).TelemetrySent); err != nil {
		return 0, fmt.Errorf("store the sent report: %w", err)
	}
	*p = nil
	return 0, nil
}

// nextReport returns when a report is due, which is in the past if one was
// missed. The first is a week after the consent, so that its window is full and
// the admin can look at the preview before. They stay a week apart, even if one
// was late, and there is never a second one in an ISO week.
func nextReport(cur domain.Telemetry, now time.Time) time.Time {
	weeks := max(now.Sub(cur.Consent.At)/week, 0)
	latest := cur.Consent.At.Add(weeks * week)
	if weeks > 0 && latest.After(cur.Sent.At) && isoWeek(now) != cur.Sent.ISOWeek {
		return latest
	}
	return latest.Add(week)
}
