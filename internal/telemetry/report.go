// SPDX-License-Identifier: Apache-2.0
package telemetry

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/charmbracelet/log"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Pylon/internal/domain"
)

const (
	schemaVersion = 1
	// readTimeout limits each question to another service.
	readTimeout = 5 * time.Second
)

// canonicalServices are the services that a version 1 report may name, by the
// name they advertise. Every other service is left out. A new value of the enum
// needs a new consent, so this list doesn't follow it by itself.
var canonicalServices = map[string]pylonv1.CanonicalService{
	"adjutant":     pylonv1.CanonicalService_CANONICAL_SERVICE_ADJUTANT,
	"supply-depot": pylonv1.CanonicalService_CANONICAL_SERVICE_SUPPLY_DEPOT,
	"armory":       pylonv1.CanonicalService_CANONICAL_SERVICE_ARMORY,
	"combine":      pylonv1.CanonicalService_CANONICAL_SERVICE_COMBINE,
	"factory":      pylonv1.CanonicalService_CANONICAL_SERVICE_FACTORY,
	"flow":         pylonv1.CanonicalService_CANONICAL_SERVICE_FLOW,
	"hive":         pylonv1.CanonicalService_CANONICAL_SERVICE_HIVE,
	"nexus":        pylonv1.CanonicalService_CANONICAL_SERVICE_NEXUS,
	"sharkfin":     pylonv1.CanonicalService_CANONICAL_SERVICE_SHARKFIN,
}

// report puts together the version 1 report for c at end, asking the other
// services. A later version of the consent may add fields, but only for those
// who agreed to it.
func (t *Telemetry) report(ctx context.Context, c domain.TelemetryConsent, end time.Time) *pylonv1.TelemetryReport {
	r := &pylonv1.TelemetryReport{
		SchemaVersion:     schemaVersion,
		ConsentVersion:    c.Version,
		InstallId:         c.InstallID,
		IsoWeek:           isoWeek(end),
		PylonVersion:      t.cfg.Version,
		ConnectedServices: connected(t.cfg.Services()),
	}
	if t.cfg.BundleVersion != "" {
		r.BundleVersion = proto.String(t.cfg.BundleVersion)
	}

	// Each question sets fields of its own, so they can run side by side. An
	// error leaves them unset, which means unknown.
	var questions sync.WaitGroup
	ask := func(service string, question func(context.Context) error) {
		questions.Go(func() {
			ctx, cancel := context.WithTimeout(ctx, readTimeout)
			defer cancel()
			if err := question(ctx); err != nil && ctx.Err() != context.Canceled {
				log.Warn("usage telemetry: left out what a service didn't tell", "service", service, "err", err)
			}
		})
	}
	if t.cfg.Agents != nil {
		ask("hive", func(ctx context.Context) error {
			n, err := t.cfg.Agents.ConfiguredAgents(ctx)
			if err == nil {
				r.ConfiguredAgents = smallCount(n)
			}
			return err
		})
	}
	w := domain.UsageWindow{Start: end.Add(-week), End: end}
	if c.At.After(w.Start) {
		w.Start = c.At
	}
	// It is empty right after the consent.
	if t.cfg.Chat != nil && w.Start.Before(w.End) {
		ask("sharkfin", func(ctx context.Context) error {
			s, err := t.cfg.Chat.ChatSenders(ctx, w)
			if err == nil {
				r.ChatPeopleSending, r.ChatAgentsSending = smallCount(s.People), smallCount(s.Agents)
			}
			return err
		})
	}
	if t.cfg.Work != nil && w.Start.Before(w.End) {
		ask("flow", func(ctx context.Context) error {
			a, err := t.cfg.Work.WorkActivity(ctx, w)
			if err == nil {
				r.FlowItemsCreated, r.FlowItemsWorkedOn, r.FlowStepChanges =
					activityCount(a.ItemsCreated), activityCount(a.ItemsWorkedOn), activityCount(a.StepChanges)
			}
			return err
		})
	}
	questions.Wait()
	return r
}

// connected returns the fort-wide WorkFort services that are connected.
func connected(services []domain.ServiceEntry) []pylonv1.CanonicalService {
	var out []pylonv1.CanonicalService
	for _, s := range services {
		if id, ok := canonicalServices[s.Name]; ok && s.Connected && s.ProjectID == "" {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// smallCount returns nil, which leaves the field out, for an unknown range.
func smallCount(n domain.SmallCount) *commonv1.SmallCountBucket {
	if _, ok := commonv1.SmallCountBucket_name[int32(n)]; !ok || n == 0 {
		return nil
	}
	return commonv1.SmallCountBucket(n).Enum()
}

// activityCount is smallCount for work items.
func activityCount(n domain.ActivityCount) *commonv1.FlowActivityBucket {
	if _, ok := commonv1.FlowActivityBucket_name[int32(n)]; !ok || n == 0 {
		return nil
	}
	return commonv1.FlowActivityBucket(n).Enum()
}

// isoWeek returns the ISO 8601 week of at in UTC, such as 2026-W53.
func isoWeek(at time.Time) string {
	year, w := at.UTC().ISOWeek()
	return fmt.Sprintf("%04d-W%02d", year, w)
}

// example is what the settings show while telemetry is off. Nothing in it is
// about this fort.
func example() *pylonv1.TelemetryReport {
	return &pylonv1.TelemetryReport{
		SchemaVersion:  schemaVersion,
		ConsentVersion: 1,
		IsoWeek:        "2000-W01",
		PylonVersion:   "v0.0.0-example",
		BundleVersion:  proto.String("v0.0.0-example"),
		ConnectedServices: []pylonv1.CanonicalService{
			pylonv1.CanonicalService_CANONICAL_SERVICE_FLOW,
			pylonv1.CanonicalService_CANONICAL_SERVICE_HIVE,
			pylonv1.CanonicalService_CANONICAL_SERVICE_SHARKFIN,
		},
		ConfiguredAgents:  commonv1.SmallCountBucket_SMALL_COUNT_BUCKET_SIX_TO_TWENTY.Enum(),
		ChatPeopleSending: commonv1.SmallCountBucket_SMALL_COUNT_BUCKET_ONE_TO_FIVE.Enum(),
		ChatAgentsSending: commonv1.SmallCountBucket_SMALL_COUNT_BUCKET_SIX_TO_TWENTY.Enum(),
		FlowItemsCreated:  commonv1.FlowActivityBucket_FLOW_ACTIVITY_BUCKET_SIX_TO_TWENTY.Enum(),
		FlowItemsWorkedOn: commonv1.FlowActivityBucket_FLOW_ACTIVITY_BUCKET_TWENTY_ONE_TO_HUNDRED.Enum(),
		FlowStepChanges:   commonv1.FlowActivityBucket_FLOW_ACTIVITY_BUCKET_ONE_HUNDRED_ONE_PLUS.Enum(),
	}
}
