// SPDX-License-Identifier: Apache-2.0
package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
)

var uuid4 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// receiverURL is where fakeFort takes reports.
const receiverURL = "https://telemetry.example.com/v1/reports"

// memStore keeps telemetry in memory, because SQLite can't run in a bubble.
type memStore struct {
	mu                sync.Mutex
	cur               domain.Telemetry
	putErr, deleteErr error
	sentErr           error
}

func (s *memStore) GetTelemetry(context.Context) (domain.Telemetry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur, nil
}

func (s *memStore) PutTelemetryConsent(_ context.Context, c domain.TelemetryConsent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.putErr == nil {
		s.cur.Consent = c
	}
	return s.putErr
}

func (s *memStore) PutTelemetrySent(ctx context.Context, id string, sent domain.TelemetrySent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sentErr == nil && s.cur.Consent.InstallID == id {
		s.cur.Sent = sent
	}
	return errors.Join(s.sentErr, ctx.Err())
}

func (s *memStore) DeleteTelemetry(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deleteErr == nil {
		s.cur = domain.Telemetry{}
	}
	return s.deleteErr
}

func (s *memStore) stored() domain.Telemetry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur
}

func (s *memStore) set(change func(*memStore)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change(s)
}

// fakeFort is every service that telemetry talks to. Its hooks may be nil.
type fakeFort struct {
	mu       sync.Mutex
	asked    int
	windows  []domain.UsageWindow
	tries    []string // every body that was sent, also in vain
	agents   domain.SmallCount
	chat     domain.ChatSenders
	work     domain.WorkActivity
	askErr   error
	onAsk    func(context.Context)
	onSend   func(context.Context) error
	services []domain.ServiceEntry
}

func (f *fakeFort) set(change func(*fakeFort)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(f)
}

func (f *fakeFort) ask(ctx context.Context, w *domain.UsageWindow) error {
	f.mu.Lock()
	f.asked++
	if w != nil {
		f.windows = append(f.windows, *w)
	}
	hook := f.onAsk
	f.mu.Unlock()
	if hook != nil {
		hook(ctx)
	}
	return f.askErr
}

func (f *fakeFort) ConfiguredAgents(ctx context.Context) (domain.SmallCount, error) {
	err := f.ask(ctx, nil)
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.agents, err
}

func (f *fakeFort) ChatSenders(ctx context.Context, w domain.UsageWindow) (domain.ChatSenders, error) {
	return f.chat, f.ask(ctx, &w)
}

func (f *fakeFort) WorkActivity(ctx context.Context, w domain.UsageWindow) (domain.WorkActivity, error) {
	return f.work, f.ask(ctx, &w)
}

func (f *fakeFort) Send(ctx context.Context, report []byte) error {
	f.mu.Lock()
	f.tries = append(f.tries, string(report))
	hook := f.onSend
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx)
	}
	return nil
}

func (f *fakeFort) sent() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.tries)
}

func (f *fakeFort) questions() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.asked
}

func newFort() *fakeFort {
	return &fakeFort{agents: 3, chat: domain.ChatSenders{People: 1, Agents: 2}, work: domain.WorkActivity{ItemsCreated: 1, ItemsWorkedOn: 4, StepChanges: 5}}
}

func start(t *testing.T, store domain.TelemetryStore, f *fakeFort) *Telemetry {
	t.Helper()
	return startFor(t, store, f, receiverURL)
}

// startFor starts with the receiver at url, or without one if that is empty.
func startFor(t *testing.T, store domain.TelemetryStore, f *fakeFort, url string) *Telemetry {
	t.Helper()
	cfg := Config{Store: store, Agents: f, Chat: f, Work: f, Version: "v1.2.3",
		Services: func() []domain.ServiceEntry { return f.services }}
	if url != "" {
		cfg.Sender, cfg.ReceiverURL = f, url
	}
	tel := New(cfg)
	if err := tel.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	return tel
}

func patch(t *testing.T, tel *Telemetry, enabled bool, version ...uint32) *pylonv1.TelemetrySettings {
	t.Helper()
	var v *uint32
	if len(version) > 0 {
		v = &version[0]
	}
	s, err := tel.Patch(t.Context(), &enabled, v)
	if err != nil || s.GetEnabled() != enabled {
		t.Fatalf("enabled %v: %v, %v", enabled, s, err)
	}
	return s
}

func get(t *testing.T, tel *Telemetry) *pylonv1.TelemetrySettings {
	t.Helper()
	s, err := tel.Get(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func encode(t *testing.T, r *pylonv1.TelemetryReport) string {
	t.Helper()
	raw, err := wire.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// The cases are from Proto's contract-tests/telemetry_consent.json.
func TestConsentContract(t *testing.T) {
	raw, err := os.ReadFile("testdata/telemetry_consent.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Requests []struct {
			ID     string `json:"id"`
			Before struct {
				Enabled   bool   `json:"enabled"`
				Version   uint32 `json:"consent_version"`
				Available uint32 `json:"available_consent_version"`
			} `json:"before"`
			Body    json.RawMessage `json:"body"`
			Outcome string          `json:"outcome"`
			Version uint32          `json:"consent_version"`
		} `json:"requests"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Requests) == 0 {
		t.Fatalf("%d cases, %v", len(doc.Requests), err)
	}
	for _, tc := range doc.Requests {
		t.Run(tc.ID, func(t *testing.T) {
			store := &memStore{}
			if tc.Before.Enabled {
				at := time.Now().UTC().Add(-time.Hour)
				store.cur = domain.Telemetry{
					Consent: domain.TelemetryConsent{InstallID: "11111111-1111-4111-8111-111111111111", Version: tc.Before.Version, At: at, ReceiverURL: receiverURL},
					Sent:    domain.TelemetrySent{At: at, ISOWeek: isoWeek(at), Report: []byte(`{}`)},
				}
			}
			before := store.cur
			tel := New(Config{Store: store, Services: func() []domain.ServiceEntry { return nil }, Version: "v1.2.3", Sender: newFort(), ReceiverURL: receiverURL})
			tel.available = tc.Before.Available
			if err := tel.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			defer tel.Close()
			var in pylonv1.PatchTelemetrySettingsRequest
			if err := wire.Unmarshal(tc.Body, &in); err != nil {
				t.Fatal(err)
			}
			_, err := tel.Patch(t.Context(), in.Enabled, in.ConsentVersion)
			if refused := errors.Is(err, domain.ErrTelemetryConsent); refused != (tc.Outcome == "refused") || (err != nil && !refused) {
				t.Fatalf("got error %v, want outcome %s", err, tc.Outcome)
			}
			after := store.cur
			if after.Consent.Version != tc.Version {
				t.Errorf("stored version %d, want %d", after.Consent.Version, tc.Version)
			}
			same := after.Consent == before.Consent && after.Sent.At.Equal(before.Sent.At)
			switch tc.Outcome {
			case "refused", "unchanged":
				if !same {
					t.Errorf("changed %+v to %+v", before, after)
				}
			case "on":
				if !uuid4.MatchString(after.Consent.InstallID) || time.Since(after.Consent.At) > time.Minute {
					t.Errorf("stored %+v", after)
				}
			case "renewed":
				if after.Consent.InstallID != before.Consent.InstallID || !after.Consent.At.After(before.Consent.At) || !after.Sent.At.Equal(before.Sent.At) {
					t.Errorf("changed %+v to %+v", before, after)
				}
			case "off":
				if after.Enabled() || !after.Sent.At.IsZero() || after.Sent.Report != nil {
					t.Errorf("left %+v", after)
				}
			default:
				t.Fatalf("unknown outcome %q", tc.Outcome)
			}
		})
	}
}

func TestOffDoesNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, store := newFort(), &memStore{}
		tel := start(t, store, f)
		s := get(t, tel)
		patch(t, tel, false)
		time.Sleep(60 * 24 * time.Hour)
		if f.questions() != 0 || len(f.sent()) != 0 || store.stored().Consent.InstallID != "" {
			t.Errorf("while off: %d questions, sent %v, stored %+v", f.questions(), f.sent(), store.stored())
		}
		if s.Enabled || s.ConsentVersion != 0 || s.ConsentedAt != nil || s.LastSentAt != nil || s.LastSentReport != nil ||
			!s.PreviewIsExample || s.AvailableConsentVersion != 1 || s.Preview.InstallId != "" || s.Preview.PylonVersion == "v1.2.3" {
			t.Errorf("settings while off: %v", s)
		}
		// The bubble fails if a goroutine is left, so off really runs nothing.
	})
}

func TestWeeklyReports(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, store := newFort(), &memStore{}
		tel := start(t, store, f)
		defer tel.Close()
		consented := time.Now().UTC()
		id := patch(t, tel, true, 1).Preview.InstallId
		if !uuid4.MatchString(id) {
			t.Fatalf("install ID %q", id)
		}
		time.Sleep(3 * 24 * time.Hour)
		if patch(t, tel, true, 1); !store.stored().Consent.At.Equal(consented) || store.stored().Consent.InstallID != id {
			t.Errorf("agreeing again changed the consent: %+v", store.stored().Consent)
		}
		f.mu.Lock()
		if w := f.windows[len(f.windows)-1]; !w.Start.Equal(consented) || !w.End.Equal(time.Now()) {
			t.Errorf("window %v before a week has passed", w)
		}
		f.mu.Unlock()
		time.Sleep(week - 3*24*time.Hour - time.Second)
		if n := len(f.sent()); n != 0 {
			t.Fatalf("%d reports in the first week", n)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		// The clock of the bubble stands still, so this is the same moment.
		s, sent := get(t, tel), f.sent()
		if len(sent) != 1 {
			t.Fatalf("sent %v", sent)
		}
		if preview, last := encode(t, s.Preview), encode(t, s.LastSentReport); preview != sent[0] || last != sent[0] {
			t.Errorf("sent %s\npreview %s\nlast sent %s", sent[0], preview, last)
		}
		if string(store.stored().Sent.Report) != sent[0] || !s.LastSentAt.AsTime().Equal(consented.Add(week)) {
			t.Errorf("stored %+v", store.stored().Sent)
		}
		f.mu.Lock()
		first := f.windows[0]
		for _, w := range f.windows[len(f.windows)-2:] {
			if !w.Start.Equal(consented) || !w.End.Equal(consented.Add(week)) {
				t.Errorf("window %v after a week, the first was %v", w, first)
			}
		}
		f.mu.Unlock()
		time.Sleep(3 * week)
		synctest.Wait()
		weeks := map[string]bool{}
		for _, body := range f.sent() {
			var r pylonv1.TelemetryReport
			if err := wire.Unmarshal([]byte(body), &r); err != nil || r.InstallId != id {
				t.Fatalf("%s: %v", body, err)
			}
			weeks[r.IsoWeek] = true
		}
		if len(f.sent()) != 4 || len(weeks) != 4 {
			t.Errorf("sent %d reports for %d weeks, want 4", len(f.sent()), len(weeks))
		}
	})
}

// Without a receiver, there is nothing to agree to.
func TestNoReceiver(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, store := newFort(), &memStore{}
		tel := startFor(t, store, f, "")
		on, version := true, uint32(1)
		if _, err := tel.Patch(t.Context(), &on, &version); !errors.Is(err, domain.ErrTelemetryConsent) {
			t.Errorf("agreed without a receiver: %v", err)
		}
		time.Sleep(4 * week)
		if f.questions() != 0 || len(f.sent()) != 0 || store.stored().Enabled() {
			t.Errorf("%d questions, sent %v, stored %+v", f.questions(), f.sent(), store.stored())
		}
	})
}

// A consent is only for the receiver it was given for.
func TestAnotherReceiverNeedsANewConsent(t *testing.T) {
	const other = "https://other.example.com/v1/reports"
	for name, tc := range map[string]struct {
		stored string   // the receiver of the stored consent
		starts []string // the receivers of the starts after that
	}{
		"stored by v0.54.0":       {"", []string{receiverURL}},
		"stored by v0.54.0, none": {"", []string{""}},
		"removed":                 {receiverURL, []string{""}},
		"removed and restored":    {receiverURL, []string{"", receiverURL}},
		"changed":                 {receiverURL, []string{other}},
		"changed and back":        {receiverURL, []string{other, receiverURL}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				at := time.Now().UTC().Add(-2 * week) // so a report is overdue
				f, store := newFort(), &memStore{cur: domain.Telemetry{
					Consent: domain.TelemetryConsent{InstallID: "x", Version: 1, At: at, ReceiverURL: tc.stored},
					Sent:    domain.TelemetrySent{At: at.Add(week), ISOWeek: isoWeek(at.Add(week)), Report: []byte(`{}`)},
				}}
				var tel *Telemetry
				for _, url := range tc.starts {
					tel = startFor(t, store, f, url)
					if cur := store.stored(); cur.Enabled() || cur.Sent.Report != nil {
						t.Errorf("after a start with %q: %+v", url, cur)
					}
					time.Sleep(4 * week)
					if s := get(t, tel); s.Enabled || !s.PreviewIsExample {
						t.Errorf("settings with %q: %v", url, s)
					}
					tel.Close()
				}
				if f.questions() != 0 || len(f.sent()) != 0 {
					t.Fatalf("without a consent: %d questions, sent %v", f.questions(), f.sent())
				}
				last := tc.starts[len(tc.starts)-1]
				if last == "" {
					return
				}
				tel = startFor(t, store, f, last)
				defer tel.Close()
				if id := patch(t, tel, true, 1).Preview.InstallId; id == "x" || store.stored().Consent.ReceiverURL != last {
					t.Errorf("agreed again: %+v", store.stored())
				}
				time.Sleep(week)
				synctest.Wait()
				if len(f.sent()) != 1 {
					t.Errorf("sent %v after a new consent", f.sent())
				}
			})
		})
	}
}

// Pylon must not run on a consent that it couldn't delete.
func TestConsentThatCannotBeDeleted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, store := newFort(), &memStore{deleteErr: errors.New("disk full")}
		store.cur.Consent = domain.TelemetryConsent{InstallID: "x", Version: 1, At: time.Now().Add(-2 * week)}
		tel := New(Config{Store: store, Sender: f, ReceiverURL: receiverURL, Services: func() []domain.ServiceEntry { return nil }})
		if err := tel.Start(t.Context()); !errors.Is(err, store.deleteErr) {
			t.Errorf("error = %v", err)
		}
		time.Sleep(4 * week)
		if len(f.sent()) != 0 {
			t.Errorf("sent %v", f.sent())
		}
	})
}

// A receiver that is down is no other receiver, also across a restart.
func TestOutageKeepsTheConsent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, store := newFort(), &memStore{}
		f.onSend = func(context.Context) error { return errors.New("down") }
		tel := start(t, store, f)
		patch(t, tel, true, 1)
		want := store.stored().Consent
		time.Sleep(week + time.Hour)
		tel.Close()
		tel = start(t, store, f)
		defer tel.Close()
		time.Sleep(time.Hour)
		if got := store.stored().Consent; got != want {
			t.Fatalf("consent %+v, want %+v", got, want)
		}
		f.set(func(f *fakeFort) { f.onSend = nil })
		time.Sleep(maxRetry)
		synctest.Wait()
		if cur := store.stored(); cur.Consent != want || cur.Sent.Report == nil {
			t.Errorf("after the outage: %+v", cur)
		}
	})
}

func TestRetryIsTheSameReport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, store := newFort(), &memStore{}
		var times []time.Time
		f.onSend = func(context.Context) error {
			times = append(times, time.Now())
			if len(times) < 4 {
				f.set(func(f *fakeFort) { f.agents++ }) // must not get into a report that may have arrived
				return errors.New("down")
			}
			return nil
		}
		f.agents = 1
		tel := start(t, store, f)
		defer tel.Close()
		patch(t, tel, true, 1)
		time.Sleep(week + time.Hour)
		synctest.Wait()
		sent := f.sent()
		if len(sent) != 4 || len(slices.Compact(slices.Clone(sent))) != 1 {
			t.Fatalf("tries: %v", sent)
		}
		for i, want := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute} {
			if got := times[i+1].Sub(times[i]); got != want {
				t.Errorf("try %d after %v, want %v", i+2, got, want)
			}
		}
	})
}

func TestReportOfAPastWeekIsReplaced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, store := newFort(), &memStore{}
		f.onSend = func(context.Context) error { return errors.New("down") }
		tel := start(t, store, f)
		defer tel.Close()
		patch(t, tel, true, 1)
		time.Sleep(week + 8*24*time.Hour)
		f.set(func(f *fakeFort) { f.onSend = nil })
		time.Sleep(maxRetry)
		synctest.Wait()
		sent := f.sent()
		if want := isoWeek(store.stored().Sent.At); store.stored().Sent.ISOWeek != want || !strings.Contains(sent[len(sent)-1], want) {
			t.Errorf("sent %s, stored week %s, want %s", sent[len(sent)-1], store.stored().Sent.ISOWeek, want)
		}
	})
}

func TestTurningOffCancels(t *testing.T) {
	for name, tc := range map[string]func(f *fakeFort){
		"a retry": func(f *fakeFort) {
			f.onSend = func(context.Context) error { return errors.New("down") }
		},
		"sending": func(f *fakeFort) {
			f.onSend = func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f, store := newFort(), &memStore{}
				tel := start(t, store, f)
				old := patch(t, tel, true, 1).Preview.InstallId
				f.set(tc)
				time.Sleep(week)
				synctest.Wait()
				if len(f.sent()) != 1 {
					t.Fatalf("sent %v", f.sent())
				}
				if s := patch(t, tel, false); !s.PreviewIsExample || store.stored().Enabled() {
					t.Errorf("after turning off: %v, stored %+v", s, store.stored())
				}
				asked := f.questions()
				time.Sleep(4 * week)
				if len(f.sent()) != 1 || f.questions() != asked {
					t.Errorf("went on after it was turned off: %d reports, %d new questions", len(f.sent()), f.questions()-asked)
				}
				if id := patch(t, tel, true, 1).Preview.InstallId; id == old || !uuid4.MatchString(id) {
					t.Errorf("install ID %q after %q", id, old)
				}
				tel.Close()
			})
		})
	}
}

// Nothing goes out if telemetry was turned off while the services were asked.
func TestTurningOffWhileCollecting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, store := newFort(), &memStore{}
		tel := start(t, store, f)
		patch(t, tel, true, 1)
		f.set(func(f *fakeFort) { f.onAsk = func(ctx context.Context) { <-ctx.Done() } })
		time.Sleep(week)
		done := make(chan *pylonv1.TelemetrySettings)
		go func() {
			s, err := tel.Get(t.Context()) // collects, too
			if err != nil {
				t.Error(err)
			}
			done <- s
		}()
		synctest.Wait()
		patch(t, tel, false)
		if s := <-done; !s.PreviewIsExample {
			t.Errorf("a request from before got %v", s)
		}
		if len(f.sent()) != 0 {
			t.Errorf("sent %v", f.sent())
		}
	})
}

// The store is asked again right before a report goes out.
func TestConsentIsCheckedBeforeSending(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, store := newFort(), &memStore{}
		tel := start(t, store, f)
		defer tel.Close()
		patch(t, tel, true, 1)
		f.set(func(f *fakeFort) {
			f.onAsk = func(context.Context) { store.set(func(s *memStore) { s.cur = domain.Telemetry{} }) }
		})
		time.Sleep(week)
		synctest.Wait()
		if len(f.sent()) != 0 {
			t.Errorf("sent %v without a consent", f.sent())
		}
	})
}

func TestNewerConsentDiscardsTheReport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, store := newFort(), &memStore{}
		f.onSend = func(context.Context) error { return errors.New("down") }
		tel := start(t, store, f)
		defer tel.Close()
		id := patch(t, tel, true, 1).Preview.InstallId
		time.Sleep(week)
		synctest.Wait()
		tel.available = 2
		if s := get(t, tel); s.ConsentVersion != 1 || s.Preview.ConsentVersion != 1 || s.AvailableConsentVersion != 2 {
			t.Errorf("a newer version is used without consent: %v", s)
		}
		f.set(func(f *fakeFort) { f.onSend = nil })
		renewed := time.Now()
		if s := patch(t, tel, true, 2); s.Preview.InstallId != id || s.Preview.ConsentVersion != 2 || !s.ConsentedAt.AsTime().Equal(renewed) {
			t.Errorf("renewed: %v", s)
		}
		time.Sleep(week - time.Second)
		if n := len(f.sent()); n != 1 {
			t.Fatalf("%d tries within a week of the new consent, want only the old one", n)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		sent := f.sent()
		if len(sent) != 2 || !strings.Contains(sent[1], `"consent_version":2`) {
			t.Fatalf("sent %v", sent)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if w := f.windows[len(f.windows)-1]; w.Start.Before(renewed) {
			t.Errorf("window %v starts before the new consent", w)
		}
	})
}

func TestUnknownConsentIsPaused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFort()
		store := &memStore{cur: domain.Telemetry{Consent: domain.TelemetryConsent{InstallID: "x", Version: 2, At: time.Now(), ReceiverURL: receiverURL}}}
		tel := start(t, store, f)
		on, one := true, uint32(1)
		if _, err := tel.Patch(t.Context(), &on, &one); !errors.Is(err, domain.ErrTelemetryConsent) {
			t.Errorf("an older version was accepted: %v", err)
		}
		time.Sleep(4 * week)
		if s := get(t, tel); !s.Enabled || s.Preview != nil || f.questions() != 0 || len(f.sent()) != 0 {
			t.Errorf("settings %v, %d questions, sent %v", s, f.questions(), f.sent())
		}
		patch(t, tel, false)
	})
}

func TestSentButNotStored(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, store := newFort(), &memStore{sentErr: errors.New("disk full")}
		tel := start(t, store, f)
		defer tel.Close()
		patch(t, tel, true, 1)
		time.Sleep(week + 10*time.Minute)
		store.set(func(s *memStore) { s.sentErr = nil })
		time.Sleep(time.Hour)
		synctest.Wait()
		if len(f.sent()) != 1 || string(store.stored().Sent.Report) != f.sent()[0] {
			t.Errorf("sent %v, stored %+v", f.sent(), store.stored().Sent)
		}
	})
}

func TestFailedChangeKeepsGoing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f, store := newFort(), &memStore{}
		tel := start(t, store, f)
		defer tel.Close()
		patch(t, tel, true, 1)
		store.set(func(s *memStore) { s.deleteErr = errors.New("disk full") })
		off := false
		if _, err := tel.Patch(t.Context(), &off, nil); err == nil {
			t.Fatal("no error")
		}
		time.Sleep(week)
		synctest.Wait()
		if len(f.sent()) != 1 {
			t.Errorf("sent %v", f.sent())
		}
	})
}

// A restart with the real store sends no second report for the week.
func TestRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pylon.db")
	f := newFort()
	received := make(chan struct{}, 10)
	f.onSend = func(context.Context) error { received <- struct{}{}; return nil }
	run := func(change func(domain.TelemetryStore)) domain.Telemetry {
		t.Helper()
		store, err := sqlite.Open(t.Context(), path)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		change(store)
		tel := start(t, store, f)
		select {
		case <-received:
		case <-time.After(300 * time.Millisecond):
		}
		tel.Close() // waits until the report is stored
		cur, err := store.GetTelemetry(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return cur
	}
	put := func(at time.Time) func(domain.TelemetryStore) {
		return func(s domain.TelemetryStore) {
			c := domain.TelemetryConsent{InstallID: "11111111-1111-4111-8111-111111111111", Version: 1, At: at, ReceiverURL: receiverURL}
			if err := s.PutTelemetryConsent(t.Context(), c); err != nil {
				t.Fatal(err)
			}
		}
	}
	first := run(put(time.Now().Add(-week - time.Minute)))
	if len(f.sent()) != 1 || string(first.Sent.Report) != f.sent()[0] {
		t.Fatalf("sent %v, stored %+v", f.sent(), first)
	}
	// The second start looks as if another report were due in the same week.
	again := run(put(time.Now().Add(-week)))
	if len(f.sent()) != 1 || !again.Sent.At.Equal(first.Sent.At) {
		t.Errorf("after a restart: sent %v, stored %+v", f.sent(), again)
	}
}

func TestNextReport(t *testing.T) {
	consented := time.Date(2026, 12, 20, 23, 0, 0, 0, time.UTC) // a Sunday
	at := func(days float64) time.Time { return consented.Add(time.Duration(days * float64(24*time.Hour))) }
	for name, tc := range map[string]struct {
		sent, now, want float64 // days after the consent; sent 0: never
	}{
		"first week":                   {0, 1, 7},
		"due":                          {0, 7, 7},
		"missed while Pylon was off":   {0, 9, 7},
		"missed several":               {0, 30, 28},
		"sent on time":                 {7, 7.01, 14},
		"next one":                     {7, 14, 14},
		"sent late, in the next week":  {9, 14, 21},
		"clock before the consent":     {0, -3, 7},
		"clock before the last report": {14, 8, 14},
	} {
		cur := domain.Telemetry{Consent: domain.TelemetryConsent{InstallID: "x", Version: 1, At: consented}}
		if tc.sent != 0 {
			cur.Sent = domain.TelemetrySent{At: at(tc.sent), ISOWeek: isoWeek(at(tc.sent))}
		}
		if got := nextReport(cur, at(tc.now)); !got.Equal(at(tc.want)) {
			t.Errorf("%s: %v, want %v", name, got, at(tc.want))
		}
	}
}

func TestReport(t *testing.T) {
	end := time.Date(2027, 1, 2, 12, 0, 0, 0, time.FixedZone("", 14*3600)) // still 2026-W53 in UTC
	consent := domain.TelemetryConsent{InstallID: "7b0d1c52-3f64-4a8e-9b1d-2c5e8f7a6d10", Version: 1, At: end.Add(-30 * 24 * time.Hour)}
	f := newFort()
	f.services = []domain.ServiceEntry{
		{Name: "sharkfin", Connected: true},
		{Name: "acme-billing", Connected: true},
		{Name: "flow", Connected: true},
		{Name: "nexus"},
		{Name: "hive", Connected: true, ProjectID: "prj_1"},
		{Name: "supply-depot", Connected: true},
		{Name: "flow", Connected: true},
		{Name: "pylon", Connected: true},
	}
	all := Config{Agents: f, Chat: f, Work: f, Version: "v1.2.3", BundleVersion: "v1.0.0", Services: func() []domain.ServiceEntry { return f.services }}
	const (
		head     = `{"schema_version":1,"consent_version":1,"install_id":"7b0d1c52-3f64-4a8e-9b1d-2c5e8f7a6d10","iso_week":"2026-W53","pylon_version":"v1.2.3"`
		services = `,"connected_services":["CANONICAL_SERVICE_SUPPLY_DEPOT","CANONICAL_SERVICE_FLOW","CANONICAL_SERVICE_SHARKFIN"]`
	)
	check := func(name, want string) {
		t.Helper()
		if got := encode(t, New(all).report(t.Context(), consent, end)); got != want {
			t.Errorf("%s: got %s\nwant %s", name, got, want)
		}
	}
	check("everything", head+`,"bundle_version":"v1.0.0"`+services+
		`,"configured_agents":"SMALL_COUNT_BUCKET_SIX_TO_TWENTY","chat_people_sending":"SMALL_COUNT_BUCKET_ZERO","chat_agents_sending":"SMALL_COUNT_BUCKET_ONE_TO_FIVE"`+
		`,"flow_items_created":"FLOW_ACTIVITY_BUCKET_ZERO","flow_items_worked_on":"FLOW_ACTIVITY_BUCKET_TWENTY_ONE_TO_HUNDRED","flow_step_changes":"FLOW_ACTIVITY_BUCKET_ONE_HUNDRED_ONE_PLUS"}`)
	for _, w := range f.windows {
		if !w.End.Equal(end) || !w.Start.Equal(end.Add(-week)) {
			t.Errorf("window %v", w)
		}
	}

	all.BundleVersion = ""
	f.askErr = errors.New("status 403") // with values, which must not count
	check("errors", head+services+`}`)
	f.askErr, f.agents, f.chat, f.work = nil, 0, domain.ChatSenders{People: 99}, domain.WorkActivity{StepChanges: -1}
	check("unknown ranges", head+services+`}`)
	all.Agents, all.Chat, all.Work, f.services = nil, nil, nil, nil
	check("no services", head+`}`)
	all.Version = "v1.2.3+host.internal"
	if got := New(all).report(t.Context(), consent, end); got.PylonVersion != "dev" {
		t.Errorf("version %q", got.PylonVersion)
	}
}

// The ranges are the numbers of the shared contract.
func TestRanges(t *testing.T) {
	for n := range commonv1.SmallCountBucket_name {
		if got := smallCount(domain.SmallCount(n)); (got == nil) != (n == 0) || (got != nil && int32(*got) != n) {
			t.Errorf("small count %d is %v", n, got)
		}
	}
	for n := range commonv1.FlowActivityBucket_name {
		if got := activityCount(domain.ActivityCount(n)); (got == nil) != (n == 0) || (got != nil && int32(*got) != n) {
			t.Errorf("activity count %d is %v", n, got)
		}
	}
}
