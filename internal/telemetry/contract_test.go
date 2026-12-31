// SPDX-License-Identifier: Apache-2.0
package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Pylon/internal/daemon"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/sqlite"
)

type rootToken struct{}

func (rootToken) Validate(_ context.Context, token string) (domain.Claims, error) {
	if token != "root" {
		return domain.Claims{}, errors.New("bad token")
	}
	return domain.Claims{Subject: "1", Username: "root"}, nil
}

// The cases are from Proto's contract-tests/telemetry_consent.json, except
// that expected_destination_revision may be missing (*-revision-missing). They go
// through the HTTP handlers and SQLite. This is here, and not with the handlers,
// because only here the version of the consent text can be set.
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
				Revision  string `json:"destination_revision"`
			} `json:"before"`
			Body    json.RawMessage `json:"body"`
			Outcome string          `json:"outcome"`
			Version uint32          `json:"consent_version"`
		} `json:"requests"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Requests) != 28 {
		t.Fatalf("%d cases, want 28; %v", len(doc.Requests), err)
	}
	for _, tc := range doc.Requests {
		t.Run(tc.ID, func(t *testing.T) {
			ctx := t.Context()
			store, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "p.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			// rev-a is a revision that was right once.
			stale, _, err := store.BindTelemetry(ctx, "https://old.example.com")
			if err != nil {
				t.Fatal(err)
			}
			current, _, err := store.BindTelemetry(ctx, receiverURL)
			if err != nil || stale == current || tc.Before.Revision != "rev-b" {
				t.Fatalf("revisions %q and %q, %v", stale, current, err)
			}
			if tc.Before.Enabled {
				at := time.Now().UTC().Add(-time.Hour)
				c := domain.TelemetryConsent{InstallID: "11111111-1111-4111-8111-111111111111", Version: tc.Before.Version, At: at, ReceiverURL: receiverURL}
				if err := store.PutTelemetryConsent(ctx, c, current); err != nil {
					t.Fatal(err)
				}
				if err := store.PutTelemetrySent(ctx, c.InstallID, domain.TelemetrySent{At: at, ISOWeek: isoWeek(at), Report: []byte(`{}`)}); err != nil {
					t.Fatal(err)
				}
			}
			stored := func() domain.Telemetry {
				t.Helper()
				cur, err := store.GetTelemetry(ctx)
				if err != nil {
					t.Fatal(err)
				}
				return cur
			}
			before := stored()

			f := newFort()
			tel := New(Config{Store: store, Agents: f, Chat: f, Work: f, Version: "v1.2.3", Sender: f, ReceiverURL: receiverURL,
				Services: func() []domain.ServiceEntry { return nil }})
			tel.available = tc.Before.Available
			if err := tel.Start(ctx); err != nil {
				t.Fatal(err)
			}
			defer tel.Close()
			registry := daemon.NewRegistry(nil, nil)
			admin := daemon.NewAdmin(store, registry, []domain.PrincipalRef{{Type: "user", Principal: "root"}})
			admin.Telemetry = tel
			srv, err := daemon.NewServer(daemon.ServerConfig{Registry: registry, Admin: admin, Validator: rootToken{}})
			if err != nil {
				t.Fatal(err)
			}

			body := strings.NewReplacer("rev-a", stale, "rev-b", current).Replace(string(tc.Body))
			req := httptest.NewRequest("PATCH", "/api/admin/telemetry", strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer root")
			rec := httptest.NewRecorder()
			srv.Handler.ServeHTTP(rec, req)

			status := map[string]int{"refused": http.StatusBadRequest, "conflict": http.StatusConflict}[tc.Outcome]
			if status == 0 {
				status = http.StatusOK
			}
			if rec.Code != status {
				t.Fatalf("status %d, want %d: %s", rec.Code, status, rec.Body)
			}
			after := stored()
			if after.Consent.Version != tc.Version {
				t.Errorf("stored version %d, want %d", after.Consent.Version, tc.Version)
			}
			if again, _, err := store.BindTelemetry(ctx, receiverURL); err != nil || again != current {
				t.Errorf("the revision changed to %q, %v", again, err)
			}
			if status != http.StatusOK {
				var e pylonv1.AdminError
				if err := wire.Unmarshal(rec.Body.Bytes(), &e); err != nil || e.Error == "" {
					t.Errorf("answer %s, want an AdminError", rec.Body)
				}
				if f.questions() != 0 {
					t.Errorf("asked %d questions", f.questions())
				}
			} else {
				var out pylonv1.PatchTelemetrySettingsResponse
				if err := wire.Unmarshal(rec.Body.Bytes(), &out); err != nil {
					t.Fatal(err)
				}
				if s := out.Settings; s.Enabled != after.Enabled() || s.DestinationOrigin != "https://telemetry.example.com" || s.DestinationRevision != current {
					t.Errorf("settings %v", s)
				}
			}
			if len(f.sent()) != 0 {
				t.Errorf("sent %v", f.sent())
			}
			switch tc.Outcome {
			case "refused", "conflict", "unchanged":
				if !reflect.DeepEqual(after, before) {
					t.Errorf("changed %+v to %+v", before, after)
				}
			case "on":
				if !uuid4.MatchString(after.Consent.InstallID) || time.Since(after.Consent.At) > time.Minute {
					t.Errorf("stored %+v", after)
				}
			case "renewed":
				if after.Consent.InstallID != before.Consent.InstallID || !after.Consent.At.After(before.Consent.At) || !reflect.DeepEqual(after.Sent, before.Sent) {
					t.Errorf("changed %+v to %+v", before, after)
				}
			case "off":
				if !reflect.DeepEqual(after, domain.Telemetry{}) {
					t.Errorf("left %+v", after)
				}
			default:
				t.Fatalf("unknown outcome %q", tc.Outcome)
			}
		})
	}
}
