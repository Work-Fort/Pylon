// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite" // to change what an older Pylon stored

	"github.com/Work-Fort/Pylon/tests/e2e/harness"
)

// optIn is a feature that is on only for the destination that an operator turned
// it on for.
type optIn struct {
	flag, path, enabled string
	on                  string // turns it on, for whichever destination is configured
	// overdue makes the next start contact the destination at once.
	overdue string
	// v0540 brings the tables back to how v0.54.0 left them.
	v0540 []string
}

var (
	telemetryOptIn = optIn{
		flag: "--telemetry-url", path: "/api/admin/telemetry", on: `{"enabled":true,"consent_version":1}`, enabled: "enabled",
		overdue: `UPDATE telemetry SET consented_at = '2026-01-01T00:00:00Z', last_sent_at = '', last_sent_iso_week = '', last_sent_report = ''`,
		v0540:   []string{`ALTER TABLE telemetry DROP COLUMN receiver_url`, `DROP TABLE destinations`},
	}
	noticesOptIn = optIn{
		flag: "--release-feed-url", path: "/api/admin/update-notices", on: `{"update_notices_enabled":true}`, enabled: "update_notices_enabled",
		overdue: `UPDATE update_notices SET checked_at = ''`,
		v0540:   []string{`ALTER TABLE update_notices DROP COLUMN feed_url`, `DROP TABLE destinations`},
	}
)

// destination is a release feed and a telemetry receiver.
type destination struct {
	url         string
	conns, hits atomic.Int32
	down        atomic.Bool
	redirect    atomic.Pointer[string] // where every path but /moved redirects
	moved       atomic.Int32           // requests for /moved
}

func (d *destination) waitHit(t *testing.T, after int32) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); d.hits.Load() <= after; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the destination got no request")
		}
	}
}

// newDestinations returns two destinations that a daemon started later trusts.
func newDestinations(t *testing.T) (a, b *destination) {
	t.Helper()
	ca := newCA(t)
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caFile, ca.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", caFile) // the daemon's system roots
	certPEM, keyPEM := ca.issue(t, x509.ExtKeyUsageServerAuth, "localhost")
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	serve := func() *destination {
		d := &destination{}
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			d.hits.Add(1)
			if r.URL.Path == "/moved" {
				d.moved.Add(1)
			} else if to := d.redirect.Load(); to != nil {
				http.Redirect(w, r, *to, http.StatusTemporaryRedirect)
				return
			}
			if d.down.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Write([]byte(`{"latest_version":"v99.0.0"}`))
		}))
		srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
			if s == http.StateNew {
				d.conns.Add(1)
			}
		}
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		d.url = srv.URL + "/v1"
		return d
	}
	return serve(), serve()
}

// fort is a Pylon that is restarted with the same database.
type fort struct{ db string }

func newFort(t *testing.T) fort { return fort{filepath.Join(t.TempDir(), "pylon.db")} }

// exec changes the database while no daemon runs.
func (f fort) exec(t *testing.T, stmts ...string) {
	t.Helper()
	db, err := sql.Open("sqlite", f.db)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

// run runs do with a daemon that has args.
func (f fort) run(t *testing.T, args []string, do func(session)) {
	t.Helper()
	d := startDaemon(t, harness.WithArgs(append([]string{"--db", f.db, "--bootstrap-admin", "root"}, args...)...))
	defer d.Stop()
	do(session{d, d.SignJWT("1", "root", "Root")})
}

type session struct {
	d     *harness.Daemon
	token string
}

func (s session) hidden(t *testing.T, o optIn) {
	t.Helper()
	call(t, http.DefaultClient, s.token, "GET", "http://"+s.d.Addr()+o.path, "", http.StatusNotFound)
	call(t, http.DefaultClient, s.token, "PATCH", "http://"+s.d.Addr()+o.path, o.on, http.StatusNotFound)
}

func (s session) settings(t *testing.T, o optIn, method, body string) map[string]any {
	t.Helper()
	var out struct {
		Settings map[string]any `json:"settings"`
	}
	if err := json.Unmarshal(call(t, http.DefaultClient, s.token, method, "http://"+s.d.Addr()+o.path, body, http.StatusOK), &out); err != nil {
		t.Fatal(err)
	}
	return out.Settings
}

func (s session) revision(t *testing.T, o optIn) string {
	t.Helper()
	r, _ := s.settings(t, o, "GET", "")["destination_revision"].(string)
	if r == "" {
		t.Fatalf("%s has no destination_revision", o.path)
	}
	return r
}

// enable returns the body that turns o on for this revision.
func (o optIn) enable(revision string) string {
	return strings.TrimSuffix(o.on, "}") + `,"expected_destination_revision":"` + revision + `"}`
}

// turnOn does what an operator does who saw the current destination.
func (s session) turnOn(t *testing.T, o optIn) {
	t.Helper()
	s.expect(t, o, "PATCH", o.enable(s.revision(t, o)), true)
}

func (s session) refuse(t *testing.T, o optIn, body string, status int) {
	t.Helper()
	var out struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(call(t, http.DefaultClient, s.token, "PATCH", "http://"+s.d.Addr()+o.path, body, status), &out); err != nil || out.Error == "" {
		t.Errorf("PATCH %s %s: %+v, %v; want an AdminError", o.path, body, out, err)
	}
}

func (s session) expect(t *testing.T, o optIn, method, body string, on bool) {
	t.Helper()
	out := s.settings(t, o, method, body)
	if got := out[o.enabled] == true; got != on {
		t.Errorf("%s %s: on is %v, want %v", method, o.path, got, on)
	}
}

func TestOptInIsForOneDestination(t *testing.T) {
	const quiet = 500 * time.Millisecond
	for name, o := range map[string]optIn{"telemetry": telemetryOptIn, "update notices": noticesOptIn} {
		t.Run(name, func(t *testing.T) {
			a, b := newDestinations(t)
			// turnedOn returns a fort where the feature is on for a, and is due.
			turnedOn := func(t *testing.T) fort {
				f := newFort(t)
				f.run(t, []string{o.flag, a.url}, func(s session) {
					s.expect(t, o, "GET", "", false)
					s.turnOn(t, o)
				})
				f.exec(t, o.overdue)
				return f
			}
			// staysOff checks that a start with dest contacts nobody until the
			// feature is turned on again, and dest after that.
			staysOff := func(t *testing.T, f fort, dest *destination) {
				t.Helper()
				connsA, connsB, hits := a.conns.Load(), b.conns.Load(), dest.hits.Load()
				f.run(t, []string{o.flag, dest.url}, func(s session) {
					s.expect(t, o, "GET", "", false)
					time.Sleep(quiet)
					if gotA, gotB := a.conns.Load(), b.conns.Load(); gotA != connsA || gotB != connsB {
						t.Fatalf("%d and %d connections while off", gotA-connsA, gotB-connsB)
					}
					s.turnOn(t, o)
				})
				f.exec(t, o.overdue)
				f.run(t, []string{o.flag, dest.url}, func(s session) {
					s.expect(t, o, "GET", "", true)
					dest.waitHit(t, hits)
				})
			}

			t.Run("upgrade from v0.54.0", func(t *testing.T) {
				f := turnedOn(t)
				f.exec(t, o.v0540...)
				staysOff(t, f, a)
			})
			t.Run("removed and restored", func(t *testing.T) {
				f := turnedOn(t)
				conns := a.conns.Load()
				f.run(t, nil, func(s session) {
					s.hidden(t, o)
					time.Sleep(quiet)
				})
				if got := a.conns.Load(); got != conns {
					t.Errorf("%d connections without %s", got-conns, o.flag)
				}
				staysOff(t, f, a)
			})
			t.Run("changed", func(t *testing.T) {
				staysOff(t, turnedOn(t), b)
			})
			t.Run("outage", func(t *testing.T) {
				f := turnedOn(t)
				a.down.Store(true)
				defer a.down.Store(false)
				for _, down := range []bool{true, false} {
					a.down.Store(down)
					hits := a.hits.Load()
					f.run(t, []string{o.flag, a.url}, func(s session) {
						a.waitHit(t, hits)
						s.expect(t, o, "GET", "", true)
					})
				}
			})
		})
	}
}

// Neither feature needs, shows or changes the other.
func TestOptInsAreIndependent(t *testing.T) {
	a, _ := newDestinations(t)
	for name, tc := range map[string]struct{ kept, removed optIn }{
		"without telemetry":      {noticesOptIn, telemetryOptIn},
		"without update notices": {telemetryOptIn, noticesOptIn},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFort(t)
			both := []string{tc.kept.flag, a.url, tc.removed.flag, a.url}
			f.run(t, both, func(s session) {
				s.turnOn(t, tc.kept)
				s.expect(t, tc.removed, "GET", "", false)
				s.turnOn(t, tc.removed)
			})
			f.run(t, []string{tc.kept.flag, a.url}, func(s session) {
				s.hidden(t, tc.removed)
				s.expect(t, tc.kept, "GET", "", true)
			})
			f.run(t, both, func(s session) {
				s.expect(t, tc.kept, "GET", "", true)
				s.expect(t, tc.removed, "GET", "", false)
			})
		})
	}
	t.Run("without both", func(t *testing.T) {
		newFort(t).run(t, nil, func(s session) {
			s.hidden(t, telemetryOptIn)
			s.hidden(t, noticesOptIn)
		})
	})
}

// A request that names a revision turns a feature on only for that destination.
func TestOptInRefusesAnotherRevision(t *testing.T) {
	const quiet = 500 * time.Millisecond
	off := map[string]string{"telemetry": `{"enabled":false}`, "update notices": `{"update_notices_enabled":false}`}
	for name, o := range map[string]optIn{"telemetry": telemetryOptIn, "update notices": noticesOptIn} {
		t.Run(name, func(t *testing.T) {
			a, b := newDestinations(t)
			f := newFort(t)
			var old []string // revisions of earlier starts
			for i, url := range []string{a.url, b.url, a.url, "", a.url, a.url + "?key=secret"} {
				if url == "" {
					f.run(t, nil, func(s session) { s.hidden(t, o) })
					continue
				}
				connsA, connsB := a.conns.Load(), b.conns.Load()
				f.run(t, []string{o.flag, url}, func(s session) {
					settings := s.settings(t, o, "GET", "")
					origin, _, _ := strings.Cut(url, "/v1")
					if settings["destination_origin"] != origin {
						t.Errorf("start %d: destination_origin %v, want %s", i, settings["destination_origin"], origin)
					}
					revision := s.revision(t, o)
					for _, r := range old {
						s.refuse(t, o, o.enable(r), http.StatusConflict)
					}
					s.refuse(t, o, o.enable(""), http.StatusBadRequest)
					s.expect(t, o, "GET", "", false)
					time.Sleep(quiet)
					if gotA, gotB := a.conns.Load(), b.conns.Load(); gotA != connsA || gotB != connsB {
						t.Errorf("start %d: %d and %d connections after refused requests", i, gotA-connsA, gotB-connsB)
					}
					s.expect(t, o, "PATCH", o.on, true) // a revision is optional
					s.expect(t, o, "PATCH", off[name], false)
					s.turnOn(t, o)
					s.expect(t, o, "PATCH", o.on, true) // also while it is on
					s.refuse(t, o, o.enable("stale"), http.StatusConflict)
					s.expect(t, o, "GET", "", true)
					s.expect(t, o, "PATCH", off[name], false) // needs no revision
					s.turnOn(t, o)
					old = append(old, revision)
				})
				f.run(t, []string{o.flag, url}, func(s session) {
					if got := s.revision(t, o); got != old[len(old)-1] {
						t.Errorf("start %d: a restart changed the revision", i)
					}
					s.expect(t, o, "GET", "", true)
				})
			}
		})
	}
}

// The feed may redirect within the origin that the operator saw, but not to
// another one. The receiver may not redirect at all.
func TestRedirectsStayInTheDestination(t *testing.T) {
	for name, tc := range map[string]struct {
		o         optIn
		elsewhere bool
		followed  bool
	}{
		"feed, same origin":      {noticesOptIn, false, true},
		"feed, other origin":     {noticesOptIn, true, false},
		"receiver, same origin":  {telemetryOptIn, false, false},
		"receiver, other origin": {telemetryOptIn, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			a, b := newDestinations(t)
			to := "/moved"
			if tc.elsewhere {
				to = b.url
			}
			a.redirect.Store(&to)
			f := newFort(t)
			f.run(t, []string{tc.o.flag, a.url}, func(s session) { s.turnOn(t, tc.o) })
			f.exec(t, tc.o.overdue)
			hits, moved := a.hits.Load(), a.moved.Load()
			f.run(t, []string{tc.o.flag, a.url}, func(s session) {
				a.waitHit(t, hits)
				time.Sleep(500 * time.Millisecond)
			})
			if followed := a.moved.Load() > moved; followed != tc.followed || b.conns.Load() != 0 {
				t.Errorf("followed %v, want %v; %d connections to the other origin", followed, tc.followed, b.conns.Load())
			}
		})
	}
}
