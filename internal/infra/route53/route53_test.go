// SPDX-License-Identifier: Apache-2.0
package route53_test

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Pylon/internal/certs"
	"github.com/Work-Fort/Pylon/internal/infra/route53"
)

var _ certs.DNSProvider = (*route53.Zone)(nil)

const (
	zoneID = "ZTEST123"
	name   = "_acme-challenge.app.public.test"
	xmlns  = `xmlns="https://route53.amazonaws.com/doc/2013-04-01/"`
)

type changeRequest struct {
	Changes []struct {
		Action string
		Set    struct {
			Name, Type string
			TTL        int
			Values     []string `xml:"ResourceRecords>ResourceRecord>Value"`
		} `xml:"ResourceRecordSet"`
	} `xml:"ChangeBatch>Changes>Change"`
}

// fakeAWS is the Route 53 API with one zone, and the instance metadata service
// of a host with a role.
type fakeAWS struct {
	t   *testing.T
	url string

	mu      sync.Mutex
	records map[string]string // name and TTL: value
	pending int               // answers of PENDING before INSYNC
	polls   int
	changes int
	denied  bool
	noRole  bool
}

func newFakeAWS(t *testing.T) *fakeAWS {
	f := &fakeAWS{t: t, records: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /latest/api/token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Aws-Ec2-Metadata-Token-Ttl-Seconds", "300")
		io.WriteString(w, "session")
	})
	mux.HandleFunc("GET /latest/meta-data/iam/security-credentials/{role...}", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Aws-Ec2-Metadata-Token") != "session" {
			t.Error("metadata read without a session token")
		}
		switch {
		case f.noRole:
			http.NotFound(w, r)
		case r.PathValue("role") == "":
			io.WriteString(w, "test-role")
		default:
			fmt.Fprintf(w, `{"Code":"Success","Type":"AWS-HMAC","AccessKeyId":"ROLEKEY","SecretAccessKey":"s","Token":"roletoken","Expiration":%q}`,
				time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
		}
	})
	mux.HandleFunc("POST /2013-04-01/hostedzone/"+zoneID+"/rrset", f.change)
	mux.HandleFunc("GET /2013-04-01/change/C1", func(w http.ResponseWriter, r *http.Request) {
		f.signed(r)
		f.mu.Lock()
		defer f.mu.Unlock()
		f.polls++
		status := "INSYNC"
		if f.pending > 0 {
			f.pending--
			status = "PENDING"
		}
		fmt.Fprintf(w, `<GetChangeResponse %s>%s</GetChangeResponse>`, xmlns, changeInfo(status))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	f.url = srv.URL
	return f
}

func changeInfo(status string) string {
	return `<ChangeInfo><Id>/change/C1</Id><Status>` + status + `</Status><SubmittedAt>2026-01-01T00:00:00Z</SubmittedAt></ChangeInfo>`
}

func (f *fakeAWS) signed(r *http.Request) {
	if a := r.Header.Get("Authorization"); !strings.Contains(a, "Credential=ROLEKEY/") || !strings.Contains(a, "/us-east-1/route53/") {
		f.t.Errorf("not signed with the instance role: %q", a)
	}
	if r.Header.Get("X-Amz-Security-Token") != "roletoken" {
		f.t.Error("no session token of the role")
	}
}

func (f *fakeAWS) change(w http.ResponseWriter, r *http.Request) {
	f.signed(r)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.changes++
	if f.denied {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, `<ErrorResponse %s><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>no</Message></Error></ErrorResponse>`, xmlns)
		return
	}
	var q changeRequest
	if err := xml.NewDecoder(r.Body).Decode(&q); err != nil || len(q.Changes) != 1 {
		f.t.Errorf("request %+v, %v", q, err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	c := q.Changes[0]
	if c.Set.Type != "TXT" || len(c.Set.Values) != 1 {
		f.t.Errorf("changes %+v", c.Set)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	key := fmt.Sprintf("%s %d", c.Set.Name, c.Set.TTL)
	problem := ""
	switch old, ok := f.records[key]; {
	case c.Action == "UPSERT":
		f.records[key] = c.Set.Values[0]
	case c.Action != "DELETE":
		f.t.Errorf("action %s", c.Action)
	case !ok:
		problem = "Tried to delete resource record set [name='x', type='TXT'] but it was not found"
	case old != c.Set.Values[0]:
		problem = "Tried to delete resource record set [name='x', type='TXT'] but the values provided do not match the current values"
	default:
		delete(f.records, key)
	}
	if problem != "" {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintf(w, `<InvalidChangeBatch %s><Messages><Message>%s</Message></Messages></InvalidChangeBatch>`, xmlns, problem)
		return
	}
	fmt.Fprintf(w, `<ChangeResourceRecordSetsResponse %s>%s</ChangeResourceRecordSetsResponse>`, xmlns, changeInfo("PENDING"))
}

func (f *fakeAWS) zone() *route53.Zone {
	return route53.New(route53.Config{Endpoint: f.url, MetadataEndpoint: f.url, PollInterval: time.Millisecond}).Zone(zoneID)
}

func TestSetAndDelete(t *testing.T) {
	// Keys in the environment are never used.
	t.Setenv("AWS_ACCESS_KEY_ID", "ENVKEY")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "env")
	f, ctx := newFakeAWS(t), context.Background()
	z := f.zone()
	f.pending = 2
	if err := z.SetTXT(ctx, name, "one"); err != nil {
		t.Fatal(err)
	}
	if f.polls != 3 {
		t.Errorf("returned after %d polls, want 3: before the name servers had it", f.polls)
	}
	key := name + ". 60"
	if f.records[key] != `"one"` {
		t.Errorf("records %v", f.records)
	}
	// A record left by an order that died is replaced.
	if err := z.SetTXT(ctx, name, "two"); err != nil || f.records[key] != `"two"` {
		t.Errorf("records %v, %v", f.records, err)
	}
	// The cleanup of an old order leaves a newer value alone.
	if err := z.DeleteTXT(ctx, name, "one"); err != nil || len(f.records) != 1 {
		t.Errorf("records %v, %v", f.records, err)
	}
	for range 2 { // the second time it is gone already
		if err := z.DeleteTXT(ctx, name, "two"); err != nil || len(f.records) != 0 {
			t.Errorf("records %v, %v", f.records, err)
		}
	}
}

func TestOnlyChallengeRecords(t *testing.T) {
	f, ctx := newFakeAWS(t), context.Background()
	z := f.zone()
	for _, n := range []string{"app.public.test", "_acme-challenge.", "_acme-challenge", "x._acme-challenge.public.test", ""} {
		if z.SetTXT(ctx, n, "v") == nil || z.DeleteTXT(ctx, n, "v") == nil {
			t.Errorf("wrote %q", n)
		}
	}
	for _, v := range []string{"", `a" "b`, `a\`} {
		if z.SetTXT(ctx, name, v) == nil {
			t.Errorf("wrote value %q", v)
		}
	}
	if f.changes != 0 {
		t.Errorf("%d requests", f.changes)
	}
}

func TestErrors(t *testing.T) {
	t.Run("denied", func(t *testing.T) {
		f := newFakeAWS(t)
		f.denied = true
		if err := f.zone().SetTXT(context.Background(), name, "v"); err == nil || !strings.Contains(err.Error(), "AccessDenied") {
			t.Errorf("set: %v", err)
		}
		if err := f.zone().DeleteTXT(context.Background(), name, "v"); err == nil {
			t.Error("delete: no error")
		}
	})
	t.Run("no role", func(t *testing.T) {
		f := newFakeAWS(t)
		f.noRole = true
		t.Setenv("AWS_ACCESS_KEY_ID", "ENVKEY")
		t.Setenv("AWS_SECRET_ACCESS_KEY", "env")
		if err := f.zone().SetTXT(context.Background(), name, "v"); err == nil || f.changes != 0 {
			t.Errorf("%v after %d requests", err, f.changes)
		}
	})
	t.Run("never in sync", func(t *testing.T) {
		f := newFakeAWS(t)
		f.pending = 1 << 30
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		if err := f.zone().SetTXT(ctx, name, "v"); err == nil {
			t.Error("no error")
		}
	})
}
