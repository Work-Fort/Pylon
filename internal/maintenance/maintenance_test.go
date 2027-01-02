// SPDX-License-Identifier: Apache-2.0
package maintenance_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/maintenance"
	"github.com/Work-Fort/Pylon/internal/noticetest"
)

func verifier(t *testing.T, fortID string, keys ...domain.MaintenanceNoticeKey) *maintenance.Verifier {
	t.Helper()
	v, err := maintenance.New(fortID, keys)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// The vectors "publish" and "no-domain-prefix" of Proto's
// contract-tests/pylon_maintenance_notices_v1.json.
func TestVerifiesTheContractVector(t *testing.T) {
	const (
		public  = "WEkMsZQq3pBUpuppYEoCjasn/uEa6LjJFwP3scMv7NY="
		payload = `{"version":1,"key_id":"ops-2027-01","issuer":"example-operations","fort_id":"fort-example","notice_id":"rollout-0102","revision":"3","action":"MAINTENANCE_NOTICE_ACTION_PUBLISH","kind":"MAINTENANCE_NOTICE_KIND_SCHEDULED_ROLLOUT","severity":"MAINTENANCE_NOTICE_SEVERITY_INFO","title":"Planned update tonight","body":"The Fort restarts once. Running work continues after it.","starts_at":"2027-01-02T22:00:00Z","ends_at":"2027-01-02T22:30:00Z","published_at":"2027-01-02T09:00:00Z","expires_at":"2027-01-02T23:00:00Z"}`
		good    = "YudhJFrscuwyF27qNYasVTMDjP9o6u5CnjkQzxvDdAaOnQwSTCn3rM48d6JC6C+28wlVp75WrPf+hlS20mLGDw=="
		bare    = "ZrDO2EOJsjSzOD2TwrIp2nPsbpiANzOvmGwg4f2dPTcknNkdaPzho5fQvsNT+7xL3E8mUGtbnJiECT1mSrSEAQ=="
	)
	decode := func(s string) []byte {
		raw, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	v := verifier(t, "fort-example", domain.MaintenanceNoticeKey{KeyID: "ops-2027-01", Issuer: "example-operations", PublicKey: decode(public)})
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	in := &pylonv1.SignedMaintenanceNotice{KeyId: "ops-2027-01", Payload: []byte(payload), Signature: decode(good)}
	got, err := v.Verify("rollout-0102", in, now)
	want := domain.MaintenanceNotice{
		ID: "rollout-0102", Issuer: "example-operations", Revision: 3,
		Kind: "MAINTENANCE_NOTICE_KIND_SCHEDULED_ROLLOUT", Severity: "MAINTENANCE_NOTICE_SEVERITY_INFO",
		Title: "Planned update tonight", Body: "The Fort restarts once. Running work continues after it.",
		StartsAt: now.Add(10 * time.Hour), EndsAt: now.Add(10*time.Hour + 30*time.Minute),
		PublishedAt: now.Add(-3 * time.Hour), ExpiresAt: now.Add(11 * time.Hour),
	}
	if err != nil || got.Revoked || got.MaintenanceNotice != want || len(got.PayloadSHA256) != 64 {
		t.Errorf("got %+v, %v; want %+v", got, err, want)
	}

	var untrusted maintenance.UntrustedError
	for name, change := range map[string]func(*pylonv1.SignedMaintenanceNotice){
		"without the prefix": func(n *pylonv1.SignedMaintenanceNotice) { n.Signature = decode(bare) },
		"short signature":    func(n *pylonv1.SignedMaintenanceNotice) { n.Signature = n.Signature[:63] },
		"no signature":       func(n *pylonv1.SignedMaintenanceNotice) { n.Signature = nil },
		"other white space":  func(n *pylonv1.SignedMaintenanceNotice) { n.Payload = append(n.Payload, '\n') },
		"unknown key":        func(n *pylonv1.SignedMaintenanceNotice) { n.KeyId = "ops-2026" },
	} {
		in := &pylonv1.SignedMaintenanceNotice{KeyId: "ops-2027-01", Payload: []byte(payload), Signature: decode(good)}
		change(in)
		if got, err := v.Verify("rollout-0102", in, now); !errors.As(err, &untrusted) || got != (domain.MaintenanceNoticeChange{}) {
			t.Errorf("%s: %+v, %v; want an UntrustedError", name, got, err)
		}
	}
}

func TestVerifyChecksThePayload(t *testing.T) {
	type payload = pylonv1.MaintenanceNoticePayload
	signer, everywhere := noticetest.NewSigner(t, "k1", "ops"), noticetest.NewSigner(t, "k2", "ops")
	everywhere.AllowWildcard = true
	v := verifier(t, noticetest.FortID, signer.MaintenanceNoticeKey, everywhere.MaintenanceNoticeKey)
	check := func(name string, in *pylonv1.SignedMaintenanceNotice, want string) {
		t.Helper()
		got, err := v.Verify("n", in, time.Now())
		if want == "" && err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if want != "" && (err == nil || !strings.Contains(err.Error(), want) || got != (domain.MaintenanceNoticeChange{})) {
			t.Errorf("%s: %+v, %v; want an error with %q", name, got, err, want)
		}
	}
	for name, tc := range map[string]struct {
		change func(*payload)
		want   string // "" if it is valid
	}{
		"as it is":               {func(*payload) {}, ""},
		"no times of the work":   {func(p *payload) { p.StartsAt, p.EndsAt = nil, nil }, ""},
		"starts when it ends":    {func(p *payload) { p.EndsAt = p.StartsAt }, ""},
		"longest texts":          {func(p *payload) { p.Title, p.Body = strings.Repeat("é", 120), strings.Repeat("語", 500) }, ""},
		"other scripts":          {func(p *payload) { p.Title = "صيانة 🛠️ <b>" }, ""},
		"version":                {func(p *payload) { p.Version = 2 }, "version"},
		"no version":             {func(p *payload) { p.Version = 0 }, "version"},
		"issuer":                 {func(p *payload) { p.Issuer = "partner" }, "issuer"},
		"other fort":             {func(p *payload) { p.FortId = "fort-2" }, "another fort"},
		"no fort":                {func(p *payload) { p.FortId = "" }, "another fort"},
		"every fort":             {func(p *payload) { p.FortId = "*" }, "every fort"},
		"other ID":               {func(p *payload) { p.NoticeId = "m" }, "notice_id"},
		"no revision":            {func(p *payload) { p.Revision = 0 }, "revision"},
		"no action":              {func(p *payload) { p.Action = 0 }, "action"},
		"unknown action":         {func(p *payload) { p.Action = 9 }, "action"},
		"no kind":                {func(p *payload) { p.Kind = 0 }, "kind"},
		"unknown kind":           {func(p *payload) { p.Kind = 9 }, "kind"},
		"no severity":            {func(p *payload) { p.Severity = 0 }, "severity"},
		"unknown severity":       {func(p *payload) { p.Severity = 9 }, "severity"},
		"no title":               {func(p *payload) { p.Title = " " }, "title is required"},
		"long title":             {func(p *payload) { p.Title = strings.Repeat("é", 121) }, "title must have at most 120"},
		"title of two lines":     {func(p *payload) { p.Title = "a\nb" }, "U+000A"},
		"no body":                {func(p *payload) { p.Body = "\n" }, "body is required"},
		"long body":              {func(p *payload) { p.Body = strings.Repeat("x", 501) }, "body must have at most 500"},
		"no published_at":        {func(p *payload) { p.PublishedAt = nil }, "published_at"},
		"no expires_at":          {func(p *payload) { p.ExpiresAt = nil }, "expires_at"},
		"expired":                {func(p *payload) { p.ExpiresAt = timestamppb.Now() }, "expires_at must be in the future"},
		"ends before it starts":  {func(p *payload) { p.EndsAt = timestamppb.New(p.StartsAt.AsTime().Add(-1)) }, "ends_at"},
		"revocation with a text": {func(p *payload) { p.Action = pylonv1.MaintenanceNoticeAction_MAINTENANCE_NOTICE_ACTION_REVOKE }, "a revocation must not have"},
	} {
		p := noticetest.Publish("n", 1)
		tc.change(p)
		check(name, signer.Sign(signer.Payload(t, p)), tc.want)
	}
	for _, r := range "\x00\t\r\x1b\x7f\u0085\u00ad\u061c\u200b\u200d\u200e\u200f\u2028\u2029\u202a\u202e\u2060\u2066\u2069\u3164\ufeff\U000e0041" {
		for _, field := range []func(*payload) *string{func(p *payload) *string { return &p.Title }, func(p *payload) *string { return &p.Body }} {
			p := noticetest.Publish("n", 1)
			*field(p) += string(r) + "x"
			check(string(r), signer.Sign(signer.Payload(t, p)), "must be plain text")
		}
	}

	p := noticetest.Publish("n", 1)
	p.FortId = "*"
	check("every fort with allow_wildcard", everywhere.Sign(everywhere.Payload(t, p)), "")
	late := noticetest.Revoke("n", 1)
	late.ExpiresAt = timestamppb.New(time.Now().Add(-time.Hour))
	check("revocation after its expiry", signer.Sign(signer.Payload(t, late)), "")

	raw := signer.Payload(t, noticetest.Publish("n", 1))
	check("unknown field", signer.Sign(append([]byte(`{"details_url":"https://x.example",`), raw[1:]...)), "details_url")
	check("same field twice", signer.Sign(append([]byte(`{"version":1,`), raw[1:]...)), "invalid payload")
	check("trailing data", signer.Sign(append(bytes.Clone(raw), "{}"...)), "invalid payload")
	check("invalid UTF-8", signer.Sign(bytes.Replace(raw, []byte("Planned"), []byte("\xff"), 1)), "invalid payload")
	check("no payload", signer.Sign(nil), "payload must have")
	padding := func(size int) []byte { return append(bytes.Repeat([]byte(" "), size-len(raw)), raw...) }
	check("largest payload", signer.Sign(padding(16<<10)), "")
	check("too large", signer.Sign(padding(16<<10+1)), "payload must have")
	// The envelope names one key, and the signed payload another one.
	swapped := signer.Sign(signer.Payload(t, noticetest.Publish("n", 1)))
	swapped.KeyId = everywhere.KeyID
	check("signed by another key", swapped, "signature")
	check("payload of another key", everywhere.Sign(signer.Payload(t, noticetest.Publish("n", 1))), "key_id of the payload")

	for _, id := range []string{"", "-n", ".n", "a b", "é", strings.Repeat("n", 129)} {
		if _, err := v.Verify(id, signer.Sign(signer.Payload(t, noticetest.Publish(id, 1))), time.Now()); err == nil {
			t.Errorf("accepted the ID %q", id)
		}
	}
	noFort := verifier(t, "", signer.MaintenanceNoticeKey, everywhere.MaintenanceNoticeKey)
	for _, fort := range []string{"", "*", noticetest.FortID} {
		p := noticetest.Publish("n", 1)
		p.FortId = fort
		if _, err := noFort.Verify("n", everywhere.Sign(everywhere.Payload(t, p)), time.Now()); !errors.Is(err, maintenance.ErrNoFortID) {
			t.Errorf("without a fort ID, a notice for %q: %v", fort, err)
		}
	}
}

func TestNewRefusesBadKeys(t *testing.T) {
	good := noticetest.NewSigner(t, "k1", "ops").MaintenanceNoticeKey
	with := func(change func(*domain.MaintenanceNoticeKey)) domain.MaintenanceNoticeKey {
		k := good
		change(&k)
		return k
	}
	for name, tc := range map[string]struct {
		fortID string
		keys   []domain.MaintenanceNoticeKey
	}{
		"every fort":         {"*", []domain.MaintenanceNoticeKey{good}},
		"every fort, no key": {"*", nil},
		"fort with a space":  {"fort ", nil},
		"same key ID":        {"f", []domain.MaintenanceNoticeKey{good, good}},
		"no key ID":          {"f", []domain.MaintenanceNoticeKey{with(func(k *domain.MaintenanceNoticeKey) { k.KeyID = "" })}},
		"no issuer":          {"f", []domain.MaintenanceNoticeKey{with(func(k *domain.MaintenanceNoticeKey) { k.Issuer = "" })}},
		"hidden in issuer":   {"f", []domain.MaintenanceNoticeKey{with(func(k *domain.MaintenanceNoticeKey) { k.Issuer = "op\u202es" })}},
		"short key":          {"f", []domain.MaintenanceNoticeKey{with(func(k *domain.MaintenanceNoticeKey) { k.PublicKey = k.PublicKey[:31] })}},
		"no key":             {"f", []domain.MaintenanceNoticeKey{with(func(k *domain.MaintenanceNoticeKey) { k.PublicKey = nil })}},
		"zero key":           {"f", []domain.MaintenanceNoticeKey{with(func(k *domain.MaintenanceNoticeKey) { k.PublicKey = make(ed25519.PublicKey, 32) })}},
	} {
		if v, err := maintenance.New(tc.fortID, tc.keys); err == nil || v != nil {
			t.Errorf("%s: %v, %v; want an error", name, v, err)
		}
	}
	if v, err := maintenance.New("f", nil); v != nil || err != nil {
		t.Errorf("without keys: %v, %v; want nil", v, err)
	}
}

// The helper of the tests signs what a signer with wire.Marshal would.
func TestSignerSendsWireJSON(t *testing.T) {
	var in pylonv1.SignedMaintenanceNotice
	if err := wire.Unmarshal([]byte(noticetest.NewSigner(t, "k", "ops").Body(t, noticetest.Revoke("n", 1))), &in); err != nil || in.GetKeyId() != "k" || len(in.GetSignature()) != 64 {
		t.Errorf("%v, %v", &in, err)
	}
}
