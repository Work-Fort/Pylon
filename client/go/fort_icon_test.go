// SPDX-License-Identifier: Apache-2.0
package client_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/proto"

	client "github.com/Work-Fort/Pylon/client/go"
)

func TestFortIconRequests(t *testing.T) {
	var request, body string
	status, reply := http.StatusOK, ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		request, body = r.Method+" "+r.URL.RequestURI()+" "+r.Header.Get("Authorization"), string(raw)
		w.WriteHeader(status)
		io.WriteString(w, reply)
	}))
	defer srv.Close()
	ctx := context.Background()
	c := client.New(srv.URL, "tok")

	const info = `{"sha256":"ab","sizes":[16,24],"can_edit":true,"later":1}`
	want := &pylonv1.FortIconInfo{Sha256: proto.String("ab"), Sizes: []uint32{16, 24}, CanEdit: true}

	reply = `{"services":[],"fort_icon":` + info + `}`
	if got, err := c.FortIcon(ctx); err != nil || !proto.Equal(got, want) || request != "GET /api/services Bearer tok" {
		t.Errorf("FortIcon = %v, %v (%s)", got, err, request)
	}
	reply = `{"services":[],"fort_icon":{}}`
	if got, err := c.FortIcon(ctx); err != nil || got == nil || got.Sha256 != nil || got.CanEdit {
		t.Errorf("FortIcon without an icon = %v, %v", got, err)
	}
	reply = `{"services":[]}`
	if got, err := c.FortIcon(ctx); err != nil || got != nil {
		t.Errorf("FortIcon of an old Pylon = %v, %v", got, err)
	}

	const picture = "\x89PNG\x00\xff"
	reply = picture
	if got, err := c.FortIconImage(ctx, 64); err != nil || string(got) != picture || request != "GET /api/fort-icon?size=64 Bearer tok" || body != "" {
		t.Errorf("FortIconImage = %q, %v (%s %q)", got, err, request, body)
	}
	reply = info
	if got, err := c.SetFortIcon(ctx, []byte(picture)); err != nil || !proto.Equal(got, want) || request != "PUT /api/fort-icon Bearer tok" || body != picture {
		t.Errorf("SetFortIcon = %v, %v (%s %q)", got, err, request, body)
	}
	status, reply = http.StatusNoContent, ""
	if err := c.DeleteFortIcon(ctx); err != nil || request != "DELETE /api/fort-icon Bearer tok" || body != "" {
		t.Errorf("DeleteFortIcon = %v (%s %q)", err, request, body)
	}

	for code, want := range map[int]error{400: client.ErrInvalid, 401: client.ErrUnauthorized, 403: client.ErrForbidden, 404: client.ErrNotFound, 413: client.ErrTooLarge} {
		status, reply = code, `{"error":"no"}`
		if got, err := c.FortIcon(ctx); got != nil || !errors.Is(err, want) {
			t.Errorf("icon, status %d: %v, %v", code, got, err)
		}
		if got, err := c.FortIconImage(ctx, 1); got != nil || !errors.Is(err, want) {
			t.Errorf("image, status %d: %q, %v", code, got, err)
		}
		if got, err := c.SetFortIcon(ctx, nil); got != nil || !errors.Is(err, want) {
			t.Errorf("set, status %d: %v, %v", code, got, err)
		}
		if err := c.DeleteFortIcon(ctx); !errors.Is(err, want) {
			t.Errorf("delete, status %d: %v", code, err)
		}
	}
}
