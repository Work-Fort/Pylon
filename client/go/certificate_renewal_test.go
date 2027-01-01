// SPDX-License-Identifier: Apache-2.0
package client_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	"google.golang.org/protobuf/proto"

	client "github.com/Work-Fort/Pylon/client/go"
)

func TestCertificateRenewalRequests(t *testing.T) {
	var request, body string
	status, reply := http.StatusOK, ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		request, body = r.Method+" "+r.URL.RequestURI(), string(raw)
		w.WriteHeader(status)
		io.WriteString(w, reply)
	}))
	defer srv.Close()
	ctx := context.Background()
	c := client.New(srv.URL, "tok")

	const path = "/api/admin/certificate-renewal"
	const sent = `{"fort":"example","profiles":[{"name":"online","current_cert_der":"AQI=","max_validity_secs":"60"}]}`
	want := &commonv1.CertificateRenewalDescriptor{Fort: "example", Profiles: []*commonv1.CertificateRenewalProfileDescriptor{
		{Name: "online", CurrentCertDer: []byte{1, 2}, MaxValiditySecs: proto.Int64(60)},
	}}

	reply = `{"later":1,` + sent[1:] // a field that this client doesn't know yet
	if got, err := c.GetCertificateRenewal(ctx); err != nil || !proto.Equal(got, want) || request != "GET "+path || body != "" {
		t.Errorf("GetCertificateRenewal = %v, %v (%s %s)", got, err, request, body)
	}
	if got, err := c.PutCertificateRenewal(ctx, want); err != nil || !proto.Equal(got, want) || request != "PUT "+path || body != sent {
		t.Errorf("PutCertificateRenewal = %v, %v (%s %s)", got, err, request, body)
	}
	status, reply = http.StatusNoContent, ""
	if err := c.DeleteCertificateRenewal(ctx); err != nil || request != "DELETE "+path || body != "" {
		t.Errorf("DeleteCertificateRenewal = %v (%s %s)", err, request, body)
	}

	for code, want := range map[int]error{400: client.ErrInvalid, 403: client.ErrForbidden, 404: client.ErrNotFound} {
		status, reply = code, `{"error":"no"}`
		if got, err := c.GetCertificateRenewal(ctx); got != nil || !errors.Is(err, want) {
			t.Errorf("get, status %d: %v, %v", code, got, err)
		}
		if got, err := c.PutCertificateRenewal(ctx, nil); got != nil || !errors.Is(err, want) {
			t.Errorf("put, status %d: %v, %v", code, got, err)
		}
		if err := c.DeleteCertificateRenewal(ctx); !errors.Is(err, want) {
			t.Errorf("delete, status %d: %v", code, err)
		}
	}
}
