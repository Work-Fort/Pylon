// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/proto"
)

// Callers move to the generated writers one at a time, so a request must read
// the same in every JSON form that the shared contract allows.
func TestReadProtoAcceptsEveryWireForm(t *testing.T) {
	want := &pylonv1.UpdateRouteRequest{BaseRevision: 7, Route: &pylonv1.Route{ProjectId: "prj"}}
	for name, body := range map[string]string{
		"int64 as a number":  `{"base_revision":7,"route":{"project_id":"prj"}}`,
		"int64 as a string":  `{"base_revision":"7","route":{"project_id":"prj"}}`,
		"json_name keys":     `{"baseRevision":"7","route":{"projectId":"prj"}}`,
		"defaults spelt out": `{"id":"","base_revision":7,"route":{"project_id":"prj","revision":0}}`,
		"unknown fields":     `{"base_revision":7,"route":{"project_id":"prj"},"later":true}`,
	} {
		t.Run(name, func(t *testing.T) {
			rr := httptest.NewRecorder()
			var got pylonv1.UpdateRouteRequest
			if !readProto(rr, httptest.NewRequest(http.MethodPatch, "/v1/routes/r", strings.NewReader(body)), &got) {
				t.Fatalf("refused with %d: %s", rr.Code, rr.Body)
			}
			if !proto.Equal(&got, want) {
				t.Errorf("got %v, want %v", &got, want)
			}
		})
	}
}
