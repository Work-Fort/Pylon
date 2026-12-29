// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/charmbracelet/log"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// readAdminProto strictly decodes the request body into m, so that a misspelt
// key is an error, answering 400 on failure.
func readAdminProto(w http.ResponseWriter, r *http.Request, m proto.Message) bool {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBody))
	if err == nil {
		err = protojson.Unmarshal(body, m)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return false
	}
	return true
}

// writeProbe answers with a probe's outcome. Unlike writeProto it writes empty
// fields too, so that ws_paths of a manifest is always a list.
func writeProbe(w http.ResponseWriter, res *pylonv1.ProbeServiceResponse) {
	raw, err := protojson.MarshalOptions{UseProtoNames: true, EmitDefaultValues: true}.Marshal(res)
	var body bytes.Buffer
	if err == nil {
		err = json.Compact(&body, raw) // protojson varies its whitespace
	}
	if err != nil {
		log.Error("encode response", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeRawJSON(w, http.StatusOK, body.Bytes())
}

// validText replaces invalid UTF-8, which Proto strings can't hold.
func validText(s string) string { return strings.ToValidUTF8(s, "\uFFFD") }

// optional returns nil for an empty string.
func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// protoList converts every element of list.
func protoList[T, P any](list []T, convert func(T) P) []P {
	out := make([]P, len(list))
	for i, v := range list {
		out[i] = convert(v)
	}
	return out
}

func protoService(s domain.ServiceRecord) *pylonv1.ServiceRecord {
	return &pylonv1.ServiceRecord{
		Id:           s.ID,
		Name:         s.Name,
		Url:          s.URL,
		ProbeUrl:     s.ProbeURL,
		HealthPath:   s.HealthPath,
		Label:        s.Label,
		Route:        s.Route,
		Display:      s.Display,
		CommandsPath: s.CommandsPath,
		CreatedAt:    timestamppb.New(s.CreatedAt),
		UpdatedAt:    timestamppb.New(s.UpdatedAt),
	}
}

func protoProbe(res domain.ProbeResult) *pylonv1.ProbeServiceResponse {
	out := &pylonv1.ProbeServiceResponse{
		ProbeUrl:  res.ProbeURL,
		Connected: res.Connected,
		Ui:        res.UI,
		Error:     optional(validText(res.Error)),
	}
	if res.StatusCode != 0 {
		out.StatusCode = proto.Uint32(uint32(res.StatusCode))
	}
	if res.HasManifest {
		out.Manifest = protoManifest(res.Manifest)
	}
	return out
}

func protoManifest(m domain.HealthManifest) *commonv1.ServiceManifest {
	return &commonv1.ServiceManifest{
		Name:                m.Name,
		Label:               m.Label,
		Route:               m.Route,
		SetupMode:           m.SetupMode,
		AdminOnly:           m.AdminOnly,
		Display:             m.Display,
		WsPaths:             m.WSPaths,
		NotificationPath:    m.NotificationPath,
		Version:             optional(m.Version),
		UiHash:              optional(m.UIHash),
		CommandsPath:        optional(m.CommandsPath),
		NotificationSounds:  m.NotificationSounds,
		Capabilities:        m.Capabilities,
		CapabilityBasePaths: m.CapabilityBasePaths,
		EntityPrefixes:      m.EntityPrefixes,
		Icon:                m.Icon,
	}
}

func protoGrant(g domain.Grant) *pylonv1.PolicyGrant {
	return &pylonv1.PolicyGrant{
		Id:            g.ID,
		PrincipalType: g.PrincipalType,
		Principal:     g.Principal,
		Role:          g.Role,
		CreatedAt:     timestamppb.New(g.CreatedAt),
	}
}

func protoPrincipal(p domain.PrincipalRef) *pylonv1.PolicyPrincipal {
	return &pylonv1.PolicyPrincipal{PrincipalType: p.Type, Principal: p.Principal}
}

func protoGroupMember(m domain.GroupMember) *pylonv1.PolicyGroupMember {
	return &pylonv1.PolicyGroupMember{
		Group:         validText(m.Group), // from a request path
		PrincipalType: m.PrincipalType,
		Principal:     m.Principal,
		CreatedAt:     timestamppb.New(m.CreatedAt),
	}
}

func protoAdminEndpoint(e domain.Endpoint) *pylonv1.AdminEndpoint {
	return &pylonv1.AdminEndpoint{
		Id:        e.ID,
		ProjectId: e.ProjectID,
		Url:       e.URL,
		CreatedAt: timestamppb.New(e.CreatedAt),
	}
}
