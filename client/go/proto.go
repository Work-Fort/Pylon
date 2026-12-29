// SPDX-License-Identifier: Apache-2.0
package client

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// doProto is do with the generated types as bodies. A nil in sends no body. A
// field that is missing from the answer is left empty, and one that this
// client doesn't know is ignored.
func (c *Client) doProto(ctx context.Context, method, path string, in, out proto.Message) error {
	var body any
	if in != nil {
		raw, err := wire.Marshal(in)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		body = json.RawMessage(raw)
	}
	var raw json.RawMessage
	if err := c.do(ctx, method, path, body, &raw); err != nil {
		return err
	}
	if err := wire.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

// convertAll converts every element of list. The result is never nil.
func convertAll[P, T any](list []P, convert func(P) T) []T {
	out := make([]T, len(list))
	for i, v := range list {
		out[i] = convert(v)
	}
	return out
}

// timeOf returns the zero time for a missing timestamp.
func timeOf(ts *timestamppb.Timestamp) time.Time {
	if ts == nil {
		return time.Time{}
	}
	return ts.AsTime()
}

func (s ServiceSpec) proto() *pylonv1.ServiceSpec {
	return &pylonv1.ServiceSpec{
		Name:         s.Name,
		Url:          s.URL,
		ProbeUrl:     s.ProbeURL,
		HealthPath:   s.HealthPath,
		Label:        s.Label,
		Route:        s.Route,
		Display:      s.Display,
		CommandsPath: s.CommandsPath,
	}
}

func serviceRecordOf(r *pylonv1.ServiceRecord) ServiceRecord {
	return ServiceRecord{
		ID: r.GetId(),
		ServiceSpec: ServiceSpec{
			Name:         r.GetName(),
			URL:          r.GetUrl(),
			ProbeURL:     r.GetProbeUrl(),
			HealthPath:   r.GetHealthPath(),
			Label:        r.GetLabel(),
			Route:        r.GetRoute(),
			Display:      r.GetDisplay(),
			CommandsPath: r.GetCommandsPath(),
		},
		CreatedAt: timeOf(r.GetCreatedAt()),
		UpdatedAt: timeOf(r.GetUpdatedAt()),
	}
}

func probeResultOf(r *pylonv1.ProbeServiceResponse) *ServiceProbeResult {
	return &ServiceProbeResult{
		ProbeURL:   r.GetProbeUrl(),
		Connected:  r.GetConnected(),
		UI:         r.GetUi(),
		StatusCode: int(r.GetStatusCode()),
		Manifest:   manifestOf(r.GetManifest()),
		Error:      r.GetError(),
	}
}

func manifestOf(m *commonv1.ServiceManifest) *HealthManifest {
	if m == nil {
		return nil
	}
	return &HealthManifest{
		Name:                m.GetName(),
		Label:               m.GetLabel(),
		Route:               m.GetRoute(),
		SetupMode:           m.GetSetupMode(),
		AdminOnly:           m.GetAdminOnly(),
		Display:             m.GetDisplay(),
		WSPaths:             m.GetWsPaths(),
		NotificationPath:    m.NotificationPath,
		Version:             m.GetVersion(),
		UIHash:              m.GetUiHash(),
		CommandsPath:        m.GetCommandsPath(),
		NotificationSounds:  m.GetNotificationSounds(),
		Capabilities:        m.GetCapabilities(),
		CapabilityBasePaths: m.GetCapabilityBasePaths(),
		EntityPrefixes:      m.GetEntityPrefixes(),
		Icon:                m.GetIcon(),
	}
}

func settingsOf(s *pylonv1.Settings) *Settings {
	return &Settings{FortName: s.GetFortName(), PollInterval: s.GetPollInterval(), ProbeTimeout: s.GetProbeTimeout()}
}

func grantOf(g *pylonv1.PolicyGrant) Grant {
	return Grant{
		ID:            g.GetId(),
		PrincipalType: g.GetPrincipalType(),
		Principal:     g.GetPrincipal(),
		Role:          g.GetRole(),
		CreatedAt:     timeOf(g.GetCreatedAt()),
	}
}

func principalOf(p *pylonv1.PolicyPrincipal) PrincipalRef {
	return PrincipalRef{PrincipalType: p.GetPrincipalType(), Principal: p.GetPrincipal()}
}

func groupMemberOf(m *pylonv1.PolicyGroupMember) GroupMember {
	return GroupMember{
		Group:         m.GetGroup(),
		PrincipalType: m.GetPrincipalType(),
		Principal:     m.GetPrincipal(),
		CreatedAt:     timeOf(m.GetCreatedAt()),
	}
}
