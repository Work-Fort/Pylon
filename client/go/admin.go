// SPDX-License-Identifier: Apache-2.0
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"

	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"github.com/Work-Fort/Proto/wire"
)

// The management API below requires the operator role (services, settings, theme) or
// the super_admin role (policy). Authenticate with a bearer JWT, or pass an
// empty token and a client-certificate transport via WithHTTPClient.

// ServiceRecords lists the configured service catalog.
func (c *Client) ServiceRecords(ctx context.Context) ([]ServiceRecord, error) {
	var out struct {
		Services []ServiceRecord `json:"services"`
	}
	err := c.do(ctx, http.MethodGet, "/api/admin/services", nil, &out)
	return out.Services, err
}

// ServiceRecord returns one configured service.
func (c *Client) ServiceRecord(ctx context.Context, id string) (*ServiceRecord, error) {
	out := new(ServiceRecord)
	if err := c.do(ctx, http.MethodGet, "/api/admin/services/"+url.PathEscape(id), nil, out); err != nil {
		return nil, err
	}
	return out, nil
}

// CreateService adds a service to the catalog.
func (c *Client) CreateService(ctx context.Context, spec ServiceSpec) (*ServiceRecord, error) {
	out := new(ServiceRecord)
	if err := c.do(ctx, http.MethodPost, "/api/admin/services", spec, out); err != nil {
		return nil, err
	}
	return out, nil
}

// UpdateService replaces every field of a configured service.
func (c *Client) UpdateService(ctx context.Context, id string, spec ServiceSpec) (*ServiceRecord, error) {
	out := new(ServiceRecord)
	if err := c.do(ctx, http.MethodPut, "/api/admin/services/"+url.PathEscape(id), spec, out); err != nil {
		return nil, err
	}
	return out, nil
}

// CreateServiceWait is CreateService, but Pylon probes the new service once
// before answering so it is already listed by Services. The service is created
// even when the probe fails; it is then listed as disconnected.
func (c *Client) CreateServiceWait(ctx context.Context, spec ServiceSpec) (*ServiceRecord, error) {
	out := new(ServiceRecord)
	if err := c.do(ctx, http.MethodPost, "/api/admin/services?wait=true", spec, out); err != nil {
		return nil, err
	}
	return out, nil
}

// UpdateServiceWait is UpdateService, but Pylon probes the service once before
// answering so Services reflects the change immediately.
func (c *Client) UpdateServiceWait(ctx context.Context, id string, spec ServiceSpec) (*ServiceRecord, error) {
	out := new(ServiceRecord)
	if err := c.do(ctx, http.MethodPut, "/api/admin/services/"+url.PathEscape(id)+"?wait=true", spec, out); err != nil {
		return nil, err
	}
	return out, nil
}

// ProbeService probes a prospective service once without changing the catalog.
// An unreachable or unhealthy service is not an error: inspect the result.
func (c *Client) ProbeService(ctx context.Context, spec ServiceProbeSpec) (*ServiceProbeResult, error) {
	out := new(ServiceProbeResult)
	if err := c.do(ctx, http.MethodPost, "/api/admin/services/probe", spec, out); err != nil {
		return nil, err
	}
	return out, nil
}

// DeleteService removes a service from the catalog.
func (c *Client) DeleteService(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/api/admin/services/"+url.PathEscape(id), nil, nil)
}

// GetSettings returns all runtime settings.
func (c *Client) GetSettings(ctx context.Context) (*pylonv1.Settings, error) {
	return c.settings(ctx, http.MethodGet, nil)
}

// PatchSettings changes the fields that are set in patch and returns all
// settings after the change. Absent fields are left unchanged. The address list
// is replaced as a whole: a non-nil RoutePrivateAddresses without addresses
// empties it.
func (c *Client) PatchSettings(ctx context.Context, patch *pylonv1.PatchSettingsRequest) (*pylonv1.Settings, error) {
	body, err := wire.Marshal(patch)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	return c.settings(ctx, http.MethodPatch, json.RawMessage(body))
}

func (c *Client) settings(ctx context.Context, method string, in any) (*pylonv1.Settings, error) {
	var raw json.RawMessage
	if err := c.do(ctx, method, "/api/admin/settings", in, &raw); err != nil {
		return nil, err
	}
	out := new(pylonv1.Settings)
	if err := wire.Unmarshal(raw, out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

// Settings returns the runtime settings that the Settings type has.
//
// Deprecated: Use GetSettings, which returns all settings.
func (c *Client) Settings(ctx context.Context) (*Settings, error) {
	out := new(Settings)
	if err := c.do(ctx, http.MethodGet, "/api/admin/settings", nil, out); err != nil {
		return nil, err
	}
	return out, nil
}

// UpdateSettings changes the non-nil fields of patch.
//
// Deprecated: Use PatchSettings, which can change all settings.
func (c *Client) UpdateSettings(ctx context.Context, patch SettingsPatch) (*Settings, error) {
	out := new(Settings)
	if err := c.do(ctx, http.MethodPatch, "/api/admin/settings", patch, out); err != nil {
		return nil, err
	}
	return out, nil
}

// Theme returns the fort-wide theme payload, or nil when none is set. Any
// authenticated caller may read it. Pylon never interprets the payload.
func (c *Client) Theme(ctx context.Context) (json.RawMessage, error) {
	return c.theme(ctx, "/api/theme")
}

// AdminTheme is Theme through the operator management API.
func (c *Client) AdminTheme(ctx context.Context) (json.RawMessage, error) {
	return c.theme(ctx, "/api/admin/theme")
}

func (c *Client) theme(ctx context.Context, path string) (json.RawMessage, error) {
	var out json.RawMessage
	if err := c.do(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// SetTheme replaces the fort-wide theme. The payload must be a single JSON
// object of at most 16 KiB; Pylon stores it compacted and returns it.
func (c *Client) SetTheme(ctx context.Context, theme json.RawMessage) (json.RawMessage, error) {
	var out json.RawMessage
	if err := c.do(ctx, http.MethodPut, "/api/admin/theme", theme, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// DeleteTheme clears the fort-wide theme. Clearing an unset theme succeeds.
func (c *Client) DeleteTheme(ctx context.Context) error {
	return c.do(ctx, http.MethodDelete, "/api/admin/theme", nil, nil)
}

// PolicyGrants lists role grants and the permanent super admins.
func (c *Client) PolicyGrants(ctx context.Context) (*PolicyGrants, error) {
	out := new(PolicyGrants)
	if err := c.do(ctx, http.MethodGet, "/api/admin/policy/grants", nil, out); err != nil {
		return nil, err
	}
	return out, nil
}

// CreatePolicyGrant grants a role to a principal.
func (c *Client) CreatePolicyGrant(ctx context.Context, principalType, principal, role string) (*Grant, error) {
	in := map[string]string{"principal_type": principalType, "principal": principal, "role": role}
	out := new(Grant)
	if err := c.do(ctx, http.MethodPost, "/api/admin/policy/grants", in, out); err != nil {
		return nil, err
	}
	return out, nil
}

// DeletePolicyGrant revokes a grant.
func (c *Client) DeletePolicyGrant(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/api/admin/policy/grants/"+url.PathEscape(id), nil, nil)
}

// PolicyGroupMembers lists locally managed group memberships.
func (c *Client) PolicyGroupMembers(ctx context.Context) ([]GroupMember, error) {
	var out struct {
		Members []GroupMember `json:"members"`
	}
	err := c.do(ctx, http.MethodGet, "/api/admin/policy/groups", nil, &out)
	return out.Members, err
}

// AddPolicyGroupMember adds a user or mtls principal to a group.
func (c *Client) AddPolicyGroupMember(ctx context.Context, group, principalType, principal string) (*GroupMember, error) {
	in := map[string]string{"principal_type": principalType, "principal": principal}
	out := new(GroupMember)
	if err := c.do(ctx, http.MethodPost, "/api/admin/policy/groups/"+url.PathEscape(group)+"/members", in, out); err != nil {
		return nil, err
	}
	return out, nil
}

// RemovePolicyGroupMember removes a principal from a group. An empty
// principalType removes it whatever its type.
func (c *Client) RemovePolicyGroupMember(ctx context.Context, group, principalType, principal string) error {
	path := "/api/admin/policy/groups/" + url.PathEscape(group) + "/members/" + url.PathEscape(principal)
	if principalType != "" {
		path += "?principal_type=" + url.QueryEscape(principalType)
	}
	return c.do(ctx, http.MethodDelete, path, nil, nil)
}

// do performs an authenticated JSON request. Any 2xx status is success; out is
// decoded when non-nil and the status is not 204 No Content.
func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		buf, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		body = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("pylon request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return decodeAPIError(resp)
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}
