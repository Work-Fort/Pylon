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

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	pylonv1 "github.com/Work-Fort/Proto/gen/go/workfort/pylon/v1"
	"google.golang.org/protobuf/proto"
)

// The management API below requires the operator role. Only granting and revoking
// super_admin, also through the members of a group that has it, requires the
// super_admin role. SetFortIcon and DeleteFortIcon need only the fort_icon role,
// and GetCertificateRenewal and PutCertificateRenewal only the certificate_renewal
// role. None of them allows anything else here. Authenticate with a bearer JWT, or pass an
// empty token and a client-certificate transport via WithHTTPClient.

// ServiceRecords lists the configured service catalog.
func (c *Client) ServiceRecords(ctx context.Context) ([]ServiceRecord, error) {
	var out pylonv1.ListServiceRecordsResponse
	if err := c.doProto(ctx, http.MethodGet, "/api/admin/services", nil, &out); err != nil {
		return nil, err
	}
	return convertAll(out.GetServices(), serviceRecordOf), nil
}

// ServiceRecord returns one configured service.
func (c *Client) ServiceRecord(ctx context.Context, id string) (*ServiceRecord, error) {
	return c.serviceRecord(ctx, http.MethodGet, "/api/admin/services/"+url.PathEscape(id), nil)
}

func (c *Client) serviceRecord(ctx context.Context, method, path string, in proto.Message) (*ServiceRecord, error) {
	var out pylonv1.ServiceRecord
	if err := c.doProto(ctx, method, path, in, &out); err != nil {
		return nil, err
	}
	rec := serviceRecordOf(&out)
	return &rec, nil
}

// CreateService adds a service to the catalog.
func (c *Client) CreateService(ctx context.Context, spec ServiceSpec) (*ServiceRecord, error) {
	return c.serviceRecord(ctx, http.MethodPost, "/api/admin/services", spec.proto())
}

// UpdateService replaces every field of a configured service.
func (c *Client) UpdateService(ctx context.Context, id string, spec ServiceSpec) (*ServiceRecord, error) {
	return c.serviceRecord(ctx, http.MethodPut, "/api/admin/services/"+url.PathEscape(id), spec.proto())
}

// CreateServiceWait is CreateService, but Pylon probes the new service once
// before answering so it is already listed by Services. The service is created
// even when the probe fails; it is then listed as disconnected.
func (c *Client) CreateServiceWait(ctx context.Context, spec ServiceSpec) (*ServiceRecord, error) {
	return c.serviceRecord(ctx, http.MethodPost, "/api/admin/services?wait=true", spec.proto())
}

// UpdateServiceWait is UpdateService, but Pylon probes the service once before
// answering so Services reflects the change immediately.
func (c *Client) UpdateServiceWait(ctx context.Context, id string, spec ServiceSpec) (*ServiceRecord, error) {
	return c.serviceRecord(ctx, http.MethodPut, "/api/admin/services/"+url.PathEscape(id)+"?wait=true", spec.proto())
}

// ProbeService probes a prospective service once without changing the catalog.
// An unreachable or unhealthy service is not an error: inspect the result.
func (c *Client) ProbeService(ctx context.Context, spec ServiceProbeSpec) (*ServiceProbeResult, error) {
	in := &pylonv1.ProbeServiceRequest{Url: spec.URL, ProbeUrl: spec.ProbeURL, HealthPath: spec.HealthPath}
	var out pylonv1.ProbeServiceResponse
	if err := c.doProto(ctx, http.MethodPost, "/api/admin/services/probe", in, &out); err != nil {
		return nil, err
	}
	return probeResultOf(&out), nil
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
	return c.settings(ctx, http.MethodPatch, patch)
}

func (c *Client) settings(ctx context.Context, method string, in proto.Message) (*pylonv1.Settings, error) {
	out := new(pylonv1.Settings)
	if err := c.doProto(ctx, method, "/api/admin/settings", in, out); err != nil {
		return nil, err
	}
	return out, nil
}

// Settings returns the runtime settings that the Settings type has.
//
// Deprecated: Use GetSettings, which returns all settings.
func (c *Client) Settings(ctx context.Context) (*Settings, error) {
	out, err := c.GetSettings(ctx)
	if err != nil {
		return nil, err
	}
	return settingsOf(out), nil
}

// UpdateSettings changes the non-nil fields of patch.
//
// Deprecated: Use PatchSettings, which can change all settings.
func (c *Client) UpdateSettings(ctx context.Context, patch SettingsPatch) (*Settings, error) {
	out, err := c.PatchSettings(ctx, &pylonv1.PatchSettingsRequest{
		FortName: patch.FortName, PollInterval: patch.PollInterval, ProbeTimeout: patch.ProbeTimeout,
	})
	if err != nil {
		return nil, err
	}
	return settingsOf(out), nil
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

const certificateRenewalPath = "/api/admin/certificate-renewal"

// GetCertificateRenewal returns how to renew the fort's CA certificates, or
// ErrNotFound when it isn't configured.
func (c *Client) GetCertificateRenewal(ctx context.Context) (*commonv1.CertificateRenewalDescriptor, error) {
	return c.certificateRenewal(ctx, http.MethodGet, nil)
}

// PutCertificateRenewal creates or replaces the whole descriptor and returns what
// is stored. Every caller signed in to the fort can read it. An invalid one is
// ErrInvalid and changes nothing.
func (c *Client) PutCertificateRenewal(ctx context.Context, descriptor *commonv1.CertificateRenewalDescriptor) (*commonv1.CertificateRenewalDescriptor, error) {
	return c.certificateRenewal(ctx, http.MethodPut, descriptor)
}

func (c *Client) certificateRenewal(ctx context.Context, method string, in proto.Message) (*commonv1.CertificateRenewalDescriptor, error) {
	out := new(commonv1.CertificateRenewalDescriptor)
	if err := c.doProto(ctx, method, certificateRenewalPath, in, out); err != nil {
		return nil, err
	}
	return out, nil
}

// DeleteCertificateRenewal removes the descriptor. It returns ErrNotFound when
// there is none.
func (c *Client) DeleteCertificateRenewal(ctx context.Context) error {
	return c.do(ctx, http.MethodDelete, certificateRenewalPath, nil, nil)
}

// PolicyGrants lists role grants and the permanent super admins.
func (c *Client) PolicyGrants(ctx context.Context) (*PolicyGrants, error) {
	var out pylonv1.ListPolicyGrantsResponse
	if err := c.doProto(ctx, http.MethodGet, "/api/admin/policy/grants", nil, &out); err != nil {
		return nil, err
	}
	return &PolicyGrants{
		Grants:          convertAll(out.GetGrants(), grantOf),
		BootstrapAdmins: convertAll(out.GetBootstrapAdmins(), principalOf),
	}, nil
}

// CreatePolicyGrant grants a role to a principal.
func (c *Client) CreatePolicyGrant(ctx context.Context, principalType, principal, role string) (*Grant, error) {
	in := &pylonv1.CreatePolicyGrantRequest{PrincipalType: principalType, Principal: principal, Role: role}
	var out pylonv1.PolicyGrant
	if err := c.doProto(ctx, http.MethodPost, "/api/admin/policy/grants", in, &out); err != nil {
		return nil, err
	}
	grant := grantOf(&out)
	return &grant, nil
}

// DeletePolicyGrant revokes a grant.
func (c *Client) DeletePolicyGrant(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/api/admin/policy/grants/"+url.PathEscape(id), nil, nil)
}

// PolicyGroupMembers lists locally managed group memberships.
func (c *Client) PolicyGroupMembers(ctx context.Context) ([]GroupMember, error) {
	var out pylonv1.ListPolicyGroupMembersResponse
	if err := c.doProto(ctx, http.MethodGet, "/api/admin/policy/groups", nil, &out); err != nil {
		return nil, err
	}
	return convertAll(out.GetMembers(), groupMemberOf), nil
}

// AddPolicyGroupMember adds a user or mtls principal to a group.
func (c *Client) AddPolicyGroupMember(ctx context.Context, group, principalType, principal string) (*GroupMember, error) {
	in := &pylonv1.AddPolicyGroupMemberRequest{PrincipalType: principalType, Principal: principal}
	var out pylonv1.PolicyGroupMember
	if err := c.doProto(ctx, http.MethodPost, "/api/admin/policy/groups/"+url.PathEscape(group)+"/members", in, &out); err != nil {
		return nil, err
	}
	member := groupMemberOf(&out)
	return &member, nil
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
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
	}
	resp, err := c.send(ctx, method, path, "application/json", "application/json", body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out == nil || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

// send performs an authenticated request and returns the answer if its status is
// 2xx. The caller closes its body. A nil body sends none.
func (c *Client) send(ctx context.Context, method, path, accept, contentType string, body []byte) (*http.Response, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", accept)
	if body != nil {
		req.Header.Set("Content-Type", contentType)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("pylon request failed: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		defer resp.Body.Close()
		return nil, decodeAPIError(resp)
	}
	return resp, nil
}
