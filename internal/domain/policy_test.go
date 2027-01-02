// SPDX-License-Identifier: Apache-2.0
package domain_test

import (
	"testing"

	"github.com/Work-Fort/Pylon/internal/domain"
)

func TestResolveRole(t *testing.T) {
	oidc := func(name string, groups ...string) domain.Claims {
		return domain.Claims{AuthMethod: domain.AuthOIDC, Subject: "id-" + name, Username: name, Groups: groups}
	}
	cert := func(name string) domain.Claims {
		return domain.Claims{AuthMethod: domain.AuthMTLS, Subject: "mtls:" + name, Username: name}
	}
	bootstrap := []domain.PrincipalRef{
		domain.ParsePrincipalRef("root"),
		domain.ParsePrincipalRef("sub:id-owner"),
		domain.ParsePrincipalRef("mtls:breakglass"),
		domain.ParsePrincipalRef("group:admin"),
	}
	grants := []domain.Grant{
		{PrincipalType: "group", Principal: "agent-operations", Role: "operator"},
		{PrincipalType: "mtls", Principal: "deployer", Role: "operator"},
		{PrincipalType: "user", Principal: "carol", Role: "super_admin"},
		{PrincipalType: "user", Principal: "fay", Role: "fort_icon"},
		{PrincipalType: "mtls", Principal: "painter", Role: "fort_icon"},
		{PrincipalType: "mtls", Principal: "deployer", Role: "fort_icon"}, // after operator
		{PrincipalType: "user", Principal: "zoe", Role: "later"},          // of a newer version
	}
	grants = append(grants,
		domain.Grant{PrincipalType: "mtls", Principal: "renewer", Role: "certificate_renewal"},
		domain.Grant{PrincipalType: "group", Principal: "renewers", Role: "certificate_renewal"},
		domain.Grant{PrincipalType: "mtls", Principal: "notifier", Role: "maintenance_notice"},
		domain.Grant{PrincipalType: "group", Principal: "notifiers", Role: "maintenance_notice"},
	)
	members := []domain.GroupMember{{Group: "agent-operations", PrincipalType: "mtls", Principal: "infra"}}

	tests := []struct {
		name   string
		claims domain.Claims
		want   domain.Role
	}{
		{"bootstrap username", oidc("root"), domain.RoleSuperAdmin},
		{"bootstrap subject", oidc("owner"), domain.RoleSuperAdmin},
		{"bootstrap mtls", cert("breakglass"), domain.RoleSuperAdmin},
		{"bootstrap group", oidc("dan", "admin"), domain.RoleSuperAdmin},
		{"certificate named like a bootstrap user", cert("root"), domain.RoleNone},
		{"user named like a bootstrap certificate", oidc("breakglass"), domain.RoleNone},
		{"certificate named like a granted user", cert("carol"), domain.RoleNone},
		{"granted user", oidc("carol"), domain.RoleSuperAdmin},
		{"token group", oidc("erin", "agent-operations"), domain.RoleOperator},
		{"stored membership", cert("infra"), domain.RoleOperator},
		{"membership is type specific", oidc("infra"), domain.RoleNone},
		{"direct mtls grant", cert("deployer"), domain.RoleOperator},
		{"fort icon only", oidc("fay"), domain.RoleFortIcon},
		{"fort icon by certificate", cert("painter"), domain.RoleFortIcon},
		{"fort icon before operator", oidc("fay", "agent-operations"), domain.RoleOperator},
		{"certificate renewal only", cert("renewer"), domain.RoleCertificateRenewal},
		{"user named like the renewer", oidc("renewer"), domain.RoleNone},
		{"both narrow roles", oidc("fay", "renewers"), domain.RoleFortIcon | domain.RoleCertificateRenewal},
		{"certificate renewal and operator", oidc("erin", "renewers", "agent-operations"), domain.RoleOperator},
		{"certificate renewal and super admin", oidc("carol", "renewers"), domain.RoleSuperAdmin},
		{"maintenance notice only", cert("notifier"), domain.RoleMaintenanceNotice},
		{"maintenance notice and fort icon", oidc("fay", "notifiers"), domain.RoleFortIcon | domain.RoleMaintenanceNotice},
		{"maintenance notice and operator", oidc("erin", "notifiers", "agent-operations"), domain.RoleOperator},
		{"maintenance notice and super admin", oidc("carol", "notifiers"), domain.RoleSuperAdmin},
		{"unknown role", oidc("zoe"), domain.RoleNone},
		{"unknown", oidc("mallory"), domain.RoleNone},
		{"no auth method", domain.Claims{Username: "root", Groups: []string{"admin"}}, domain.RoleNone},
	}
	for _, tt := range tests {
		if got := domain.ResolveRole(tt.claims, bootstrap, grants, members); got != tt.want {
			t.Errorf("%s: role = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestRoleAllows(t *testing.T) {
	const both = domain.RoleFortIcon | domain.RoleCertificateRenewal
	required := []domain.Role{domain.RoleNone, domain.RoleFortIcon, domain.RoleCertificateRenewal, domain.RoleMaintenanceNotice, domain.RoleOperator, domain.RoleSuperAdmin}
	for _, tt := range []struct {
		name string
		role domain.Role
		want []bool // for each of required
	}{
		{"none", domain.RoleNone, []bool{true, false, false, false, false, false}},
		{"fort_icon", domain.RoleFortIcon, []bool{true, true, false, false, false, false}},
		{"certificate_renewal", domain.RoleCertificateRenewal, []bool{true, false, true, false, false, false}},
		{"maintenance_notice", domain.RoleMaintenanceNotice, []bool{true, false, false, true, false, false}},
		{"both narrow roles", both, []bool{true, true, true, false, false, false}},
		{"operator", domain.RoleOperator, []bool{true, true, true, true, true, false}},
		{"super_admin", domain.RoleSuperAdmin, []bool{true, true, true, true, true, true}},
	} {
		for i, req := range required {
			if got := tt.role.Allows(req); got != tt.want[i] {
				t.Errorf("%s allows %b = %v, want %v", tt.name, req, got, tt.want[i])
			}
		}
		if got := tt.role.SendsNoticesOnly(); got != (tt.role == domain.RoleMaintenanceNotice) {
			t.Errorf("%s: SendsNoticesOnly = %v", tt.name, got)
		}
	}
}

func TestParsePrincipalRef(t *testing.T) {
	for in, want := range map[string]domain.PrincipalRef{
		" root ":       {Type: "user", Principal: "root"},
		"user:root":    {Type: "user", Principal: "root"},
		"user: root":   {Type: "user", Principal: "root"},
		"user:":        {Type: "user"},
		"sub:id":       {Type: "user", Principal: "sub:id"},
		"user:sub:id":  {Type: "user", Principal: "sub:id"},
		"mtls:ci":      {Type: "mtls", Principal: "ci"},
		"group:admins": {Type: "group", Principal: "admins"},
	} {
		if got := domain.ParsePrincipalRef(in); got != want {
			t.Errorf("ParsePrincipalRef(%q) = %+v, want %+v", in, got, want)
		}
	}
}
