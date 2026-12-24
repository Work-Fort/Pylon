// SPDX-License-Identifier: Apache-2.0
package routes

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"slices"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// zoneID matches the ID of a Route 53 hosted zone.
var zoneID = regexp.MustCompile(`^[A-Z0-9]{1,32}$`)

// CheckHostSuffix refuses what can't be a granted or internal suffix.
func CheckHostSuffix(suffix string) error {
	if !IsHostSuffix(suffix) {
		return invalid("suffix", "%q is not a lowercase host name. Leave out a leading dot or *.", suffix)
	}
	return nil
}

// CheckHostGrant returns g as it is stored, with its sources sorted and without
// duplicates, or says what is wrong with it.
func CheckHostGrant(g domain.HostGrant) (domain.HostGrant, error) {
	if g.ProjectID == "" || len(g.ProjectID) > maxIDBytes {
		return g, invalid("project_id", "The project ID must have 1 to %d bytes.", maxIDBytes)
	}
	if err := CheckHostSuffix(g.Suffix); err != nil {
		return g, err
	}
	if len(g.Sources) == 0 {
		return g, invalid("sources", "A grant needs at least one certificate source: %s or %s.", domain.CertificateInternal, domain.CertificatePublic)
	}
	for i, s := range g.Sources {
		if s != domain.CertificateInternal && s != domain.CertificatePublic {
			return g, invalid(fmt.Sprintf("sources[%d]", i), "%q is not a certificate source. Use %s or %s.", s, domain.CertificateInternal, domain.CertificatePublic)
		}
	}
	g.Sources = slices.Compact(slices.Sorted(slices.Values(g.Sources)))
	return g, nil
}

// CheckCertificateSettings says what is wrong with settings as a whole. Fields
// of its errors are those of pylon.v1 CertificateSettings.
func CheckCertificateSettings(s domain.CertificateSettings) error {
	for _, d := range []struct{ field, name, url string }{
		{"internal_directory_url", "internal", s.InternalDirectory},
		{"public_directory_url", "public", s.PublicDirectory},
	} {
		if u, err := url.Parse(d.url); d.url != "" && (err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil) {
			return invalid(d.field, "The %s directory must be an https:// URL without user information.", d.name)
		}
	}
	if p := s.PublicDNSProvider; p != "" && p != domain.DNSProviderRoute53 {
		return invalid("public_dns_provider", "The public DNS provider %q is not %s.", p, domain.DNSProviderRoute53)
	}
	if s.PublicDNSZoneID != "" && !zoneID.MatchString(s.PublicDNSZoneID) {
		return invalid("public_dns_zone_id", "The public DNS zone ID must be the bare ID: capital letters and digits.")
	}
	if s.PublicDNSProvider != "" && s.PublicDNSZoneID == "" {
		return invalid("public_dns_zone_id", "A public DNS provider needs a public DNS zone ID.")
	}
	if n := s.PublicNamesPerWeek; n < 0 || int64(n) > math.MaxUint32 {
		return invalid("public_names_per_week", "The public names per week must be from 0 to %d.", uint32(math.MaxUint32))
	}
	return nil
}

func errSettingsOperator() *Error {
	return &Error{Code: CodeForbidden, Message: "Only operators can manage host names and certificate settings."}
}

func errSuperAdmin(what string) *Error {
	return &Error{Code: CodeForbidden, Message: "Only a super admin can " + what + "."}
}

// SuffixRemovalError turns an ExposedNamesError into the one callers see.
func SuffixRemovalError(err error) error {
	var exposed *domain.ExposedNamesError
	if errors.As(err, &exposed) {
		return invalid("suffix", "Project %s has a grant for %s with public certificates, which would publish names under %s. Take public away from that grant first.",
			exposed.Grant.ProjectID, exposed.Grant.Suffix, exposed.Suffix)
	}
	return err
}

// loosens says what in a change of settings only a super admin may do. Empty:
// nothing.
func loosens(from, to domain.CertificateSettings) string {
	switch {
	case to.PublicEnabled && !from.PublicEnabled:
		return "turn public certificates on"
	case to.PublicNamesPerWeek > from.PublicNamesPerWeek:
		return "raise the public names per week"
	case to.PublicDirectory != from.PublicDirectory:
		return "change the public directory"
	case to.InternalDirectory != from.InternalDirectory:
		return "change the internal directory"
	case to.PublicDNSProvider != from.PublicDNSProvider:
		return "change the public DNS provider"
	case to.PublicDNSZoneID != from.PublicDNSZoneID:
		return "change the public DNS zone ID"
	case from.CheckHTTPNames && !to.CheckHTTPNames:
		return "turn the check of plain http names off"
	}
	return ""
}

// ListHostGrants returns one page of the grants, only those of projectID unless
// it is empty, and the token of the next page. Only operators may.
func (g *Registry) ListHostGrants(ctx context.Context, projectID string, limit uint32, pageToken string, c Caller) ([]domain.HostGrant, string, error) {
	if !c.Operator {
		return nil, "", errSettingsOperator()
	}
	offset, ok := pageOffset(pageToken)
	if !ok {
		return nil, "", invalid("page_token", "page_token is not valid.")
	}
	all, err := g.store.ListHostGrants(ctx)
	if err != nil {
		return nil, "", err
	}
	if projectID != "" {
		all = slices.DeleteFunc(all, func(h domain.HostGrant) bool { return h.ProjectID != projectID })
	}
	list, next := page(all, offset, limit)
	return list, next, nil
}

// PutHostGrant adds a grant or replaces its sources, and applies that to the
// stored routes. Only operators may, and only a super admin may allow public
// certificates where the stored grant doesn't.
func (g *Registry) PutHostGrant(ctx context.Context, h domain.HostGrant, c Caller) (domain.HostGrant, error) {
	h, err := CheckHostGrant(h)
	if !c.Operator {
		err = errSettingsOperator()
	}
	if err != nil {
		return domain.HostGrant{}, err
	}
	err = g.changeNames(ctx, func() error {
		return g.store.PutHostGrant(ctx, h, func(stored []string) error {
			if !c.SuperAdmin && slices.Contains(h.Sources, domain.CertificatePublic) && !slices.Contains(stored, domain.CertificatePublic) {
				return errSuperAdmin("allow public certificates in a grant")
			}
			return nil
		})
	})
	if err != nil {
		return domain.HostGrant{}, err
	}
	return h, nil
}

// DeleteHostGrant takes a grant away. Routes that need it fail. Only operators
// may.
func (g *Registry) DeleteHostGrant(ctx context.Context, projectID, suffix string, c Caller) error {
	if !c.Operator {
		return errSettingsOperator()
	}
	err := g.changeNames(ctx, func() error { return g.store.DeleteHostGrant(ctx, projectID, suffix) })
	if errors.Is(err, domain.ErrNotFound) {
		return &Error{Code: CodeNotFound, Message: "No such grant."}
	}
	return err
}

// ListInternalSuffixes returns one page of the internal suffixes and the token
// of the next page. Only operators may.
func (g *Registry) ListInternalSuffixes(ctx context.Context, limit uint32, pageToken string, c Caller) ([]string, string, error) {
	if !c.Operator {
		return nil, "", errSettingsOperator()
	}
	offset, ok := pageOffset(pageToken)
	if !ok {
		return nil, "", invalid("page_token", "page_token is not valid.")
	}
	all, err := g.store.ListInternalSuffixes(ctx)
	if err != nil {
		return nil, "", err
	}
	list, next := page(all, offset, limit)
	return list, next, nil
}

// AddInternalSuffix marks a suffix as internal. Routes with public certificates
// under it fail. Only operators may.
func (g *Registry) AddInternalSuffix(ctx context.Context, suffix string, c Caller) error {
	if !c.Operator {
		return errSettingsOperator()
	}
	if err := CheckHostSuffix(suffix); err != nil {
		return err
	}
	return g.changeNames(ctx, func() error { return g.store.AddInternalSuffix(ctx, suffix) })
}

// DeleteInternalSuffix removes the mark, unless that lets a grant take public
// certificates for names under it. Only a super admin may.
func (g *Registry) DeleteInternalSuffix(ctx context.Context, suffix string, c Caller) error {
	if !c.Operator {
		return errSettingsOperator()
	}
	if !c.SuperAdmin {
		return errSuperAdmin("remove an internal suffix")
	}
	err := g.changeNames(ctx, func() error { return g.store.DeleteInternalSuffix(ctx, suffix) })
	if errors.Is(err, domain.ErrNotFound) {
		return &Error{Code: CodeNotFound, Message: "No such internal suffix."}
	}
	return SuffixRemovalError(err)
}

// CertificateSettings returns the settings. Only operators may read them.
func (g *Registry) CertificateSettings(ctx context.Context, c Caller) (domain.CertificateSettings, error) {
	if !c.Operator {
		return domain.CertificateSettings{}, errSettingsOperator()
	}
	return g.store.GetCertificateSettings(ctx)
}

// UpdateCertificateSettings applies change to the settings at baseRevision.
// Only operators may, and only a super admin may loosen the rules.
func (g *Registry) UpdateCertificateSettings(ctx context.Context, baseRevision int64, change func(*domain.CertificateSettings), c Caller) (domain.CertificateSettings, error) {
	if !c.Operator {
		return domain.CertificateSettings{}, errSettingsOperator()
	}
	var out domain.CertificateSettings
	err := g.changeNames(ctx, func() (err error) {
		out, err = g.store.UpdateCertificateSettings(ctx, func(s *domain.CertificateSettings) error {
			if baseRevision != s.Revision {
				return &Error{Code: CodeStaleRevision, Message: fmt.Sprintf("The settings are at revision %d.", s.Revision), Field: "base_revision"}
			}
			stored := *s
			change(s)
			if what := loosens(stored, *s); what != "" && !c.SuperAdmin {
				return errSuperAdmin(what)
			}
			return CheckCertificateSettings(*s)
		})
		return err
	})
	return out, err
}

// changeNames runs a write to what decides about host names and applies it to
// the stored routes.
func (g *Registry) changeNames(ctx context.Context, write func() error) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := write(); err != nil {
		return err
	}
	// The write committed: finish applying it even if the caller left.
	return g.reload(context.WithoutCancel(ctx))
}
