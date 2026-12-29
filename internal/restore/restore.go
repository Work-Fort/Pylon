// SPDX-License-Identifier: Apache-2.0

// Package restore works out how the addresses in a database that was restored
// at another place have to change. Only those that came from the startup
// configuration may, and only while they are still what it gave.
package restore

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/Work-Fort/Pylon/internal/applaunch"
	"github.com/Work-Fort/Pylon/internal/ceremony"
	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/routes"
)

// Service is a startup service of the restored fort. Key finds the record that
// was seeded from it. Name only helps to explain conflicts.
type Service struct {
	Key, Name, URL, ProbeURL string
}

// Mapping is what an operator verified about a database that doesn't say where
// its records came from: the record ID was seeded from the startup service Key,
// and still has the addresses URL and ProbeURL.
type Mapping struct {
	Key, ID, URL, ProbeURL string
}

// ParseMapping parses <seed_key>=<service_id>|<old_url>[|<old_probe_url>].
func ParseMapping(s string) (Mapping, error) {
	key, rest, _ := strings.Cut(s, "=")
	parts := strings.Split(rest, "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	m := Mapping{Key: strings.TrimSpace(key)}
	if len(parts) < 2 || len(parts) > 3 || m.Key == "" || parts[0] == "" || parts[1] == "" {
		return m, errors.New("must be <seed_key>=<service_id>|<old_url>[|<old_probe_url>]")
	}
	m.ID, m.URL = parts[0], parts[1]
	if len(parts) == 3 {
		m.ProbeURL = parts[2]
	}
	return m, nil
}

// Target is the startup configuration of the restored fort.
type Target struct {
	Services []Service
	// PublicURL is the new public_url, or empty to leave the setting alone.
	PublicURL string
	// IssuerURL is the sign-in issuer. It isn't stored, only checked. Optional.
	IssuerURL string

	Mappings []Mapping
	// OldPublicURL, if set, is what an operator verified the stored public_url
	// to be, when the database doesn't say that it was seeded.
	OldPublicURL *string
}

// Check reports what is wrong with t whatever the database holds.
func (t Target) Check() error {
	if len(t.Services) == 0 {
		return errors.New("no services: give those of the restored fort with PYLON_SERVICES or --services")
	}
	keys, urls := map[string]bool{}, map[string]bool{}
	for i, s := range t.Services {
		if s.Key == "" {
			return fmt.Errorf("services: entry %d has neither a name nor a seed key, so it can't be told which service it is", i+1)
		}
		if keys[s.Key] {
			return fmt.Errorf("services: %q is listed twice", s.Key)
		}
		if err := domain.CheckHTTPURL("url", s.URL); err != nil {
			return fmt.Errorf("services: %q: %w", s.Key, err)
		}
		if s.ProbeURL != "" {
			if err := domain.CheckHTTPURL("probe_url", s.ProbeURL); err != nil {
				return fmt.Errorf("services: %q: %w", s.Key, err)
			}
		}
		if urls[s.URL] {
			return fmt.Errorf("services: %q has the url of another service", s.Key)
		}
		keys[s.Key], urls[s.URL] = true, true
	}
	if t.PublicURL != "" {
		if err := domain.CheckPublicURL(t.PublicURL); err != nil {
			return err
		}
	} else if t.OldPublicURL != nil {
		return errors.New("--old-public-url needs a new public URL: set PYLON_PUBLIC_URL or --public-url")
	}
	if t.IssuerURL != "" {
		if err := domain.CheckHTTPURL("the OIDC issuer", t.IssuerURL); err != nil {
			return err
		}
	}
	mapped, ids := map[string]bool{}, map[string]bool{}
	for _, m := range t.Mappings {
		if !keys[m.Key] {
			return fmt.Errorf("--map: %q is not one of the given services", m.Key)
		}
		if mapped[m.Key] || ids[m.ID] {
			return fmt.Errorf("--map: %q or its service %s is mapped twice", m.Key, m.ID)
		}
		mapped[m.Key], ids[m.ID] = true, true
	}
	return nil
}

// Change is one address that changes.
type Change struct {
	Of       string // the service, or "settings"
	Field    string
	From, To string
}

// Report says what happens to the database. With Conflicts, nothing does.
type Report struct {
	Changes   []Change
	Unchanged []string
	Notes     []string
	Conflicts []string
}

func (r *Report) conflict(format string, args ...any) {
	r.Conflicts = append(r.Conflicts, fmt.Sprintf(format, args...))
}

func (r *Report) note(format string, args ...any) {
	r.Notes = append(r.Notes, fmt.Sprintf(format, args...))
}

func (r *Report) change(of, field, from, to string) {
	if from != to {
		r.Changes = append(r.Changes, Change{of, field, Redact(from), Redact(to)})
	}
}

// Redact hides a password in a URL. Startup services were never checked for one.
func Redact(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "(not a valid URL)"
	}
	return u.Redacted()
}

func describe(s domain.ServiceRecord) string {
	if s.Name == "" {
		return s.ID
	}
	return fmt.Sprintf("%s (%s)", s.ID, s.Name)
}

func addresses(url, probeURL string) string {
	if probeURL == "" {
		return Redact(url)
	}
	return Redact(url) + " probed at " + Redact(probeURL)
}

// Plan works out what to store in a database with the content of state. t has
// passed Check. The changes are only valid if the report has no conflicts.
func (t Target) Plan(state domain.RestoreState) (domain.RestoreChanges, Report) {
	p := planner{Target: t, state: state, services: slices.Clone(state.Services)}
	p.planServices()
	p.planPublicURL()
	// The checks below would only blame what the conflicts leave as it was.
	if len(p.report.Conflicts) == 0 {
		p.checkHosts()
	}
	return p.changes, p.report
}

type planner struct {
	Target
	state domain.RestoreState
	// services are all records as they will be.
	services []domain.ServiceRecord
	settings domain.Settings // as they will be

	changes domain.RestoreChanges
	report  Report
}

func (p *planner) planServices() {
	byKey := map[string][]int{}
	for i, s := range p.state.Services {
		if s.SeedKey != "" {
			byKey[s.SeedKey] = append(byKey[s.SeedKey], i)
		}
	}
	mapped := map[string]Mapping{} // by key
	taken := map[string]bool{}     // IDs
	for _, m := range p.Mappings {
		mapped[m.Key], taken[m.ID] = m, true
	}
	// anonymous says that records of unknown origin may come from any startup
	// service: all, if the database is older than seed keys, or those whose
	// startup service had none.
	anonymous := slices.ContainsFunc(p.state.Services, func(s domain.ServiceRecord) bool {
		return s.SeedKey == "" && !taken[s.ID] && (len(byKey) == 0 || s.SeededURL != "")
	})

	unmapped := false
	given := map[string]bool{}
	for _, want := range p.Services {
		given[want.Key] = true
		m, hasMapping := mapped[want.Key]
		switch rows := byKey[want.Key]; {
		case len(rows) > 1:
			p.report.conflict("%q: %d stored services were seeded from it, so it is ambiguous which one to change", want.Key, len(rows))
		case len(rows) == 1:
			s := p.state.Services[rows[0]]
			if hasMapping && m.ID != s.ID {
				p.report.conflict("%q: --map names %s, but %s was seeded from it", want.Key, m.ID, describe(s))
				continue
			}
			p.move(rows[0], want, s.SeededURL, s.SeededProbeURL, "the startup configuration gave")
		case hasMapping:
			i := slices.IndexFunc(p.state.Services, func(s domain.ServiceRecord) bool { return s.ID == m.ID })
			if i < 0 {
				p.report.conflict("%q: --map names %s, which doesn't exist", want.Key, m.ID)
			} else if s := p.state.Services[i]; s.SeedKey != "" {
				p.report.conflict("%q: --map names %s, which was seeded from %q", want.Key, describe(s), s.SeedKey)
			} else {
				p.move(i, want, m.URL, m.ProbeURL, "--map says")
			}
		default:
			unmapped = p.unknown(want, anonymous) || unmapped
		}
	}
	for _, s := range p.state.Services {
		switch {
		case s.SeedKey != "" && !given[s.SeedKey]:
			p.report.note("%s was seeded from %q, which is not one of the given services: it keeps %s", describe(s), s.SeedKey, addresses(s.URL, s.ProbeURL))
		case s.SeedKey == "" && unmapped && !taken[s.ID]:
			p.report.note("of unknown origin: %s, at %s", describe(s), addresses(s.URL, s.ProbeURL))
		}
	}
}

// move plans the addresses of want for the record i, if it still has the old
// ones, which source vouches for.
func (p *planner) move(i int, want Service, oldURL, oldProbeURL, source string) {
	s := &p.services[i]
	switch {
	case s.URL == want.URL && s.ProbeURL == want.ProbeURL:
		p.report.Unchanged = append(p.report.Unchanged, "service "+describe(*s))
		return
	case s.URL != oldURL || s.ProbeURL != oldProbeURL:
		p.report.conflict("%q: %s is at %s, but %s %s: it was changed since, and is not overwritten with %s",
			want.Key, describe(*s), addresses(s.URL, s.ProbeURL), source, addresses(oldURL, oldProbeURL), addresses(want.URL, want.ProbeURL))
		return
	}
	p.report.change("service "+describe(*s), "url", s.URL, want.URL)
	p.report.change("service "+describe(*s), "probe_url", s.ProbeURL, want.ProbeURL)
	s.URL, s.ProbeURL = want.URL, want.ProbeURL
	p.changes.Services = append(p.changes.Services, domain.ServiceAddresses{ID: s.ID, SeedKey: want.Key, URL: want.URL, ProbeURL: want.ProbeURL})
}

// unknown handles a startup service that no record is known to come from. It
// reports whether that takes a mapping.
func (p *planner) unknown(want Service, anonymous bool) bool {
	for _, s := range p.state.Services {
		if s.SeedKey == "" && s.URL == want.URL && s.ProbeURL == want.ProbeURL {
			p.report.Unchanged = append(p.report.Unchanged, "service "+describe(s))
			return false
		}
	}
	for _, s := range p.state.Services {
		if s.Name != "" && (s.Name == want.Name || s.Name == want.Key) {
			p.report.conflict("%q: %s has that name, but nothing says that it was seeded from it. If you verified that it was, pass --map", want.Key, describe(s))
			return true
		}
	}
	if anonymous {
		p.report.conflict("%q: the database doesn't say which service was seeded from it. Pass --map, or leave the service out if it was deleted", want.Key)
		return true
	}
	p.report.note("%q is not in the catalog, and is not added", want.Key)
	return false
}

func (p *planner) planPublicURL() {
	p.settings = p.state.Settings
	stored, seeded, want := p.settings.PublicURL, p.state.SeededPublicURL, p.PublicURL
	verified := p.OldPublicURL != nil && *p.OldPublicURL == stored
	switch {
	case want == "":
		if stored != "" {
			p.report.note("no new public_url is given: it stays %s", stored)
		}
	case stored == want:
		p.report.Unchanged = append(p.report.Unchanged, "public_url")
	case verified || seeded != "" && stored == seeded:
		p.report.change("settings", "public_url", stored, want)
		p.settings.PublicURL = want
		p.changes.PublicURL = &want
	case p.OldPublicURL != nil:
		p.report.conflict("public_url is %q, but --old-public-url says %q", stored, *p.OldPublicURL)
	case seeded != "":
		p.report.conflict("public_url is %q, but the startup configuration gave %q: it was changed since, and is not overwritten with %q", stored, seeded, want)
	case stored != "":
		p.report.conflict("public_url is %q, and the database doesn't say that the startup configuration gave it. If you verified that it did, pass --old-public-url", stored)
	default:
		p.report.note("public_url was never set, and stays empty: set it with pylon settings set public_url %s, or pass --old-public-url ''", want)
	}
}

// checkHosts refuses a result that the management API or a start would refuse:
// it goes over all services, not only those that change.
func (p *planner) checkHosts() {
	type address struct {
		name string
		urls []string
	}
	all := []address{{"public_url", []string{p.settings.PublicURL}}, {"the OIDC issuer", []string{p.IssuerURL}}}
	moved := map[string]bool{}
	for _, c := range p.changes.Services {
		moved[c.ID] = true
	}
	byURL := map[string]domain.ServiceRecord{}
	for _, s := range p.services {
		if other, ok := byURL[s.URL]; ok && (moved[s.ID] || moved[other.ID]) {
			p.report.conflict("services %s and %s would both have the url %s", describe(other), describe(s), Redact(s.URL))
		}
		byURL[s.URL] = s
		all = append(all, address{"service " + describe(s), []string{s.URL, s.ProbeURL}})
	}
	for _, a := range all {
		if err := ceremony.CheckURLs(p.state.CeremonyOrigins, a.urls...); err != nil {
			p.report.conflict("%s: %v", a.name, err)
		}
		if err := routes.CheckForwardingHosts(p.state.Routes, a.urls...); err != nil {
			p.report.conflict("%s: %v", a.name, err)
		}
		if p.settings.AppDomain == "" {
			continue
		}
		urls := slices.DeleteFunc(slices.Clone(a.urls), func(u string) bool { return strings.TrimSpace(u) == "" })
		if err := applaunch.CheckDomain(p.settings.AppDomain, urls); err != nil {
			p.report.conflict("%s: app_domain %q %v", a.name, p.settings.AppDomain, err)
		}
	}
	if err := ceremony.CheckDomain(p.state.CeremonyOrigins, p.settings.AppDomain); err != nil {
		p.report.conflict("app_domain %q: %v", p.settings.AppDomain, err)
	}
	if p.changes.PublicURL != nil {
		if err := routes.CheckNewPublicURL(p.state.Routes, p.settings); err != nil {
			p.report.conflict("public_url: %v", err)
		}
	}
}
