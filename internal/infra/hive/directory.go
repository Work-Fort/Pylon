// SPDX-License-Identifier: Apache-2.0

// Package hive keeps a copy of Hive's team directory, which says who belongs
// to the team that owns a project, and which roles people hold.
package hive

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	hivev1 "github.com/Work-Fort/Proto/gen/go/workfort/hive/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Pylon/internal/domain"
	"github.com/Work-Fort/Pylon/internal/infra/failure"
)

const (
	directoryPath  = "/v1/directory/teams"
	requestTimeout = 10 * time.Second
	maxBody        = 16 << 20
	syncInterval   = 30 * time.Second
	// staleAfter is how long the copy counts after Hive last confirmed it.
	// It applies to project membership.
	staleAfter = 24 * time.Hour
	// roleStaleAfter is the same for roles. It is shorter, so that a revoked
	// role doesn't outlive a long Hive outage, but survives a restart of Hive.
	roleStaleAfter = 15 * time.Minute
	// maxClockSkew is how far in the future the last check may lie, so that a
	// stepped clock can't extend access.
	maxClockSkew = time.Minute
	// warnEvery limits how often a lasting failure is logged.
	warnEvery = 15 * time.Minute
)

// Config locates Hive and the client certificate Pylon presents to it.
type Config struct {
	URL      string
	CertFile string
	KeyFile  string
	// CACertFile is optional and adds to the system roots.
	CACertFile string
	// Now is time.Now if nil.
	Now func() time.Time
}

// check validates c and fills in its defaults.
func (c *Config) check() error {
	u, err := url.Parse(c.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("hive URL must be a plain https:// URL")
	}
	if c.CertFile == "" || c.KeyFile == "" {
		return errors.New("hive client certificate and key are required")
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return nil
}

type member struct{ kind, id string }

// snapshot is one validated directory.
type snapshot struct {
	etag string
	// projects maps a project ID to the effective members of its owning team.
	projects map[string]map[member]bool
	// userRoles maps a person's OIDC subject to the IDs of the roles they hold.
	userRoles map[string]map[string]bool
	// unknownKinds holds the member kinds this version doesn't know.
	unknownKinds map[string]bool
}

// Directory is the synced copy of Hive's teams. It allows nobody until the
// first successful sync, and again once the copy is stale, which it is sooner
// for roles than for projects.
type Directory struct {
	cfg Config
	url string
	now func() time.Time

	mu        sync.RWMutex
	snap      *snapshot
	checkedAt time.Time
	// failure is the class of the last sync's error, or "" if it succeeded.
	failure string
	// failures counts the failed syncs.
	failures uint64
	// loggedKinds are the unknown member kinds already logged.
	loggedKinds map[string]bool
}

var (
	_ domain.ProjectAccess = (*Directory)(nil)
	_ domain.RoleAccess    = (*Directory)(nil)
)

// New validates cfg. Certificates are read for every sync, so rotated ones
// are picked up and a missing one only fails that sync.
func New(cfg Config) (*Directory, error) {
	if err := cfg.check(); err != nil {
		return nil, err
	}
	return &Directory{cfg: cfg, url: strings.TrimRight(cfg.URL, "/") + directoryPath, now: cfg.Now, loggedKinds: map[string]bool{}}, nil
}

// AllowsProject implements domain.ProjectAccess.
func (d *Directory) AllowsProject(c domain.Claims, projectID string) bool {
	kind, id, ok := c.TeamMember()
	if !ok || projectID == "" {
		return false
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.fresh(staleAfter) && d.snap.projects[projectID][member{kind, id}]
}

// HoldsRole implements domain.RoleAccess from the synced copy, without asking
// Hive. Only people hold roles, and only the exact ID counts: a child role
// doesn't stand for its parent.
func (d *Directory) HoldsRole(_ context.Context, c domain.Claims, roleID string) bool {
	kind, id, ok := c.TeamMember()
	if !ok || kind != domain.MemberUser || roleID == "" {
		return false
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.fresh(roleStaleAfter) && d.snap.userRoles[id][roleID]
}

// fresh reports whether there is a copy that Hive confirmed less than maxAge
// ago. The caller holds mu.
func (d *Directory) fresh(maxAge time.Duration) bool {
	return d.snap != nil && within(d.now().Sub(d.checkedAt), maxAge)
}

// within reports whether a copy of this age still counts.
func within(age, maxAge time.Duration) bool {
	return age < maxAge && age >= -maxClockSkew
}

// SyncStatus reports how the sync is doing, without contacting Hive.
func (d *Directory) SyncStatus() domain.SyncStatus {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return domain.SyncStatus{LastSync: d.checkedAt, Fresh: d.fresh(staleAfter), Failure: d.failure, Failures: d.failures}
}

// Run syncs until ctx is done.
func (d *Directory) Run(ctx context.Context) {
	var lastWarn time.Time
	failing := false
	for {
		err := d.Sync(ctx)
		switch {
		case ctx.Err() != nil:
			return
		case err == nil && failing:
			log.Info("Hive team sync recovered")
			failing = false
		case err != nil && (!failing || time.Since(lastWarn) >= warnEvery):
			log.Warn("Hive team sync is failing; role and project access stop when the last copy is stale", "err", err, "roles_stale_after", roleStaleAfter, "stale_after", staleAfter)
			failing, lastWarn = true, time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(syncInterval):
		}
	}
}

// Sync checks Hive once. A failure keeps the last copy and its age.
func (d *Directory) Sync(ctx context.Context) error {
	d.mu.RLock()
	etag := ""
	if d.snap != nil {
		etag = d.snap.etag
	}
	d.mu.RUnlock()

	// The answer is at least as recent as the request.
	at := d.now()
	snap, err := d.fetch(ctx, etag)
	d.mu.Lock()
	defer d.mu.Unlock()
	if err != nil {
		// Pylon shutting down says nothing about Hive.
		if ctx.Err() == nil {
			d.failure = failure.Class(err)
			d.failures++
		}
		return err
	}
	d.failure = ""
	if snap != nil {
		d.snap = snap
		for kind := range snap.unknownKinds {
			if !d.loggedKinds[kind] {
				d.loggedKinds[kind] = true
				log.Warn("skipping Hive team members of an unknown kind", "kind", kind)
			}
		}
	}
	d.checkedAt = at
	return nil
}

// fetch returns the current directory, or nil if it still has the given ETag.
func (d *Directory) fetch(ctx context.Context, etag string) (*snapshot, error) {
	body, err := d.cfg.get(ctx, d.url, etag, "grant Pylon team:read in Hive")
	if err != nil || body == nil {
		return nil, err
	}
	snap, err := parse(body)
	if err != nil {
		return nil, failure.As(failure.Malformed, err)
	}
	return snap, nil
}

// get returns the body at url, or nil if it still has the given ETag. onForbidden
// is what the operator can do about a 403.
func (c Config) get(ctx context.Context, target, etag, onForbidden string) ([]byte, error) {
	tlsCfg, err := c.tlsConfig()
	if err != nil {
		return nil, failure.As(failure.Certificate, err)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsCfg
	defer tr.CloseIdleConnections()
	hc := &http.Client{
		Timeout:       requestTimeout,
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, errors.New("build hive request")
	}
	req.Header.Set("Accept", "application/json")
	if etag != "" {
		req.Header.Set("If-None-Match", `"`+etag+`"`)
	}
	resp, err := hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // leaves Hive's address out of the log
		}
		return nil, fmt.Errorf("request hive directory: %w", err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotModified && etag != "":
		return nil, nil
	case resp.StatusCode == http.StatusForbidden:
		return nil, failure.As(failure.Status(resp.StatusCode), errors.New("hive returned 403: "+onForbidden))
	case resp.StatusCode != http.StatusOK:
		return nil, failure.As(failure.Status(resp.StatusCode), fmt.Errorf("hive returned status %d", resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, fmt.Errorf("read hive directory: %w", err)
	}
	if len(body) > maxBody {
		return nil, failure.As(failure.Malformed, fmt.Errorf("hive response exceeds %d bytes", maxBody))
	}
	return body, nil
}

func (c Config) tlsConfig() (*tls.Config, error) {
	pair, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load hive client certificate: %w", err)
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
	if c.CACertFile == "" {
		return cfg, nil
	}
	pem, err := os.ReadFile(c.CACertFile)
	if err != nil {
		return nil, fmt.Errorf("read hive CA certificate: %w", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("hive CA certificate file has no PEM certificates")
	}
	cfg.RootCAs = pool
	return cfg, nil
}

// parse validates a whole response, so a broken one never replaces a good
// copy. A team without members or projects is valid. Members of an unknown
// kind are skipped, so that a new kind in Hive doesn't lock everybody out.
func parse(body []byte) (*snapshot, error) {
	var doc hivev1.TeamDirectory
	if err := wire.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("malformed hive response: %w", err)
	}
	if !validETag(doc.GetEtag()) {
		return nil, errors.New("malformed hive response: missing or invalid etag")
	}
	if doc.TeamCount != nil && int(doc.GetTeamCount()) != len(doc.GetTeams()) {
		return nil, fmt.Errorf("malformed hive response: team_count is %d, but it has %d teams", doc.GetTeamCount(), len(doc.GetTeams()))
	}
	if doc.TeamCount == nil && len(doc.GetTeams()) == 0 && !hasList(body, "teams") {
		return nil, errors.New("malformed hive response: missing teams")
	}
	s := &snapshot{etag: doc.GetEtag(), projects: map[string]map[member]bool{}, userRoles: map[string]map[string]bool{}, unknownKinds: map[string]bool{}}
	for i, t := range doc.GetTeams() {
		members := make(map[member]bool, len(t.GetMembers()))
		for j, m := range t.GetMembers() {
			if m.GetKind() != domain.MemberUser && m.GetKind() != domain.MemberAgent {
				s.unknownKinds[m.GetKind()] = true
				continue
			}
			if m.GetPrincipal() == "" {
				return nil, fmt.Errorf("malformed hive response: teams[%d].members[%d]: missing principal", i, j)
			}
			members[member{m.GetKind(), m.GetPrincipal()}] = true
			if m.GetKind() != domain.MemberUser {
				continue // only people hold roles
			}
			for k, role := range m.GetRoleIds() {
				if role == "" {
					return nil, fmt.Errorf("malformed hive response: teams[%d].members[%d].role_ids[%d]: empty", i, j, k)
				}
				if s.userRoles[m.GetPrincipal()] == nil {
					s.userRoles[m.GetPrincipal()] = map[string]bool{}
				}
				s.userRoles[m.GetPrincipal()][role] = true
			}
		}
		for j, p := range t.GetProjects() {
			id := p.GetId()
			if _, dup := s.projects[id]; dup || id == "" {
				// A project has exactly one owner.
				return nil, fmt.Errorf("malformed hive response: teams[%d].projects[%d]: missing or duplicate id", i, j)
			}
			s.projects[id] = members
		}
	}
	return s, nil
}

// validETag reports whether etag can go into an If-None-Match header.
func validETag(etag string) bool {
	return etag != "" && !strings.ContainsFunc(etag, func(r rune) bool { return r <= ' ' || r == '"' || r >= 0x7f })
}

// hasList reports whether body has the list with this key. The decoded type
// can't tell an empty list from a missing or null one.
func hasList(body []byte, key string) bool {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		return false
	}
	raw, ok := doc[key]
	return ok && string(raw) != "null"
}
