// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/Work-Fort/Pylon/internal/domain"
)

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func getSettings(ctx context.Context, q queryRower) (domain.Settings, error) {
	var out domain.Settings
	var addresses string
	err := q.QueryRowContext(ctx,
		`SELECT fort_name, poll_interval, probe_timeout, route_private_addresses, app_domain, public_url FROM settings WHERE id = 1`).
		Scan(&out.FortName, &out.PollInterval, &out.ProbeTimeout, &addresses, &out.AppDomain, &out.PublicURL)
	if isNoRows(err) {
		return domain.Settings{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.Settings{}, err
	}
	if err := json.Unmarshal([]byte(addresses), &out.RoutePrivateAddresses); err != nil {
		return domain.Settings{}, fmt.Errorf("decode route_private_addresses: %w", err)
	}
	return out, nil
}

func putSettings(ctx context.Context, x execer, s domain.Settings) error {
	addresses, err := json.Marshal(append([]string{}, s.RoutePrivateAddresses...))
	if err != nil {
		return fmt.Errorf("encode route_private_addresses: %w", err)
	}
	_, err = x.ExecContext(ctx,
		`INSERT INTO settings (id, fort_name, poll_interval, probe_timeout, route_private_addresses, app_domain, public_url, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (id) DO UPDATE SET fort_name = excluded.fort_name, poll_interval = excluded.poll_interval,
		 probe_timeout = excluded.probe_timeout, route_private_addresses = excluded.route_private_addresses,
		 app_domain = excluded.app_domain, public_url = excluded.public_url, updated_at = excluded.updated_at`,
		s.FortName, s.PollInterval, s.ProbeTimeout, string(addresses), s.AppDomain, s.PublicURL, formatTime(now()))
	return err
}

// markPublicURLSeeded records the stored public_url as the one that the startup
// configuration gave.
func markPublicURLSeeded(ctx context.Context, x execer) error {
	_, err := x.ExecContext(ctx, `UPDATE settings SET seeded_public_url = public_url WHERE id = 1`)
	return err
}

// settingSetKey is the meta key that records that a setting has been set.
func settingSetKey(name domain.SettingName) string { return "setting_set_at:" + string(name) }

func markSettingsSet(ctx context.Context, x execer, names ...domain.SettingName) error {
	for _, name := range names {
		if _, err := x.ExecContext(ctx, `INSERT OR IGNORE INTO meta (key, value) VALUES (?, ?)`,
			settingSetKey(name), formatTime(now())); err != nil {
			return err
		}
	}
	return nil
}

func settingSet(ctx context.Context, q queryRower, name domain.SettingName) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM meta WHERE key = ?`, settingSetKey(name)).Scan(&n)
	return n > 0, err
}

// GetSettings returns the runtime settings.
func (s *Store) GetSettings(ctx context.Context) (domain.Settings, error) {
	return getSettings(ctx, s.db)
}

// PutSettings replaces the runtime settings and records set as set.
func (s *Store) PutSettings(ctx context.Context, settings domain.Settings, set ...domain.SettingName) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if err := putSettings(ctx, tx, settings); err != nil {
			return err
		}
		return markSettingsSet(ctx, tx, set...)
	})
}

// SettingsSet returns the settings that have ever been set.
func (s *Store) SettingsSet(ctx context.Context) (map[domain.SettingName]bool, error) {
	out := map[domain.SettingName]bool{}
	for _, name := range []domain.SettingName{
		domain.SettingFortName, domain.SettingRoutePrivateAddresses, domain.SettingAppDomain,
	} {
		set, err := settingSet(ctx, s.db, name)
		if err != nil {
			return nil, err
		}
		if set {
			out[name] = true
		}
	}
	return out, nil
}

// ImportSettings copies the named settings that have never been set.
func (s *Store) ImportSettings(ctx context.Context, from domain.Settings, names ...domain.SettingName) ([]domain.SettingName, error) {
	var imported []domain.SettingName
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		cur, err := getSettings(ctx, tx)
		if err != nil {
			return err
		}
		for _, name := range names {
			set, err := settingSet(ctx, tx, name)
			if err != nil {
				return err
			}
			if set {
				continue
			}
			switch name {
			case domain.SettingFortName:
				cur.FortName = from.FortName
			case domain.SettingRoutePrivateAddresses:
				cur.RoutePrivateAddresses = from.RoutePrivateAddresses
			case domain.SettingAppDomain:
				cur.AppDomain = from.AppDomain
			default:
				return fmt.Errorf("setting %q can't be imported", name)
			}
			imported = append(imported, name)
		}
		if len(imported) == 0 {
			return nil
		}
		if err := putSettings(ctx, tx, cur); err != nil {
			return err
		}
		return markSettingsSet(ctx, tx, imported...)
	})
	if err != nil {
		return nil, err
	}
	return imported, nil
}

// trackSettings runs once per database. In one of an older version, which
// didn't record what was set, the fort name counts as set if there is one or
// if the settings were changed after seeding: somebody may have removed it.
func trackSettings(ctx context.Context, tx *sql.Tx) error {
	res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO meta (key, value) VALUES ('settings_tracked_at', ?)`, formatTime(now()))
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return err
	}
	var name, updated, seeded string
	err = tx.QueryRowContext(ctx, `SELECT fort_name, updated_at,
		COALESCE((SELECT value FROM meta WHERE key = 'seeded_at'), '') FROM settings WHERE id = 1`).Scan(&name, &updated, &seeded)
	if isNoRows(err) {
		return nil
	}
	if err != nil {
		return err
	}
	// Seeding writes the settings before seeded_at.
	if name == "" && !parseTime(updated).After(parseTime(seeded)) {
		return nil
	}
	return markSettingsSet(ctx, tx, domain.SettingFortName)
}
