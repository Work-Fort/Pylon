// SPDX-License-Identifier: Apache-2.0
package postgres

import (
	"context"
	"database/sql"

	"github.com/Work-Fort/Pylon/internal/domain"
)

// GetTelemetry returns the stored telemetry, which is off if there is none.
func (s *Store) GetTelemetry(ctx context.Context) (domain.Telemetry, error) {
	var out domain.Telemetry
	var consented, sent string
	err := s.db.QueryRowContext(ctx,
		`SELECT install_id, consent_version, consented_at, receiver_url, last_sent_at, last_sent_iso_week, last_sent_report
		 FROM telemetry WHERE id = 1`).
		Scan(&out.Consent.InstallID, &out.Consent.Version, &consented, &out.Consent.ReceiverURL, &sent, &out.Sent.ISOWeek, &out.Sent.Report)
	if isNoRows(err) {
		return domain.Telemetry{}, nil
	}
	if err != nil {
		return domain.Telemetry{}, err
	}
	out.Consent.At = parseTime(consented)
	if sent == "" {
		out.Sent = domain.TelemetrySent{}
	} else {
		out.Sent.At = parseTime(sent)
	}
	return out, nil
}

// BindTelemetry makes receiverURL the configured receiver.
func (s *Store) BindTelemetry(ctx context.Context, receiverURL string) (revision string, ended bool, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		var boundTo *string
		var consented string
		err := tx.QueryRowContext(ctx, `SELECT receiver_url FROM telemetry WHERE id = 1`).Scan(&consented)
		if err == nil {
			boundTo = &consented
		} else if !isNoRows(err) {
			return err
		}
		revision, err = bindDestination(ctx, tx, telemetryFeature, receiverURL, boundTo, func() error {
			ended = boundTo != nil
			_, err := tx.ExecContext(ctx, `DELETE FROM telemetry`)
			return err
		})
		return err
	})
	if err != nil {
		return "", false, err
	}
	return revision, ended, nil
}

// PutTelemetryConsent turns telemetry on or replaces the consent, if its
// receiver is the configured one and has this revision.
func (s *Store) PutTelemetryConsent(ctx context.Context, c domain.TelemetryConsent, revision string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if err := checkDestination(ctx, tx, telemetryFeature, c.ReceiverURL, revision); err != nil {
			return err
		}
		return putTelemetryConsent(ctx, tx, c)
	})
}

func putTelemetryConsent(ctx context.Context, tx *sql.Tx, c domain.TelemetryConsent) error {
	// Another install ID starts over, so nothing sent under the old one stays.
	_, err := tx.ExecContext(ctx,
		`INSERT INTO telemetry (id, install_id, consent_version, consented_at, receiver_url) VALUES (1, $1, $2, $3, $4)
		 ON CONFLICT (id) DO UPDATE SET
			last_sent_at       = CASE WHEN telemetry.install_id = excluded.install_id THEN telemetry.last_sent_at ELSE '' END,
			last_sent_iso_week = CASE WHEN telemetry.install_id = excluded.install_id THEN telemetry.last_sent_iso_week ELSE '' END,
			last_sent_report   = CASE WHEN telemetry.install_id = excluded.install_id THEN telemetry.last_sent_report ELSE '' END,
			install_id = excluded.install_id, consent_version = excluded.consent_version, consented_at = excluded.consented_at,
			receiver_url = excluded.receiver_url`,
		c.InstallID, c.Version, formatTime(c.At.UTC()), c.ReceiverURL)
	return err
}

// PutTelemetrySent replaces the last sent report, if telemetry is on with this
// install ID.
func (s *Store) PutTelemetrySent(ctx context.Context, installID string, sent domain.TelemetrySent) error {
	_, err := s.exec(ctx,
		`UPDATE telemetry SET last_sent_at = $1, last_sent_iso_week = $2, last_sent_report = $3
		 WHERE id = 1 AND install_id = $4`,
		formatTime(sent.At.UTC()), sent.ISOWeek, string(sent.Report), installID)
	return err
}

// DeleteTelemetry turns telemetry off and forgets everything about it.
func (s *Store) DeleteTelemetry(ctx context.Context) error {
	_, err := s.exec(ctx, `DELETE FROM telemetry`)
	return err
}
