-- SPDX-License-Identifier: Apache-2.0

-- The role maintenance_notice. An older Pylon ignores grants with a role it doesn't know.
ALTER TABLE policy_grants
	DROP CONSTRAINT policy_grants_role_check,
	ADD CONSTRAINT policy_grants_role_check CHECK (role IN ('super_admin', 'operator', 'fort_icon', 'certificate_renewal', 'maintenance_notice'));

-- Signed maintenance notices. A row stays for good, because max_revision keeps old signed notices from
-- coming back. Once a notice is revoked or expired, the columns from kind on are empty.
CREATE TABLE maintenance_notices (
	issuer         TEXT NOT NULL,
	notice_id      TEXT NOT NULL,
	max_revision   TEXT NOT NULL,    -- a uint64 in decimal
	payload_sha256 TEXT NOT NULL,    -- of the signed payload with that revision
	revoked        BOOLEAN NOT NULL,
	kind           TEXT NOT NULL,
	severity       TEXT NOT NULL,
	title          TEXT NOT NULL,
	body           TEXT NOT NULL,
	starts_at      TEXT NOT NULL,    -- this and ends_at: also empty if not known
	ends_at        TEXT NOT NULL,
	published_at   TEXT NOT NULL,
	expires_at     TEXT NOT NULL,
	PRIMARY KEY (issuer, notice_id)
);
-- Who hid which active notice. Rows go when the notice expires, is revoked or gets a higher revision.
CREATE TABLE maintenance_notice_dismissals (
	caller_key         TEXT NOT NULL, -- oidc:<escaped identity issuer>:<subject> or mtls:<name>
	issuer             TEXT NOT NULL,
	notice_id          TEXT NOT NULL,
	dismissed_revision TEXT NOT NULL,
	PRIMARY KEY (caller_key, issuer, notice_id)
);
