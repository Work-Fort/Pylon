-- SPDX-License-Identifier: Apache-2.0
-- The tables of internal/infra/sqlite, without those of single-host installs.
--
-- Text sorts and compares by bytes, as in SQLite, whatever the locale of the
-- database: every sorted column says COLLATE "C". Times are RFC 3339 text with
-- nanoseconds, which timestamptz would round, unless noted otherwise.

CREATE TABLE meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

CREATE TABLE services (
	seq           BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE, -- creation order
	id            TEXT PRIMARY KEY,
	name          TEXT NOT NULL,
	url           TEXT NOT NULL,
	probe_url     TEXT NOT NULL,
	health_path   TEXT NOT NULL,
	label         TEXT NOT NULL,
	route         TEXT NOT NULL,
	display       TEXT NOT NULL,
	created_at    TEXT NOT NULL,
	updated_at    TEXT NOT NULL,
	commands_path TEXT NOT NULL
);

CREATE TABLE settings (
	id                      INTEGER PRIMARY KEY CHECK (id = 1),
	fort_name               TEXT NOT NULL,
	poll_interval           TEXT NOT NULL,
	probe_timeout           TEXT NOT NULL,
	updated_at              TEXT NOT NULL,
	route_private_addresses TEXT NOT NULL, -- JSON array
	app_domain              TEXT NOT NULL,
	public_url              TEXT NOT NULL
);

CREATE TABLE theme (
	id         INTEGER PRIMARY KEY CHECK (id = 1),
	payload    TEXT NOT NULL, -- compact JSON object, never interpreted: not JSONB, which would change it
	updated_at TEXT NOT NULL
);

CREATE TABLE update_notices (
	id             INTEGER PRIMARY KEY CHECK (id = 1),
	enabled        BOOLEAN NOT NULL DEFAULT FALSE,
	checked_at     TEXT NOT NULL DEFAULT '', -- this and below: the last completed check
	for_version    TEXT NOT NULL DEFAULT '', -- the Pylon release it was made for
	latest_version TEXT NOT NULL DEFAULT '',
	advisory_url   TEXT NOT NULL DEFAULT '',
	feed_url       TEXT NOT NULL DEFAULT ''  -- the feed they were turned on for
);

-- Usage telemetry is on while there is a row; turning it off deletes that.
CREATE TABLE telemetry (
	id                 INTEGER PRIMARY KEY CHECK (id = 1),
	install_id         TEXT NOT NULL CHECK (install_id <> ''),
	consent_version    BIGINT NOT NULL CHECK (consent_version > 0),
	consented_at       TEXT NOT NULL,
	last_sent_at       TEXT NOT NULL DEFAULT '', -- this and below: empty until a report was sent
	last_sent_iso_week TEXT NOT NULL DEFAULT '',
	last_sent_report   TEXT NOT NULL DEFAULT '', -- the body, byte for byte
	receiver_url       TEXT NOT NULL DEFAULT ''  -- the only address the consent is for
);

-- The configured destinations of the two features above, on or off. No row: none is configured.
CREATE TABLE destinations (
	feature  TEXT PRIMARY KEY CHECK (feature IN ('telemetry', 'update_notices')),
	url      TEXT NOT NULL CHECK (url <> ''),
	revision TEXT NOT NULL CHECK (revision <> '') -- random, and new whenever url changes
);

CREATE TABLE policy_grants (
	seq            BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE, -- creation order
	id             TEXT PRIMARY KEY,
	principal_type TEXT NOT NULL CHECK (principal_type IN ('user', 'group', 'mtls')),
	principal      TEXT NOT NULL,
	role           TEXT NOT NULL CHECK (role IN ('super_admin', 'operator')),
	created_at     TEXT NOT NULL,
	UNIQUE (principal_type, principal, role)
);

CREATE TABLE policy_group_members (
	group_name     TEXT COLLATE "C" NOT NULL,
	principal_type TEXT COLLATE "C" NOT NULL CHECK (principal_type IN ('user', 'mtls')),
	principal      TEXT COLLATE "C" NOT NULL,
	created_at     TEXT NOT NULL,
	PRIMARY KEY (group_name, principal_type, principal)
);

-- The last revision given is in meta, as ceremony_origin_revision.
CREATE TABLE ceremony_origins (
	id         TEXT COLLATE "C" PRIMARY KEY,
	origin     TEXT NOT NULL,
	rp_id      TEXT NOT NULL,
	revision   BIGINT NOT NULL UNIQUE,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE routes (
	id         TEXT COLLATE "C" PRIMARY KEY,
	project_id TEXT NOT NULL,
	endpoint   TEXT NOT NULL, -- service endpoint ID, if any
	body       TEXT NOT NULL, -- pylon.v1 Route as ProtoJSON
	created_at TEXT COLLATE "C" NOT NULL
);

CREATE TABLE route_endpoints (
	id         TEXT COLLATE "C" PRIMARY KEY,
	project_id TEXT NOT NULL,
	url        TEXT NOT NULL, -- <protocol>://<host>:<port>, or <protocol>:// without an address
	source     TEXT NOT NULL,
	source_ref TEXT NOT NULL,
	name       TEXT NOT NULL,
	roles      TEXT NOT NULL, -- JSON array
	state      TEXT NOT NULL,
	disabled   BOOLEAN NOT NULL,
	revision   BIGINT NOT NULL,
	created_at TEXT COLLATE "C" NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX route_endpoints_source ON route_endpoints (source, source_ref, name) WHERE source_ref <> '';

CREATE TABLE route_network_policies (
	seq        BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE, -- creation order
	name       TEXT PRIMARY KEY,
	networks   TEXT NOT NULL, -- JSON array of CIDRs
	revision   BIGINT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE route_certificate_settings (
	id                    INTEGER PRIMARY KEY CHECK (id = 1),
	internal_directory    TEXT NOT NULL,
	internal_key_id       TEXT NOT NULL,
	public_enabled        BOOLEAN NOT NULL,
	public_directory      TEXT NOT NULL,
	public_names_per_week BIGINT NOT NULL,
	public_dns_provider   TEXT NOT NULL,
	public_dns_zone_id    TEXT NOT NULL,
	check_http_names      BOOLEAN NOT NULL,
	revision              BIGINT NOT NULL,
	updated_at            TEXT NOT NULL
);

CREATE TABLE route_internal_suffixes (
	suffix TEXT COLLATE "C" PRIMARY KEY
);

CREATE TABLE route_host_grants (
	project_id TEXT COLLATE "C" NOT NULL,
	suffix     TEXT COLLATE "C" NOT NULL,
	public     BOOLEAN NOT NULL, -- allows certificate source "public"
	internal   BOOLEAN NOT NULL, -- allows certificate source "internal"
	PRIMARY KEY (project_id, suffix)
);

CREATE TABLE route_public_names (
	project_id TEXT NOT NULL,
	host       TEXT NOT NULL,
	taken_at   BIGINT NOT NULL, -- Unix milliseconds
	PRIMARY KEY (project_id, host)
);

CREATE TABLE route_certificates (
	host         TEXT COLLATE "C" PRIMARY KEY,
	source       TEXT NOT NULL DEFAULT '',
	chain        TEXT NOT NULL DEFAULT '',    -- PEM, leaf first
	sealed_key   BYTEA NOT NULL DEFAULT '',   -- encrypted with the key of the secret file
	not_before   BIGINT NOT NULL DEFAULT 0,   -- Unix milliseconds, like all times here
	not_after    BIGINT NOT NULL DEFAULT 0,
	order_source TEXT NOT NULL DEFAULT '',
	last_error   TEXT NOT NULL DEFAULT '',
	denied       BOOLEAN NOT NULL DEFAULT FALSE,
	failures     BIGINT NOT NULL DEFAULT 0,
	next_attempt BIGINT NOT NULL DEFAULT 0,
	lock_holder  TEXT NOT NULL DEFAULT '',
	lock_until   BIGINT NOT NULL DEFAULT 0,
	challenge    BYTEA NOT NULL DEFAULT ''    -- tls-alpn-01 digest of the open order
);

CREATE TABLE route_acme_accounts (
	directory  TEXT NOT NULL,
	key_id     TEXT NOT NULL,  -- External Account Binding, or ''
	sealed_key BYTEA NOT NULL, -- encrypted with the key of the secret file
	PRIMARY KEY (directory, key_id)
);

CREATE TABLE route_tickets (
	ticket_hash   TEXT PRIMARY KEY,
	route_id      TEXT NOT NULL,
	host          TEXT NOT NULL,
	subject       TEXT NOT NULL,
	expires_at    BIGINT NOT NULL, -- Unix milliseconds
	state_digest  TEXT NOT NULL,
	state_slot_id TEXT NOT NULL,
	pinned_digest TEXT NOT NULL
);
CREATE INDEX route_tickets_expires_at ON route_tickets (expires_at);

CREATE TABLE route_sessions (
	session_hash  TEXT PRIMARY KEY,
	route_id      TEXT NOT NULL,
	host          TEXT NOT NULL,
	subject       TEXT NOT NULL,
	expires_at    BIGINT NOT NULL, -- Unix milliseconds
	state_digest  TEXT NOT NULL,
	state_slot_id TEXT NOT NULL,
	pinned_digest TEXT NOT NULL,
	used_at       BIGINT NOT NULL -- Unix milliseconds
);
CREATE INDEX route_sessions_expires_at ON route_sessions (expires_at);
