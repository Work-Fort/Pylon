-- SPDX-License-Identifier: Apache-2.0

-- Live Design previews.
CREATE TABLE preview_targets (
	preview_ref   TEXT PRIMARY KEY,
	vm_id         TEXT NOT NULL, -- '' for an endpoint of Pylon
	endpoint_name TEXT NOT NULL,
	endpoint_id   TEXT NOT NULL, -- '' for an endpoint of a VM
	created_at    TEXT NOT NULL
);
CREATE TABLE preview_sessions (
	preview_id        TEXT PRIMARY KEY,
	preview_ref       TEXT NOT NULL,
	issuer            TEXT NOT NULL,
	subject           TEXT NOT NULL,
	host              TEXT NOT NULL, -- '' for a preview that is only relayed
	parent_origin     TEXT NOT NULL,
	ticket_hash       TEXT NOT NULL, -- '' once used
	ticket_expires_at BIGINT NOT NULL, -- Unix milliseconds
	cookie_hash       TEXT NOT NULL, -- '' until the ticket is used
	expires_at        BIGINT NOT NULL  -- Unix milliseconds
);
CREATE INDEX preview_sessions_ref ON preview_sessions (preview_ref);
CREATE INDEX preview_sessions_expires_at ON preview_sessions (expires_at);
