-- SPDX-License-Identifier: Apache-2.0

-- The last JWKS fetched from each OIDC issuer, for a start while it can't be reached.
CREATE TABLE oidc_jwks_cache (
	cache_key  TEXT PRIMARY KEY, -- digest of the issuer URL and the configured JWKS URL
	jwks       BYTEA NOT NULL,   -- as received
	updated_at TEXT NOT NULL
);
