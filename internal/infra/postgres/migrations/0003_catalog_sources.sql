-- SPDX-License-Identifier: Apache-2.0

-- App catalogs that the fort approves.
CREATE TABLE catalog_sources (
	seq        BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE, -- creation order
	id         TEXT PRIMARY KEY,
	name       TEXT NOT NULL,
	url        TEXT NOT NULL UNIQUE,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

-- The official one, only here: once a super admin deletes it, it never comes back.
INSERT INTO catalog_sources (id, name, url, created_at, updated_at)
SELECT 'workfort-official', 'WorkFort Armory', 'https://apps.workfort.dev/catalog.json', t, t
FROM (SELECT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"000Z"') AS t) AS migrated;
