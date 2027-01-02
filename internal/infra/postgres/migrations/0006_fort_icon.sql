-- SPDX-License-Identifier: Apache-2.0

-- The role fort_icon. An older Pylon ignores grants with a role it doesn't know.
ALTER TABLE policy_grants
	DROP CONSTRAINT policy_grants_role_check,
	ADD CONSTRAINT policy_grants_role_check CHECK (role IN ('super_admin', 'operator', 'fort_icon'));

-- The custom icon of the fort, and its PNG in each size. No row: none is set.
CREATE TABLE fort_icon (
	id         INTEGER PRIMARY KEY CHECK (id = 1),
	sha256     TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	updated_by TEXT NOT NULL
);
CREATE TABLE fort_icon_images (
	size INTEGER PRIMARY KEY, -- width and height in pixels
	png  BYTEA NOT NULL
);
