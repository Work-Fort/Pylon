-- SPDX-License-Identifier: Apache-2.0

-- What the startup configuration gave, for pylon reconcile-restore. '' says that
-- nothing is known to come from there, as for everything stored before.
ALTER TABLE services
	ADD COLUMN seed_key         TEXT NOT NULL DEFAULT '', -- the startup service it was seeded from
	ADD COLUMN seeded_url       TEXT NOT NULL DEFAULT '',
	ADD COLUMN seeded_probe_url TEXT NOT NULL DEFAULT '';
ALTER TABLE settings ADD COLUMN seeded_public_url TEXT NOT NULL DEFAULT '';
