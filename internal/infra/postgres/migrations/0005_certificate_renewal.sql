-- SPDX-License-Identifier: Apache-2.0

-- How to renew the CA certificates of the fort. No row: not configured.
CREATE TABLE certificate_renewal (
	id              INTEGER PRIMARY KEY CHECK (id = 1),
	descriptor_json TEXT NOT NULL, -- common.v1 CertificateRenewalDescriptor as ProtoJSON
	updated_at      TEXT NOT NULL
);
