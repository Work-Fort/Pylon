-- SPDX-License-Identifier: Apache-2.0

-- The role certificate_renewal. An older Pylon ignores grants with a role it doesn't know.
ALTER TABLE policy_grants
	DROP CONSTRAINT policy_grants_role_check,
	ADD CONSTRAINT policy_grants_role_check CHECK (role IN ('super_admin', 'operator', 'fort_icon', 'certificate_renewal'));
