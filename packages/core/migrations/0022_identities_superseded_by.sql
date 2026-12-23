-- SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-TrustStackers-Commercial
-- Copyright (C) 2026 Trust Stackers

-- 0022_identities_superseded_by.sql
-- Link a superseded identity to the identity that replaced it.
--
-- When a verified identity push aliases a peer's CONTACT VID onto the current
-- (real-DID) identity, any identity row the relationship path had created keyed
-- by that contact VID is stale. `superseded_by` records the replacement so the
-- server can resolve a stale admin/approver UUID to the current identity —
-- otherwise a community ceremony created with the stale UUID never matches the
-- peer's own UUID and the invitation is never seen.

ALTER TABLE identities ADD COLUMN superseded_by TEXT;
