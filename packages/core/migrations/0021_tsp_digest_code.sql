-- SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-TrustStackers-Commercial
-- Copyright (C) 2026 Trust Stackers

-- 0021_tsp_digest_code.sql
-- Remember which digest derivation code an invite used.
--
-- TSP 1.0 lets an inviter derive its self-addressing digest with SHA2-256 (`I`)
-- or Blake2b-256 (`F`), and the accept MUST echo the digest back verbatim — so
-- the responder has to store the code, not just the bytes. Existing rows predate
-- the column and were all SHA2-256.

ALTER TABLE relationships ADD COLUMN rfi_digest_code TEXT NOT NULL DEFAULT 'I';
