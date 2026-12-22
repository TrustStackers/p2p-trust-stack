// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-TrustStackers-Commercial
// Copyright (C) 2026 Trust Stackers

/**
 * `CesrVid` — the branded string form of a CESR-encoded key.
 *
 * A VID in its CESR **encoded** form is a base64url-encoded Ed25519 public key
 * (`D…`, 44 chars), NOT a DID. This is the form the VTC/VRC binary codec
 * (`src/vtc/codec.ts`) writes for every VID it embeds.
 *
 * Because both a DID and a CESR key are `string`s at runtime, a DID or a UUID
 * could silently be passed where a key string was expected, surfacing only as a
 * bare runtime `TypeError` deep inside `cesrDecode`. The brand makes that a
 * **compile** error: a plain `string` is not assignable to `CesrVid`, so a value
 * must be explicitly converted with `asCesrVid()` (which validates the CESR code
 * and throws a named error). Assignment runs one way only — a `CesrVid` IS a
 * `string`, so encoded values still flow into code expecting a plain string
 * without ceremony.
 *
 * It lives here rather than beside the TSP wire types because it describes a
 * CESR key encoding, not a TSP message field — moving it out keeps the
 * credential code independent of the TSP message format.
 */
export type CesrVid = string & { readonly __cesrVidBrand: unique symbol };
