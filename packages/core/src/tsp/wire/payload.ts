// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-TrustStackers-Commercial
// Copyright (C) 2026 Trust Stackers

/**
 * TSP 1.0 plaintext payload codec (spec §9.2, §9.4).
 *
 * ## Layouts
 *
 * ```
 * TSP_GEN  -Z##, XSCS, VID_sndr, Padding_Field, -A##, Bytes
 * TSP_CTL  -Z##, XCTL, VID_sndr, Padding_Field, -A##, Bytes
 * TSP_RFI  -Z##, XRFI, VID_sndr, Digest, Nonce, Reply_Path, Referral_Field, Padding_Field
 * TSP_RFA  -Z##, XRFA, VID_sndr, Digest, Reply_Digest, Padding_Field
 * TSP_RFD  -Z##, XRFD, VID_sndr, Digest, Padding_Field
 * TSP_PAD  -Z##, XPAD, VID_sndr, Nonce, Padding_Field
 * ```
 *
 * `VID_sndr` is the ESSR sender field: it MUST carry the real sender VID in a
 * confidential payload and MAY be the NULL VID (`4BAA`) in a signed-only one.
 * The same layout is used either way — a confidential message is this whole
 * encoding, encrypted.
 *
 * ## Self-addressing digest (spec §7.2.1)
 *
 * The digest is computed over the binary serialization of
 *
 *   version ‖ VID_sndr ‖ VID_rcvr ‖ payload-fields-with-the-digest-slot-dummied
 *
 * with the `-E##`/`-Z##` framing tags and the Padding_Field **excluded**, and
 * the digest's own slot filled with 0x23 over its full encoded length (33 bytes
 * for a 256-bit digest). Every field boundary is a quadlet boundary, so the
 * input is assembled as text and decoded once.
 */

import { Counter, Matter } from 'cesr';
import { cesrEncode, CESR_CODES } from '../../crypto/cesr.js';
import { encodeNonce, NONCE_BYTES } from '../../crypto/cesr-v2.js';
import { sha256, blake2b256 } from '../../crypto/primitives.js';
import {
  NULL_VID,
  encodeVid,
  encodeDigest,
  asDigestCode,
  TSP_FIELD_SCS,
  TSP_FIELD_CTL,
  TSP_FIELD_HOP,
  TSP_FIELD_RFI,
  TSP_FIELD_RFA,
  TSP_FIELD_RFD,
  TSP_FIELD_PAD,
  type DigestCode,
} from '../fields.js';
import { TSP_CURRENT_VERSION_STRING } from '../version.js';
import {
  cesrTextToBinary,
  isCounterFamily,
  peekCounter,
  peekMatter,
  quadlets,
  text,
  utf8,
} from './cesr-guards.js';
import type { TspDigest, TspPayload, Vid } from './types.js';

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/** The empty Padding_Field (`4BAA`) — a zero-length Bytes primitive. */
export const EMPTY_PADDING = NULL_VID;

/**
 * Every variable-length Bytes code, small and Big: `4B/5B/6B` and
 * `7AAB/8AAB/9AAB`. Used to check that a field which must be a Bytes primitive
 * really is one, rather than a fixed-size primitive that happens to parse.
 */
const VARIABLE_BYTES_CODES = new Set<string>([
  Matter.Code.Bytes_L0,
  Matter.Code.Bytes_L1,
  Matter.Code.Bytes_L2,
  Matter.Code.Bytes_Big_L0,
  Matter.Code.Bytes_Big_L1,
  Matter.Code.Bytes_Big_L2,
]);

/**
 * The empty routing field: `Reply_Path` and `Referral_Field` are written as
 * `-JAA` (`-J` counter, count 0) because this implementation only handles
 * DIRECT messages.
 *
 * Routed mode, referral (parallel relationships) and nested messages are not
 * implemented; those forms are *rejected with a named error* rather than
 * mis-sliced, because a silent misparse in the handshake is the failure class
 * this codec exists to remove.
 */
export const EMPTY_ROUTING_FIELD = '-JAA';

/**
 * The dummy filling the digest's own slot during SAID derivation: 0x23 over the
 * full encoded length of a 256-bit digest primitive (1 code + 32 bytes = 33
 * bytes, which is exactly 11 quadlets).
 */
const DIGEST_DUMMY_TEXT = Buffer.from(new Uint8Array(33).fill(0x23)).toString('base64url');

/** HPKE `info` input for TSP (the five bytes `YTSP-`). */
export const TSP_HPKE_INFO = utf8('YTSP-');

/** Thrown for a TSP 1.0 feature this implementation does not support. */
export class UnsupportedTspFeatureError extends SyntaxError {
  constructor(feature: string) {
    super(`unsupported TSP feature: ${feature} (this implementation handles DIRECT messages only)`);
    this.name = 'UnsupportedTspFeatureError';
  }
}

// ---------------------------------------------------------------------------
// Field encoders
// ---------------------------------------------------------------------------

/** Encode a VID payload field, or the NULL VID (`4BAA`) when absent. */
export function encodeVidField(vid: Vid | null | undefined): string {
  return vid ? encodeVid(utf8(vid)) : NULL_VID;
}

/** Decode a VID payload field; the NULL VID decodes to `null`. */
export function decodeVidField(raw: Uint8Array): Vid | null {
  return raw.length === 0 ? null : text(raw);
}

function genericGroup(content: string): string {
  return Counter.v2.GenericGroup(quadlets(content)).text() + content;
}

/** Wrap upper-layer bytes as `-A##` holding exactly one Bytes primitive. */
export function encodeBodyGroup(body: Uint8Array): string {
  return genericGroup(cesrEncode(CESR_CODES.VARIABLE_BYTES, body));
}


// ---------------------------------------------------------------------------
// Payload encoding
// ---------------------------------------------------------------------------

/**
 * Assemble a payload's fields.
 *
 * @param forSaid  when true, omit the Padding_Field and fill the derived digest
 *                 slot with the 0x23 dummy (spec §7.2.1)
 */
function payloadFields(
  payload: TspPayload,
  payloadVidSender: Vid | null,
  forSaid: boolean,
): string {
  const vid = encodeVidField(payloadVidSender);
  const padding = forSaid ? '' : EMPTY_PADDING;

  switch (payload.type) {
    case 'TSP_GEN':
    case 'TSP_CTL':
      // A body carries no digest, so the SAID rules never apply to it.
      return (payload.type === 'TSP_GEN' ? TSP_FIELD_SCS : TSP_FIELD_CTL) + vid + padding +
        encodeBodyGroup(payload.body);

    case 'TSP_RFI': {
      const digest = forSaid || !payload.digest
        ? DIGEST_DUMMY_TEXT
        : encodeDigest(payload.digest.code, payload.digest.bytes);
      return TSP_FIELD_RFI + vid + digest + encodeNonce(payload.nonce) +
        EMPTY_ROUTING_FIELD + // Reply_Path  (empty => reply directly)
        EMPTY_ROUTING_FIELD + // Referral_Field (empty => not a referral)
        padding;
    }

    case 'TSP_RFA': {
      const reply = forSaid || !payload.replyDigest
        ? DIGEST_DUMMY_TEXT
        : encodeDigest(payload.replyDigest.code, payload.replyDigest.bytes);
      return TSP_FIELD_RFA + vid + encodeDigest(payload.digest.code, payload.digest.bytes) +
        reply + padding;
    }

    case 'TSP_RFD':
      return TSP_FIELD_RFD + vid + encodeDigest(payload.digest.code, payload.digest.bytes) + padding;

    case 'TSP_PAD':
      return TSP_FIELD_PAD + vid + encodeNonce(payload.nonce) + padding;

    default:
      throw new Error(
        `payloadFields: unsupported payload type ${JSON.stringify((payload as { type: string }).type)}`,
      );
  }
}

/**
 * Encode a payload as the `-Z##`-framed text that goes on the wire when
 * signed-only, and that becomes the HPKE plaintext when confidential.
 */
export function encodePayload(payload: TspPayload, payloadVidSender: Vid | null): string {
  const fields = payloadFields(payload, payloadVidSender, false);
  return Counter.v2.ESSRPayloadGroup(quadlets(fields)).text() + fields;
}

/**
 * The self-addressing (SAID) digest of a relationship-forming payload.
 *
 * `payloadVidSender` is the VID actually carried in the payload's sender field
 * (the real sender for a confidential payload, NULL for a signed-only one) — it
 * is part of the digest input, so it must be the value that will be encoded,
 * not the envelope's.
 */
export function computeSaidDigest(params: {
  kind: 'RFI' | 'RFA';
  vidSender: Vid;
  vidReceiver: Vid | null;
  payloadVidSender: Vid | null;
  /** Required for `RFI`. */
  nonce?: Uint8Array;
  /** Required for `RFA` — the echoed request digest. */
  requestDigest?: TspDigest;
  /** Hash to derive with; defaults to SHA2-256 (`I`). */
  code?: DigestCode;
}): TspDigest {
  const code = params.code ?? 'I';

  const fields = params.kind === 'RFI'
    ? payloadFields(
        { type: 'TSP_RFI', nonce: requireNonce(params.nonce) },
        params.payloadVidSender,
        true,
      )
    : payloadFields(
        { type: 'TSP_RFA', digest: requireDigest(params.requestDigest) },
        params.payloadVidSender,
        true,
      );

  const input =
    TSP_CURRENT_VERSION_STRING +
    encodeVidField(params.vidSender) +
    encodeVidField(params.vidReceiver) +
    fields;

  const bytes = code === 'F'
    ? blake2b256(cesrTextToBinary(input))
    : sha256(cesrTextToBinary(input));
  return { code, bytes };
}

function requireNonce(nonce: Uint8Array | undefined): Uint8Array {
  if (!nonce) throw new Error('computeSaidDigest: RFI requires a nonce');
  if (nonce.length !== NONCE_BYTES) {
    throw new RangeError(`computeSaidDigest: nonce must be ${NONCE_BYTES} bytes, got ${nonce.length}`);
  }
  return nonce;
}

function requireDigest(digest: TspDigest | undefined): TspDigest {
  if (!digest) throw new Error('computeSaidDigest: RFA requires the request digest');
  return digest;
}

// ---------------------------------------------------------------------------
// Payload decoding
// ---------------------------------------------------------------------------
/** Read a digest field: a one-character derivation code (`I`/`F`) plus 32 bytes. */
function decodeDigestField(fields: string, off: number): { digest: TspDigest; n: number } {
  const peek = peekMatter(fields.slice(off));
  const code = asDigestCode(peek.code);
  if (peek.raw.length !== 32) {
    throw new SyntaxError(`digest field must hold 32 bytes, got ${peek.raw.length}`);
  }
  return { digest: { code, bytes: peek.raw }, n: peek.n };
}

/** Read the Padding_Field (a Bytes primitive of any length; `4BAA` when empty). */
function decodePaddingField(fields: string, off: number): number {
  const peek = peekMatter(fields.slice(off));
  if (!VARIABLE_BYTES_CODES.has(peek.code)) {
    throw new SyntaxError(
      `padding field must be a variable-length Bytes primitive, got code ${JSON.stringify(peek.code)}`,
    );
  }
  return off + peek.n;
}

/** Read the `-A##` group and return the single Bytes primitive it must contain. */
function decodeBodyGroup(fields: string, off: number): { body: Uint8Array; n: number } {
  const group = peekCounter(fields.slice(off));
  if (!isCounterFamily(group.code, 'A')) {
    throw new SyntaxError(`expected an -A## generic group, got counter ${JSON.stringify(group.code)}`);
  }
  const start = off + group.n;
  const end = start + group.count * 4;
  if (end > fields.length) {
    throw new SyntaxError('-A## group runs past the end of the payload');
  }
  const content = fields.slice(start, end);
  const prim = peekMatter(content);
  if (!VARIABLE_BYTES_CODES.has(prim.code)) {
    throw new SyntaxError(
      `-A## group must hold a Bytes primitive, got code ${JSON.stringify(prim.code)}`,
    );
  }
  // The count MUST equal the encoded length of the enclosed primitive, and the
  // group MUST hold exactly one of them (spec 9.4.7).
  if (prim.n !== content.length) {
    throw new SyntaxError(
      `-A## group must hold exactly one Bytes primitive: count covers ${content.length} chars ` +
      `but the primitive occupies ${prim.n}`,
    );
  }
  return { body: prim.raw, n: end };
}

/** Reject a non-empty routing field rather than mis-slicing whatever follows it. */
function decodeEmptyRoutingField(fields: string, off: number, name: string): number {
  const probe = peekCounter(fields.slice(off));
  if (!isCounterFamily(probe.code, 'J')) {
    throw new SyntaxError(
      `expected ${name} to be a -J## hop list, got counter ${JSON.stringify(probe.code)}`,
    );
  }
  if (probe.count !== 0) {
    throw new UnsupportedTspFeatureError(
      `${name} with ${probe.count} quadlet(s) of routing data (routed mode / referral)`,
    );
  }
  return off + probe.n;
}


/** A decoded payload plus the VID its sender field carried. */
export interface DecodedPayload {
  payload: TspPayload;
  /** VID from the payload's sender field, or null when it carried the NULL VID. */
  payloadVidSender: Vid | null;
}

function assertConsumed(fields: string, off: number, tag: string): void {
  if (off !== fields.length) {
    throw new SyntaxError(
      `${tag} payload has ${fields.length - off} unexpected trailing character(s) after its last field`,
    );
  }
}

/**
 * Decode a `-Z##`-framed payload — the plaintext of a message, whether it
 * arrived in the clear or was decrypted out of an HPKE cipher.
 *
 * @throws SyntaxError on any structural violation, including trailing content
 * @throws UnsupportedTspFeatureError for XHOP (nested / routed) payloads
 */
export function decodePayload(region: string): DecodedPayload {
  const p = peekCounter(region);
  if (!isCounterFamily(p.code, 'Z')) {
    throw new SyntaxError(`expected a -Z## payload, got counter ${JSON.stringify(p.code)}`);
  }
  const fields = region.slice(p.n);
  if (fields.length !== p.count * 4) {
    throw new SyntaxError(
      `-Z## count covers ${p.count * 4} chars but the payload carries ${fields.length}`,
    );
  }

  const tag = fields.slice(0, 4);
  const vidField = peekMatter(fields.slice(4));
  const payloadVidSender = decodeVidField(vidField.raw);
  let off = vidField.n + 4;

  switch (tag) {
    case TSP_FIELD_SCS:
    case TSP_FIELD_CTL: {
      off = decodePaddingField(fields, off);
      const { body, n } = decodeBodyGroup(fields, off);
      assertConsumed(fields, n, tag);
      return {
        payload: { type: tag === TSP_FIELD_SCS ? 'TSP_GEN' : 'TSP_CTL', body },
        payloadVidSender,
      };
    }

    case TSP_FIELD_RFI: {
      const { digest, n: digestLen } = decodeDigestField(fields, off);
      off += digestLen;
      const nonce = peekMatter(fields.slice(off));
      if (nonce.code !== '0A' || nonce.raw.length !== NONCE_BYTES) {
        throw new SyntaxError(
          `XRFI nonce must be a 0A Salt_128 primitive, got ${JSON.stringify(nonce.code)}`,
        );
      }
      off += nonce.n;
      off = decodeEmptyRoutingField(fields, off, 'Reply_Path');
      off = decodeEmptyRoutingField(fields, off, 'Referral_Field');
      off = decodePaddingField(fields, off);
      assertConsumed(fields, off, tag);
      return { payload: { type: 'TSP_RFI', nonce: nonce.raw, digest }, payloadVidSender };
    }

    case TSP_FIELD_RFA: {
      const { digest, n: digestLen } = decodeDigestField(fields, off);
      off += digestLen;
      const { digest: replyDigest, n: replyLen } = decodeDigestField(fields, off);
      off += replyLen;
      off = decodePaddingField(fields, off);
      assertConsumed(fields, off, tag);
      return { payload: { type: 'TSP_RFA', digest, replyDigest }, payloadVidSender };
    }

    case TSP_FIELD_RFD: {
      const { digest, n: digestLen } = decodeDigestField(fields, off);
      off += digestLen;
      off = decodePaddingField(fields, off);
      assertConsumed(fields, off, tag);
      return { payload: { type: 'TSP_RFD', digest }, payloadVidSender };
    }

    case TSP_FIELD_PAD: {
      const nonce = peekMatter(fields.slice(off));
      if (nonce.code !== '0A' || nonce.raw.length !== NONCE_BYTES) {
        throw new SyntaxError(
          `XPAD nonce must be a 0A Salt_128 primitive, got ${JSON.stringify(nonce.code)}`,
        );
      }
      off += nonce.n;
      off = decodePaddingField(fields, off);
      assertConsumed(fields, off, tag);
      return { payload: { type: 'TSP_PAD', nonce: nonce.raw }, payloadVidSender };
    }

    default:
      if (tag === TSP_FIELD_HOP) {
        throw new UnsupportedTspFeatureError('XHOP (nested or routed message)');
      }
      throw new SyntaxError(`unknown payload type ${JSON.stringify(tag)}`);
  }
}

/** True when the payload position holds an HPKE-Base cipher rather than a `-Z##` payload. */
export function isSealedPayload(payloadText: string): boolean {
  return !payloadText.startsWith('-');
}

/** Lowercase hex of a digest, for logs and logs-only correlation. */
export function digestHex(digest: TspDigest): string {
  return Buffer.from(digest.bytes).toString('hex');
}

