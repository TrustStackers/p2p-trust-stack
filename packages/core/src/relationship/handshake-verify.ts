// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-TrustStackers-Commercial
// Copyright (C) 2026 Trust Stackers

/**
 * Shared RFI/RFA/RFD digest verification — TSP 1.0 §7.2.1 and §7.6.
 *
 * The digest a peer computes over `TSP_Version + VID_sndr + VID_rcvr + payload`
 * MUST be re-derived on receipt: it is what the relationship record keys on, so
 * accepting a wrong one silently binds the wrong invite.
 *
 * ## Hash agility
 *
 * The digest's own CESR derivation code selects the hash (`I` = SHA2-256,
 * `F` = Blake2b-256), and the recomputation MUST use that same hash. An inviter
 * that chose Blake2b is not misbehaving, so refusing it would break interop
 * rather than enforce anything.
 *
 * ## Why the result is returned, not thrown
 *
 * Callers decline with an `XRFD` carrying the offending digest so the peer fails
 * immediately instead of polling until it times out with no reason. They log
 * `reason` verbatim.
 */

import { computeSaidDigest } from '../tsp/wire/payload.js';
import type { TspDigest, Vid } from '../tsp/wire/types.js';

/** Machine-readable reason a handshake message was rejected. */
export type HandshakeRejectReason =
  | 'rfi_addressed_elsewhere'
  | 'rfi_digest_mismatch'
  | 'rfa_addressed_elsewhere'
  | 'rfa_digest_mismatch'
  | 'rfa_reply_digest_mismatch';

/** Verification outcome. `detail` is safe to log (hex prefixes only). */
export type HandshakeVerification =
  | { ok: true }
  | { ok: false; reason: HandshakeRejectReason; detail: string };

/** Short hex prefix of a digest, for correlating two logs. */
function hex8(bytes: Uint8Array | undefined): string {
  if (!bytes || bytes.length === 0) return 'none';
  return Buffer.from(bytes.subarray(0, 8)).toString('hex');
}

/** Short, log-safe rendering of a DID/VID. */
function short(vid: string | null | undefined): string {
  if (!vid) return 'none';
  return vid.length > 32 ? `${vid.slice(0, 32)}…` : vid;
}

/** Byte equality; a missing digest is never equal. */
export function sameDigest(a: TspDigest | undefined, b: TspDigest | undefined): boolean {
  if (!a || !b || a.bytes.length !== b.bytes.length) return false;
  let diff = 0;
  for (let i = 0; i < a.bytes.length; i++) diff |= a.bytes[i] ^ b.bytes[i];
  return diff === 0;
}

/**
 * Verify an inbound invite's self-addressing digest.
 *
 * `localDid` is the DID the invite was ADDRESSED to — our own identity DID. A
 * peer that addressed a different DID produces a digest that cannot match, so a
 * mismatch here means the sender used a stale/mismatched OOBI.
 */
export function verifyRfiDigest(params: {
  vidSender: Vid;
  localDid: Vid;
  /**
   * The VID the payload's own sender field carried. For a confidential invite it
   * is the real sender VID and is part of the digest input; for a signed-only one
   * it is the NULL VID (reported as `null`).
   */
  payloadVidSender: Vid | null;
  nonce: Uint8Array;
  digest: TspDigest | undefined;
  /**
   * The receiver VID from the SIGNATURE-VERIFIED envelope. When provided, an
   * invite addressed to a different DID is reported as `rfi_addressed_elsewhere`
   * — the precise symptom of a stale/mismatched OOBI — instead of being lumped in
   * with a digest mismatch.
   */
  receiverVid?: Vid | null;
}): HandshakeVerification {
  if (!params.digest) {
    return { ok: false, reason: 'rfi_digest_mismatch', detail: 'invite carries no digest' };
  }
  if (params.receiverVid !== undefined && params.receiverVid !== params.localDid) {
    return {
      ok: false,
      reason: 'rfi_addressed_elsewhere',
      detail: `addressed=${short(params.receiverVid)} ours=${short(params.localDid)}`,
    };
  }

  const expected = computeSaidDigest({
    kind: 'RFI',
    vidSender: params.vidSender,
    vidReceiver: params.localDid,
    payloadVidSender: params.payloadVidSender,
    nonce: params.nonce,
    code: params.digest.code,
  });

  if (!sameDigest(params.digest, expected)) {
    return {
      ok: false,
      reason: 'rfi_digest_mismatch',
      detail: `expected=${hex8(expected.bytes)} actual=${hex8(params.digest.bytes)}`,
    };
  }
  return { ok: true };
}

/**
 * Verify an inbound accept.
 *
 * Two independent checks:
 *  - `digest` must equal the digest of the RFI we sent (only checkable by the
 *    initiator, which passes `expectedRfiDigest` from its stored record);
 *  - `replyDigest` must be the self-addressing digest of THIS accept, over the
 *    echoed request digest. Checkable on both sides.
 */
export function verifyRfaDigests(params: {
  vidSender: Vid;
  localDid: Vid;
  payloadVidSender: Vid | null;
  digest: TspDigest | undefined;
  replyDigest: TspDigest | undefined;
  /** Digest of the RFI we sent; omit when we did not initiate. */
  expectedRfiDigest?: TspDigest;
  /** Receiver VID from the signature-verified envelope (see verifyRfiDigest). */
  receiverVid?: Vid | null;
}): HandshakeVerification {
  if (params.receiverVid !== undefined && params.receiverVid !== params.localDid) {
    return {
      ok: false,
      reason: 'rfa_addressed_elsewhere',
      detail: `addressed=${short(params.receiverVid)} ours=${short(params.localDid)}`,
    };
  }
  if (!params.digest) {
    return { ok: false, reason: 'rfa_digest_mismatch', detail: 'missing echoed request digest' };
  }
  if (params.expectedRfiDigest && !sameDigest(params.digest, params.expectedRfiDigest)) {
    return {
      ok: false,
      reason: 'rfa_digest_mismatch',
      detail: `expected=${hex8(params.expectedRfiDigest.bytes)} actual=${hex8(params.digest.bytes)}`,
    };
  }

  const expectedReply = computeSaidDigest({
    kind: 'RFA',
    vidSender: params.vidSender,
    vidReceiver: params.localDid,
    payloadVidSender: params.payloadVidSender,
    requestDigest: params.digest,
    code: params.replyDigest?.code ?? 'I',
  });

  if (!sameDigest(params.replyDigest, expectedReply)) {
    return {
      ok: false,
      reason: 'rfa_reply_digest_mismatch',
      detail: `expected=${hex8(expectedReply.bytes)} actual=${hex8(params.replyDigest?.bytes)}`,
    };
  }
  return { ok: true };
}

/**
 * Decide what an inbound cancellation names (§7.6).
 *
 * A receiver MUST recognise a `TSP_RFD` whose Digest equals EITHER the Digest or
 * the Reply_Digest of the relationship, and MUST ignore one that matches
 * neither — otherwise anyone able to send a signed decline could cancel an
 * arbitrary relationship.
 *
 * @returns `decline` when it answers an invite we have not accepted, `cancel`
 *          when it ends an established relationship, `none` when it names
 *          nothing we hold
 */
export function classifyRfd(params: {
  digest: TspDigest | undefined;
  rfiDigest?: TspDigest;
  replyDigest?: TspDigest;
}): 'decline' | 'cancel' | 'none' {
  if (!params.digest) return 'none';
  if (sameDigest(params.digest, params.replyDigest)) return 'cancel';
  if (sameDigest(params.digest, params.rfiDigest)) return 'decline';
  return 'none';
}

