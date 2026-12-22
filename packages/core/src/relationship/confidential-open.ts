// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-TrustStackers-Commercial
// Copyright (C) 2026 Trust Stackers

/**
 * Confidential open — the ONE entry point both TSP receivers use.
 *
 * ## Why this module still exists
 *
 * TSP 1.0 moved the HPKE work inside the message codec (`tspOpen` decrypts, then
 * checks the inner sender VID against the envelope). Two independent receivers
 * still need to agree on how a *failed* open is reported — the agent's
 * `RelationshipManager` (which owns the relationship table) and the utility
 * server's `tsp-bridge` (which has its own store) — so that rule lives here, in
 * one place, rather than being re-derived at each call site.
 *
 * ## The rule
 *
 *   - a payload that opens ⇒ the caller acts on it;
 *   - a payload that will not open under either KEM ⇒ `undefined`. The AEAD
 *     failing is conclusive (wrong identity, or a corrupt frame), so this is NOT
 *     retryable;
 *   - anything else (a bad signature, a malformed frame, an unsupported version)
 *     throws. Those are structurally different failures and must not be
 *     reported to a caller as "could not decrypt".
 *
 * A CESR HPKE-Base cipher carries no KEM identifier, and a recipient that
 * publishes both an X25519 and an MLKEM768-X25519 key may legitimately be sealed
 * to under either, so the codec tries the expected split first and the other
 * second; the AEAD tag means at most one can produce a plaintext.
 */

import { tspOpen, TspDecryptError } from '../tsp/wire/message.js';
import type { TspEnvelope, TspPayload, TspDecryptionKeys, Vid } from '../tsp/wire/types.js';

/** Which KEM actually opened the message. */
export type ConfidentialKem = 'hybrid' | 'classical';

/** A successfully opened confidential payload. */
export interface ConfidentialOpenResult {
  /** The payload that was inside the ciphertext. */
  payload: TspPayload;
  /** The full opened envelope (sender/receiver VIDs, KEM used). */
  envelope: TspEnvelope;
  /** Which KEM opened it. */
  used: ConfidentialKem;
  /**
   * True when `used` is not the KEM the caller's stored record implied — the
   * stored peer keys are stale. The payload is still authentic (the AEAD only
   * opens under the right key), so callers should accept it and log the drift.
   */
  mismatch: boolean;
}

export interface OpenConfidentialMessageParams {
  /** The whole sealed TSP message. */
  message: Uint8Array;
  /** The sender's verification key, resolved from the envelope's sender VID. */
  senderPublicKey: Uint8Array;
  /** This endpoint's decryption keys. */
  decryption: TspDecryptionKeys;
  /**
   * Whether the caller's record says the sender's key is the hybrid KEM. Only
   * affects the order of the two attempts.
   */
  expectHybrid?: boolean;
}

/**
 * Open a confidential TSP message.
 *
 * @returns the payload plus which KEM opened it, or `undefined` when neither
 *          attempt authenticated
 */
export async function openConfidentialMessage(
  params: OpenConfidentialMessageParams,
): Promise<ConfidentialOpenResult | undefined> {
  let envelope: TspEnvelope;
  try {
    envelope = await tspOpen({
      message: params.message,
      senderPublicKey: params.senderPublicKey,
      decryption: { ...params.decryption, expectHybrid: params.expectHybrid },
    });
  } catch (err) {
    if (err instanceof TspDecryptError) return undefined;
    throw err;
  }

  if (!envelope.confidential || !envelope.kem) return undefined;

  return {
    payload: envelope.payload,
    envelope,
    used: envelope.kem,
    mismatch: params.expectHybrid !== undefined && (envelope.kem === 'hybrid') !== params.expectHybrid,
  };
}

/** The sender VID an opened confidential payload is bound to. */
export function openedSender(envelope: TspEnvelope): Vid {
  return envelope.vidSender;
}
