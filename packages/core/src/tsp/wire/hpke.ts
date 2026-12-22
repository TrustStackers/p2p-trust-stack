// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-TrustStackers-Commercial
// Copyright (C) 2026 Trust Stackers

/**
 * HPKE-Base sealing and opening of a whole TSP payload (spec §8.2.2).
 *
 * ## What is encrypted
 *
 * The **entire `-Z##`-framed plaintext payload** — type code, `VID_sndr`
 * field, padding and body — converted to its binary (CESR octet) form. That is
 * the "Confidential_Fields_Plaintext" of the spec, and it is why a receiver
 * learns the payload type only *after* decrypting.
 *
 * ## Associated data
 *
 * `aad` is the binary form of the envelope prefix: the version and both VIDs,
 * exactly as they appear on the wire. This is what binds the ciphertext to the
 * sender identity that the signature also covers (ESSR), so a ciphertext that
 * does not open under the receiver-computed `aad` MUST be rejected.
 *
 * ## Which KEM
 *
 * The recipient's encryption key type selects the KEM: MLKEM768-X25519 when it
 * publishes `#key-kem`, DHKEM(X25519) otherwise. A CESR HPKE-Base cipher carries
 * no KEM identifier, and a sender may legitimately have picked either for a
 * recipient that publishes both, so the opener tries the expected split first
 * and the other second — the AEAD tag means at most one can produce a plaintext.
 */

import { decodeHpkeBaseCipher, encodeHpkeBaseCipher } from '../../crypto/cesr-v2.js';
import { hpkeBaseOpen, hpkeBaseSeal, importHpkeKeyPair, importHpkePublicKey, deriveHpkeEphemeralKeyPair } from '../../crypto/primitives.js';
import { hpkeHybridOpen, hpkeHybridSeal } from '../../crypto/ml-kem-x25519.js';
import { MLKEM768_X25519_ENC_BYTES } from '../../crypto/pqc.js';
import { TSP_HPKE_INFO } from './payload.js';
import type { TspDecryptionKeys, TspSealTarget } from './types.js';

/** HPKE encapsulated-key size for DHKEM(X25519). */
export const X25519_ENC_SIZE = 32;

/** Which KEM a confidential message actually used. */
export type ConfidentialKem = 'classical' | 'hybrid';

/**
 * Seal a plaintext payload to the recipient's encryption key.
 *
 * @param plaintext  binary form of the `-Z##` payload
 * @param aad        binary form of the envelope prefix (version + both VIDs)
 * @param target     the recipient's published encryption key(s)
 * @returns the CESR text of the `enc ‖ ct` cipher primitive
 * @throws if the target publishes neither an agreement key nor a hybrid KEM key
 */
export async function sealPayload(params: {
  plaintext: Uint8Array;
  aad: Uint8Array;
  target: TspSealTarget;
  /** Deterministic HPKE sender key (`ikmE`) — test-vector reproduction only. */
  senderIkm?: Uint8Array;
}): Promise<{ cipherText: string; kem: ConfidentialKem }> {
  const { plaintext, aad, target } = params;

  if (target.recipientKemKey) {
    const { enc, ciphertext } = await hpkeHybridSeal(
      target.recipientKemKey,
      plaintext,
      TSP_HPKE_INFO,
      aad,
    );
    return { cipherText: encodeHpkeBaseCipher(concat(enc, ciphertext)), kem: 'hybrid' };
  }

  if (target.recipientAgreementKey) {
    const { enc, ciphertext } = await hpkeBaseSeal(
      await importHpkePublicKey(target.recipientAgreementKey),
      plaintext,
      TSP_HPKE_INFO,
      aad,
      params.senderIkm
        ? { ephemeralKeyPair: await deriveHpkeEphemeralKeyPair(params.senderIkm) }
        : undefined,
    );
    return { cipherText: encodeHpkeBaseCipher(concat(enc, ciphertext)), kem: 'classical' };
  }

  throw new Error(
    'sealPayload: the recipient publishes neither an MLKEM768-X25519 key (#key-kem) nor an ' +
    'X25519 agreement key — send signed-only rather than inventing a key',
  );
}

/**
 * Open a confidential payload with this endpoint's own keys.
 *
 * @returns the plaintext payload bytes plus which KEM opened them, or
 *          `undefined` when neither attempt authenticated (wrong key, corrupt
 *          frame, or not sealed to this identity). The AEAD failing is
 *          conclusive, so callers must not treat it as retryable.
 */
export async function openPayload(params: {
  cipherText: string;
  aad: Uint8Array;
  keys: TspDecryptionKeys;
}): Promise<{ plaintext: Uint8Array; kem: ConfidentialKem } | undefined> {
  const cipher = decodeHpkeBaseCipher(params.cipherText);

  const attempts: Array<{ kem: ConfidentialKem; encSize: number }> = params.keys.expectHybrid
    ? [
        { kem: 'hybrid', encSize: MLKEM768_X25519_ENC_BYTES },
        { kem: 'classical', encSize: X25519_ENC_SIZE },
      ]
    : [
        { kem: 'classical', encSize: X25519_ENC_SIZE },
        { kem: 'hybrid', encSize: MLKEM768_X25519_ENC_BYTES },
      ];

  for (const attempt of attempts) {
    if (cipher.length <= attempt.encSize) continue;

    const enc = cipher.slice(0, attempt.encSize);
    const ct = cipher.slice(attempt.encSize);

    try {
      if (attempt.kem === 'hybrid') {
        const kp = params.keys.hybridKemKeyPair;
        if (!kp) continue;
        const plaintext = await hpkeHybridOpen(
          kp.secretKey,
          enc,
          ct,
          TSP_HPKE_INFO,
          params.aad,
          kp.publicKey,
        );
        return { plaintext, kem: 'hybrid' };
      }

      const kp = params.keys.agreementKeyPair;
      if (!kp) continue;
      const plaintext = await hpkeBaseOpen(
        await importHpkeKeyPair(kp),
        enc,
        ct,
        TSP_HPKE_INFO,
        params.aad,
      );
      return { plaintext, kem: 'classical' };
    } catch {
      // Wrong KEM/split (or not ours) — try the other.
    }
  }

  return undefined;
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}
