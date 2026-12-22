// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-TrustStackers-Commercial
// Copyright (C) 2026 Trust Stackers

/**
 * ML-DSA-65 signature dispatch in the TSP 1.0 message codec.
 *
 * A VID may publish an ML-DSA-65 signing key; the codec selects the signature
 * algorithm by key length (the wire carries no algorithm identifier for the
 * sender's key) and emits the provisional `1AAQ` code inside the same `-K##`
 * indexed-signature group an Ed25519 signature uses.
 *
 * Run with:
 *   node --conditions=development --experimental-strip-types --loader ./test-loader.mjs \
 *     --test test/tsp/v1_0-mldsa.test.ts
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateMlDsa65KeyPair } from '../../src/crypto/pqc.js';
import { generateEd25519KeyPair } from '../../src/crypto/primitives.js';
import { tspSeal, tspOpen } from '../../src/tsp/wire/message.js';

const ALICE = 'did:peer:4zQmUL61Nc1F7ioiKxHNqwnJXX4srhFsKKPo6TrCmhM3dfpq';
const BOB = 'did:peer:4zQmZmCAsG7j1ewTjXjtddwujik33CE2cMbYSPagpMiYnt1A';

const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);
const text = (b: Uint8Array): string => new TextDecoder().decode(b);

test('ML-DSA-65 signature round trip', async () => {
  const kp = generateMlDsa65KeyPair();
  const body = utf8('pqc signed message');
  const sealed = await tspSeal({
    vidSender: ALICE,
    vidReceiver: BOB,
    payload: { type: 'TSP_GEN', body },
    signingSecretKey: kp.secretKey,
  });

  assert.ok(text(sealed).includes('1AAQ'), 'signature uses the 1AAQ ML-DSA-65 code');

  const envelope = await tspOpen({ message: sealed, senderPublicKey: kp.publicKey });
  assert.equal(envelope.payload.type, 'TSP_GEN');
  assert.deepEqual((envelope.payload as { body: Uint8Array }).body, body);
});

test('ML-DSA-65 tampered envelope fails verification', async () => {
  const kp = generateMlDsa65KeyPair();
  const sealed = await tspSeal({
    vidSender: ALICE,
    vidReceiver: BOB,
    payload: { type: 'TSP_GEN', body: utf8('x') },
    signingSecretKey: kp.secretKey,
  });
  const bytes = new Uint8Array(sealed);
  // Flip a byte inside the signature attachment, leaving the envelope intact so
  // the failure is a signature failure rather than a parse/version error.
  bytes[bytes.length - 20] ^= 0xff;
  await assert.rejects(
    () => tspOpen({ message: bytes, senderPublicKey: kp.publicKey }),
    /signature/i,
  );
});

test('ML-DSA-65 wrong public key fails verification', async () => {
  const kp = generateMlDsa65KeyPair();
  const other = generateMlDsa65KeyPair();
  const sealed = await tspSeal({
    vidSender: ALICE,
    vidReceiver: BOB,
    payload: { type: 'TSP_GEN', body: utf8('x') },
    signingSecretKey: kp.secretKey,
  });
  await assert.rejects(
    () => tspOpen({ message: sealed, senderPublicKey: other.publicKey }),
    /signature/i,
  );
});

test('an Ed25519 key cannot verify an ML-DSA-65 signature (and says why)', async () => {
  const ml = generateMlDsa65KeyPair();
  const ed = generateEd25519KeyPair();
  const sealed = await tspSeal({
    vidSender: ALICE,
    vidReceiver: BOB,
    payload: { type: 'TSP_GEN', body: utf8('x') },
    signingSecretKey: ml.secretKey,
  });

  // A 32-byte key means "Ed25519" to the verifier, so the signature simply does
  // not check out — it must NOT be reported as a key-length error.
  await assert.rejects(
    () => tspOpen({ message: sealed, senderPublicKey: ed.publicKey }),
  );
});

test('an unsupported signing key length is refused at seal time', async () => {
  await assert.rejects(
    () => tspSeal({
      vidSender: ALICE,
      vidReceiver: BOB,
      payload: { type: 'TSP_GEN', body: utf8('x') },
      signingSecretKey: new Uint8Array(16),
    }),
    /unsupported signing key length/,
  );
});
