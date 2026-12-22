// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-TrustStackers-Commercial
// Copyright (C) 2026 Trust Stackers

/**
 * `openConfidentialMessage` — the one confidential-open rule both TSP receivers
 * share (the agent's RelationshipManager and the utility server's tsp-bridge).
 *
 * Its contract is deliberately narrow: a payload that opens is returned; a
 * payload that will NOT open under either KEM is `undefined` (conclusive, not
 * retryable); anything structurally wrong — a bad signature, a malformed frame,
 * an unsupported version — THROWS, because reporting those as "could not
 * decrypt" would misdiagnose a peer as having a stale key.
 *
 * Run with:
 *   node --conditions=development --experimental-strip-types --loader ./test-loader.mjs \
 *     --test test/relationship/confidential-open.test.ts
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  generateEd25519KeyPair,
  generateX25519KeyPair,
} from '../../src/crypto/primitives.js';
import { generateMlKem768X25519KeyPair } from '../../src/crypto/pqc.js';
import { tspSeal } from '../../src/tsp/wire/message.js';
import { openConfidentialMessage } from '../../src/relationship/confidential-open.js';

const ALICE = 'did:peer:4zQmUL61Nc1F7ioiKxHNqwnJXX4srhFsKKPo6TrCmhM3dfpq';
const BOB = 'did:peer:4zQmZmCAsG7j1ewTjXjtddwujik33CE2cMbYSPagpMiYnt1A';
const BODY = new TextEncoder().encode('confidential body');

async function sealFor(kind: 'classical' | 'hybrid' | 'clear'): Promise<{
  message: Uint8Array;
  sender: { secretKey: Uint8Array; publicKey: Uint8Array };
  agreement: { secretKey: Uint8Array; publicKey: Uint8Array };
  hybrid: { secretKey: Uint8Array; publicKey: Uint8Array };
}> {
  const sender = generateEd25519KeyPair();
  const agreement = generateX25519KeyPair();
  const hybrid = generateMlKem768X25519KeyPair();

  const seal = kind === 'hybrid'
    ? { recipientKemKey: hybrid.publicKey }
    : kind === 'classical'
      ? { recipientAgreementKey: agreement.publicKey }
      : undefined;

  const message = await tspSeal({
    vidSender: ALICE,
    vidReceiver: BOB,
    payload: { type: 'TSP_GEN', body: BODY },
    signingSecretKey: sender.secretKey,
    ...(seal ? { seal } : {}),
  });

  return { message, sender, agreement, hybrid };
}

test('opens a sealed classical message and reports the KEM', async () => {
  const { message, sender, agreement } = await sealFor('classical');
  const opened = await openConfidentialMessage({
    message,
    senderPublicKey: sender.publicKey,
    decryption: { agreementKeyPair: agreement },
  });

  assert.ok(opened, 'the message opens');
  assert.equal(opened.used, 'classical');
  assert.equal(opened.mismatch, false);
  assert.deepEqual((opened.payload as { body: Uint8Array }).body, BODY);
  assert.equal(opened.envelope.vidSender, ALICE);
});

test('opens a sealed hybrid message and flags a stale stored key as a mismatch', async () => {
  const { message, sender, hybrid } = await sealFor('hybrid');
  const opened = await openConfidentialMessage({
    message,
    senderPublicKey: sender.publicKey,
    decryption: { hybridKemKeyPair: hybrid },
    expectHybrid: false, // our record says classical; the message says otherwise
  });

  assert.ok(opened);
  assert.equal(opened.used, 'hybrid');
  assert.equal(opened.mismatch, true, 'the caller should log the drift but still accept the payload');
});

test('returns undefined (not a throw) when the payload is not for us', async () => {
  const { message, sender } = await sealFor('classical');
  const someoneElse = generateX25519KeyPair();

  const opened = await openConfidentialMessage({
    message,
    senderPublicKey: sender.publicKey,
    decryption: { agreementKeyPair: someoneElse },
  });
  assert.equal(opened, undefined, 'a failed AEAD is conclusive and not retryable');
});

test('returns undefined for a signed-only message', async () => {
  const { message, sender } = await sealFor('clear');
  const opened = await openConfidentialMessage({
    message,
    senderPublicKey: sender.publicKey,
    decryption: {},
  });
  assert.equal(opened, undefined);
});

test('THROWS for a bad signature rather than reporting a decryption failure', async () => {
  const { message, sender, agreement } = await sealFor('classical');
  const other = generateEd25519KeyPair();

  await assert.rejects(
    () => openConfidentialMessage({
      message,
      senderPublicKey: other.publicKey,
      decryption: { agreementKeyPair: agreement },
    }),
    /signature/i,
    'a signature failure is a different diagnosis from a decryption failure',
  );
  assert.ok(sender);
});
