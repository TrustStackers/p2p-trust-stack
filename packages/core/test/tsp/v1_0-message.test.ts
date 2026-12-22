// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-TrustStackers-Commercial
// Copyright (C) 2026 Trust Stackers

/**
 * TSP 1.0 message codec behaviour.
 *
 * The published Appendix A vectors live in `v1_0-vectors.test.ts`; this file
 * covers the properties those vectors cannot show — every payload type, both
 * KEMs, the receiver-side MUSTs, and the sizes where CESR switches to its Big
 * counter forms.
 *
 * Run with:
 *   node --conditions=development --experimental-strip-types --loader ./test-loader.mjs \
 *     --test test/tsp/v1_0-message.test.ts
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Counter } from 'cesr';

import { generateEd25519KeyPair, generateX25519KeyPair } from '../../src/crypto/primitives.js';
import { generateMlKem768X25519KeyPair, generateMlDsa65KeyPair } from '../../src/crypto/pqc.js';
import {
  tspSeal,
  tspOpen,
  peekEnvelope,
  TspDecryptError,
  assertSignableWithinLimit,
  TSP_MAX_SIGNABLE_CHARS,
} from '../../src/tsp/wire/message.js';
import { computeSaidDigest, decodePayload, encodePayload } from '../../src/tsp/wire/payload.js';
import { TSP_CURRENT_VERSION_STRING } from '../../src/tsp/version.js';

const ALICE = 'did:peer:4zQmUL61Nc1F7ioiKxHNqwnJXX4srhFsKKPo6TrCmhM3dfpq';
const BOB = 'did:peer:4zQmZmCAsG7j1ewTjXjtddwujik33CE2cMbYSPagpMiYnt1A';

const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);
const text = (b: Uint8Array): string => new TextDecoder().decode(b);

function makePair(): {
  sender: { secretKey: Uint8Array; publicKey: Uint8Array };
  agreement: { secretKey: Uint8Array; publicKey: Uint8Array };
  hybrid: { secretKey: Uint8Array; publicKey: Uint8Array };
} {
  return {
    sender: generateEd25519KeyPair(),
    agreement: generateX25519KeyPair(),
    hybrid: generateMlKem768X25519KeyPair(),
  };
}

test('signed-only round trip: NULL inner sender, editable payload, B# signature', async () => {
  const { sender } = makePair();
  const sealed = await tspSeal({
    vidSender: ALICE,
    vidReceiver: BOB,
    payload: { type: 'TSP_GEN', body: utf8('hello') },
    signingSecretKey: sender.secretKey,
  });

  const wire = text(sealed);
  assert.ok(wire.startsWith('-E'), 'envelope frame');
  assert.ok(wire.includes('YTSP-BAA'), 'TSP 1.0 version string');
  assert.match(wire, /-K[A-Za-z0-9_-]{2}B/, 'indexed Ed25519 signature code B');

  const envelope = await tspOpen({ message: sealed, senderPublicKey: sender.publicKey });
  assert.equal(envelope.version, TSP_CURRENT_VERSION_STRING);
  assert.equal(envelope.vidSender, ALICE);
  assert.equal(envelope.vidReceiver, BOB);
  assert.equal(envelope.confidential, false);
  assert.equal(envelope.payloadVidSender, null, 'a signed-only payload may carry the NULL VID');
  assert.equal(text((envelope.payload as { body: Uint8Array }).body), 'hello');
});

test('sealed round trip under DHKEM(X25519)', async () => {
  const { sender, agreement } = makePair();
  const sealed = await tspSeal({
    vidSender: ALICE,
    vidReceiver: BOB,
    payload: { type: 'TSP_GEN', body: utf8('secret') },
    signingSecretKey: sender.secretKey,
    seal: { recipientAgreementKey: agreement.publicKey },
  });

  // A confidential payload position holds an HPKE cipher, not a -Z## payload.
  assert.equal(peekEnvelope(sealed).confidential, true);

  const envelope = await tspOpen({
    message: sealed,
    senderPublicKey: sender.publicKey,
    decryption: { agreementKeyPair: agreement },
  });
  assert.equal(envelope.confidential, true);
  assert.equal(envelope.kem, 'classical');
  assert.equal(envelope.payloadVidSender, ALICE, 'ESSR: the real sender VID rides inside');
  assert.equal(text((envelope.payload as { body: Uint8Array }).body), 'secret');
});

test('sealed round trip under the MLKEM768-X25519 hybrid KEM', async () => {
  const { sender, hybrid } = makePair();
  const sealed = await tspSeal({
    vidSender: ALICE,
    vidReceiver: BOB,
    payload: { type: 'TSP_GEN', body: utf8('post-quantum secret') },
    signingSecretKey: sender.secretKey,
    seal: { recipientKemKey: hybrid.publicKey },
  });

  const envelope = await tspOpen({
    message: sealed,
    senderPublicKey: sender.publicKey,
    decryption: { hybridKemKeyPair: hybrid, expectHybrid: true },
  });
  assert.equal(envelope.kem, 'hybrid');
  assert.equal(text((envelope.payload as { body: Uint8Array }).body), 'post-quantum secret');

  // The receiver need not know which KEM was used: the other order still works.
  const either = await tspOpen({
    message: sealed,
    senderPublicKey: sender.publicKey,
    decryption: { hybridKemKeyPair: hybrid, expectHybrid: false },
  });
  assert.equal(either.kem, 'hybrid');
});

test('a sealed payload does not open with the wrong key, and says so distinctly', async () => {
  const { sender, agreement } = makePair();
  const { agreement: someoneElse } = makePair();
  const sealed = await tspSeal({
    vidSender: ALICE,
    vidReceiver: BOB,
    payload: { type: 'TSP_GEN', body: utf8('secret') },
    signingSecretKey: sender.secretKey,
    seal: { recipientAgreementKey: agreement.publicKey },
  });

  await assert.rejects(
    () => tspOpen({
      message: sealed,
      senderPublicKey: sender.publicKey,
      decryption: { agreementKeyPair: someoneElse },
    }),
    TspDecryptError,
  );

  // No keys at all is a caller error, not a decryption failure.
  await assert.rejects(
    () => tspOpen({ message: sealed, senderPublicKey: sender.publicKey }),
    /no decryption keys/,
  );
});

test('padding messages are a supported payload type (and carry a nonce)', async () => {
  const { sender, agreement } = makePair();
  const nonce = new Uint8Array(16).fill(7);
  const sealed = await tspSeal({
    vidSender: ALICE,
    vidReceiver: BOB,
    payload: { type: 'TSP_PAD', nonce },
    signingSecretKey: sender.secretKey,
    seal: { recipientAgreementKey: agreement.publicKey },
  });

  const envelope = await tspOpen({
    message: sealed,
    senderPublicKey: sender.publicKey,
    decryption: { agreementKeyPair: agreement },
  });
  assert.equal(envelope.payload.type, 'TSP_PAD');
  assert.deepEqual((envelope.payload as { nonce: Uint8Array }).nonce, nonce);
});

test('generic control payloads round-trip through XCTL', async () => {
  const { sender } = makePair();
  const body = utf8('{"control":"payload"}');
  const sealed = await tspSeal({
    vidSender: ALICE,
    vidReceiver: BOB,
    payload: { type: 'TSP_CTL', body },
    signingSecretKey: sender.secretKey,
  });

  const envelope = await tspOpen({ message: sealed, senderPublicKey: sender.publicKey });
  assert.equal(envelope.payload.type, 'TSP_CTL');
  assert.deepEqual((envelope.payload as { body: Uint8Array }).body, body);
});

test('large bodies use the CESR Big counter forms and still round-trip', async () => {
  const { sender, agreement } = makePair();
  const body = new Uint8Array(40 * 1024).fill(0x5a);

  for (const sealedMode of [false, true]) {
    const sealed = await tspSeal({
      vidSender: ALICE,
      vidReceiver: BOB,
      payload: { type: 'TSP_GEN', body },
      signingSecretKey: sender.secretKey,
      ...(sealedMode ? { seal: { recipientAgreementKey: agreement.publicKey } } : {}),
    });
    const wire = text(sealed);
    assert.ok(wire.startsWith('--E'), 'a 40 KB message needs the Big envelope counter');

    const envelope = await tspOpen({
      message: sealed,
      senderPublicKey: sender.publicKey,
      ...(sealedMode ? { decryption: { agreementKeyPair: agreement } } : {}),
    });
    assert.deepEqual((envelope.payload as { body: Uint8Array }).body, body);
  }
});

test('the RFI digest is derived by the codec and depends on confidentiality', async () => {
  const { sender, agreement } = makePair();
  const nonce = new Uint8Array(16).fill(3);

  const signedOnly = await tspSeal({
    vidSender: ALICE,
    vidReceiver: BOB,
    payload: { type: 'TSP_RFI', nonce },
    signingSecretKey: sender.secretKey,
  });
  const sealedInvite = await tspSeal({
    vidSender: ALICE,
    vidReceiver: BOB,
    payload: { type: 'TSP_RFI', nonce },
    signingSecretKey: sender.secretKey,
    seal: { recipientAgreementKey: agreement.publicKey },
  });

  const a = (await tspOpen({ message: signedOnly, senderPublicKey: sender.publicKey })).payload as {
    digest: { bytes: Uint8Array };
  };
  const b = (await tspOpen({
    message: sealedInvite,
    senderPublicKey: sender.publicKey,
    decryption: { agreementKeyPair: agreement },
  })).payload as { digest: { bytes: Uint8Array } };

  // The payload's sender field is part of the digest input, so the two differ.
  assert.notDeepEqual(a.digest.bytes, b.digest.bytes);

  assert.deepEqual(
    a.digest,
    computeSaidDigest({
      kind: 'RFI',
      vidSender: ALICE,
      vidReceiver: BOB,
      payloadVidSender: null,
      nonce,
    }),
  );
});

test('computeSaidDigest honours the derivation code (Blake2b-256, F)', () => {
  const nonce = new Uint8Array(16).fill(9);
  const sha = computeSaidDigest({
    kind: 'RFI', vidSender: ALICE, vidReceiver: BOB, payloadVidSender: null, nonce,
  });
  const blake = computeSaidDigest({
    kind: 'RFI', vidSender: ALICE, vidReceiver: BOB, payloadVidSender: null, nonce, code: 'F',
  });

  assert.equal(sha.code, 'I');
  assert.equal(blake.code, 'F');
  assert.notDeepEqual(sha.bytes, blake.bytes);
  // Both are legitimate self-addressing digests over the same input.
  assert.equal(sha.bytes.length, blake.bytes.length);
});

test('an unsupported payload type is rejected, not guessed at', () => {
  // XHOP (nested/routed) is defined by the spec but not implemented here; the
  // decoder must say so rather than mis-slice what follows.
  const fields = 'XHOP' + '4BAA' + '-JAA';
  const payload = Counter.v2.ESSRPayloadGroup(fields.length / 4).text() + fields;
  assert.throws(() => decodePayload(payload), /unsupported TSP feature/);
});

test('a payload with a corrupt inner length is rejected', () => {
  const payload = encodePayload({ type: 'TSP_GEN', body: utf8('hello') }, null);
  assert.throws(() => decodePayload(payload.slice(0, -4)), /-Z## count|trailing|exactly one/);
});

test('the signable-size guard is enforced at seal time', () => {
  assert.doesNotThrow(() => assertSignableWithinLimit(TSP_MAX_SIGNABLE_CHARS));
  assert.throws(() => assertSignableWithinLimit(TSP_MAX_SIGNABLE_CHARS + 1), RangeError);
});
