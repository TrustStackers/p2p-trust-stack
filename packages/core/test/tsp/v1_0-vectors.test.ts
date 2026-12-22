// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-TrustStackers-Commercial
// Copyright (C) 2026 Trust Stackers

/**
 * TSP 1.0 golden-vector tests against the published Appendix A vectors.
 *
 * The fixture `vectors/tsp-1.0.json` is extracted mechanically from the
 * specification at commit ccda6b3 by `scripts/extract-tsp-vectors.mjs`, so the
 * bytes under test are the published ones and not a transcription.
 *
 * What this locks down:
 *   - the self-addressing digest composition (spec §7.2.1);
 *   - the `aad` = binary envelope prefix (spec §8.2.2) — proven by DECRYPTING the
 *     vector's ciphertext with Bob's published key;
 *   - that a confidential payload is the whole `-Z##` payload (spec §3.5);
 *   - byte-for-byte regeneration of each vector, including the HPKE ephemeral
 *     key (the vectors publish `ikmE` for exactly this purpose).
 *
 * Run with:
 *   node --conditions=development --experimental-strip-types --loader ./test-loader.mjs \
 *     --test test/tsp/v1_0-vectors.test.ts
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { computeSaidDigest, decodePayload, encodePayload, encodeVidField } from '../../src/tsp/wire/index.js';
import { peekEnvelope, tspOpen, tspSeal } from '../../src/tsp/wire/message.js';
import { peekMatter, NonCanonicalCesrError } from '../../src/tsp/wire/cesr-guards.js';

const here = dirname(fileURLToPath(import.meta.url));
const fixture = JSON.parse(readFileSync(join(here, 'vectors', 'tsp-1.0.json'), 'utf8')) as {
  versionString: string;
  identifiers: Record<'alice' | 'bob', { id: string; pkS: string; skS: string; pkE: string; skE: string }>;
  vectors: Record<string, { message: string; payload?: string; ikmE?: string; pkEm?: string }>;
};

const b64 = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, 'base64url'));
const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);
const text = (b: Uint8Array): string => new TextDecoder().decode(b);

const ALICE = fixture.identifiers.alice;
const BOB = fixture.identifiers.bob;

/** Bob's local decryption keys (the receiving side of every vector). */
const BOB_KEYS = {
  agreementKeyPair: { publicKey: b64(BOB.pkE), secretKey: b64(BOB.skE) },
};

test('golden: control-rfi-direct Digest is the spec SAID (7.2.1)', () => {
  const vector = fixture.vectors['control-rfi-direct'];
  const fromPayload = decodePayload(vector.payload!).payload;
  assert.equal(fromPayload.type, 'TSP_RFI');
  const vectorDigest = (fromPayload as { digest?: { code: string; bytes: Uint8Array } }).digest!;
  assert.equal(vectorDigest.code, 'I');

  const computed = computeSaidDigest({
    kind: 'RFI',
    vidSender: ALICE.id,
    vidReceiver: BOB.id,
    payloadVidSender: ALICE.id, // confidential ⇒ the real sender VID
    nonce: new Uint8Array(16).fill(0x11),
  });

  assert.deepEqual(computed, vectorDigest);
});

test('golden: control-rfa-direct Reply_Digest is the spec SAID (7.2.1)', () => {
  const vector = fixture.vectors['control-rfa-direct'];
  const payload = decodePayload(vector.payload!).payload;
  assert.equal(payload.type, 'TSP_RFA');
  const rfa = payload as { digest: { code: 'I' | 'F'; bytes: Uint8Array }; replyDigest: { code: 'I' | 'F'; bytes: Uint8Array } };

  const computed = computeSaidDigest({
    kind: 'RFA',
    vidSender: BOB.id,
    vidReceiver: ALICE.id,
    payloadVidSender: BOB.id,
    requestDigest: rfa.digest,
  });

  assert.deepEqual(computed, rfa.replyDigest);
});

// ---------------------------------------------------------------------------
// Opening the published messages
// ---------------------------------------------------------------------------

test('golden: direct-signed-only opens (Ed25519, code B#)', async () => {
  const vector = fixture.vectors['direct-signed-only'];
  const bytes = utf8(vector.message);

  // The signature primitive must use the indexed Ed25519 code `B`, not `A`:
  // the -K## group header is 4 chars, so the next char is the indexer code.
  const kIdx = vector.message.lastIndexOf('-KAW');
  assert.ok(kIdx > 0, 'indexed-signature group header present');
  assert.equal(vector.message[kIdx + 4], 'B', `signature uses code B#, got ${vector.message[kIdx + 4]}`);

  const envelope = await tspOpen({ message: bytes, senderPublicKey: b64(ALICE.pkS) });
  assert.equal(envelope.version, 'YTSP-BAA');
  assert.equal(envelope.vidSender, ALICE.id);
  assert.equal(envelope.vidReceiver, BOB.id);
  assert.equal(envelope.confidential, false);
  assert.equal(envelope.payload.type, 'TSP_GEN');
  assert.equal(text((envelope.payload as { body: Uint8Array }).body), 'public announcement!');
});

test('golden: direct-hpke-base opens with the binary envelope prefix as aad', async () => {
  const vector = fixture.vectors['direct-hpke-base'];
  const envelope = await tspOpen({
    message: utf8(vector.message),
    senderPublicKey: b64(ALICE.pkS),
    decryption: BOB_KEYS,
  });

  assert.equal(envelope.confidential, true);
  assert.equal(envelope.kem, 'classical');
  assert.equal(envelope.payload.type, 'TSP_GEN');
  assert.equal(text((envelope.payload as { body: Uint8Array }).body), 'hello world');
});

test('golden: control-rfi-direct opens and carries its own SAID', async () => {
  const vector = fixture.vectors['control-rfi-direct'];
  const envelope = await tspOpen({
    message: utf8(vector.message),
    senderPublicKey: b64(ALICE.pkS),
    decryption: BOB_KEYS,
  });

  assert.equal(envelope.payload.type, 'TSP_RFI');
  const rfi = envelope.payload as { nonce: Uint8Array; digest: { bytes: Uint8Array } };
  assert.deepEqual(rfi.nonce, new Uint8Array(16).fill(0x11));

  const expected = decodePayload(vector.payload!).payload as { digest: { bytes: Uint8Array } };
  assert.deepEqual(rfi.digest.bytes, expected.digest.bytes);
});

test('golden: control-rfa-direct and control-rfd open', async () => {
  const rfa = await tspOpen({
    message: utf8(fixture.vectors['control-rfa-direct'].message),
    senderPublicKey: b64(BOB.pkS),
    decryption: { agreementKeyPair: { publicKey: b64(ALICE.pkE), secretKey: b64(ALICE.skE) } },
  });
  assert.equal(rfa.payload.type, 'TSP_RFA');

  const rfd = await tspOpen({
    message: utf8(fixture.vectors['control-rfd'].message),
    senderPublicKey: b64(ALICE.pkS),
    decryption: BOB_KEYS,
  });
  assert.equal(rfd.payload.type, 'TSP_RFD');
  const rfdDigest = (rfd.payload as { digest: { bytes: Uint8Array } }).digest.bytes;
  const rfiDigest = (decodePayload(fixture.vectors['control-rfi-direct'].payload!).payload as {
    digest: { bytes: Uint8Array };
  }).digest.bytes;
  assert.deepEqual(rfdDigest, rfiDigest, 'the decline names the invite it declines');
});

test('golden: peekEnvelope does not need keys and reports confidentiality', () => {
  const sealed = peekEnvelope(utf8(fixture.vectors['control-rfi-direct'].message));
  assert.equal(sealed.confidential, true);
  assert.equal(sealed.payloadType, undefined, 'a sealed payload type is unknowable before decryption');
  assert.equal(sealed.vidSender, ALICE.id);

  const clear = peekEnvelope(utf8(fixture.vectors['direct-signed-only'].message));
  assert.equal(clear.confidential, false);
  assert.equal(clear.payloadType, 'TSP_GEN');
});



// ---------------------------------------------------------------------------
// Regenerating the published bytes
// ---------------------------------------------------------------------------

const rfiDigest = (decodePayload(fixture.vectors['control-rfi-direct']!.payload!).payload as {
  digest: { code: 'I' | 'F'; bytes: Uint8Array };
}).digest;

test('golden: tspSeal regenerates direct-signed-only byte for byte', async () => {
  const sealed = await tspSeal({
    vidSender: ALICE.id,
    vidReceiver: BOB.id,
    payload: { type: 'TSP_GEN', body: utf8('public announcement!') },
    signingSecretKey: b64(ALICE.skS),
  });
  assert.equal(text(sealed), fixture.vectors['direct-signed-only'].message);
});

test('golden: tspSeal regenerates direct-hpke-base byte for byte', async () => {
  const vector = fixture.vectors['direct-hpke-base']!;
  const sealed = await tspSeal({
    vidSender: ALICE.id,
    vidReceiver: BOB.id,
    payload: { type: 'TSP_GEN', body: utf8('hello world') },
    signingSecretKey: b64(ALICE.skS),
    seal: { recipientAgreementKey: b64(BOB.pkE) },
    deterministicSenderIkm: b64(vector.ikmE!),
  });
  assert.equal(text(sealed), vector.message);
});

test('golden: tspSeal regenerates control-rfi-direct byte for byte', async () => {
  const vector = fixture.vectors['control-rfi-direct']!;
  const sealed = await tspSeal({
    vidSender: ALICE.id,
    vidReceiver: BOB.id,
    payload: { type: 'TSP_RFI', nonce: new Uint8Array(16).fill(0x11) },
    signingSecretKey: b64(ALICE.skS),
    seal: { recipientAgreementKey: b64(BOB.pkE) },
    deterministicSenderIkm: b64(vector.ikmE!),
  });
  assert.equal(text(sealed), vector.message);
});

test('golden: tspSeal regenerates control-rfa-direct byte for byte', async () => {
  const vector = fixture.vectors['control-rfa-direct']!;
  const sealed = await tspSeal({
    vidSender: BOB.id,
    vidReceiver: ALICE.id,
    payload: { type: 'TSP_RFA', digest: rfiDigest },
    signingSecretKey: b64(BOB.skS),
    seal: { recipientAgreementKey: b64(ALICE.pkE) },
    deterministicSenderIkm: b64(vector.ikmE!),
  });
  assert.equal(text(sealed), vector.message);
});

test('golden: tspSeal regenerates control-rfd byte for byte', async () => {
  const vector = fixture.vectors['control-rfd']!;
  const sealed = await tspSeal({
    vidSender: ALICE.id,
    vidReceiver: BOB.id,
    payload: { type: 'TSP_RFD', digest: rfiDigest },
    signingSecretKey: b64(ALICE.skS),
    seal: { recipientAgreementKey: b64(BOB.pkE) },
    deterministicSenderIkm: b64(vector.ikmE!),
  });
  assert.equal(text(sealed), vector.message);
});

// ---------------------------------------------------------------------------
// Receiver MUSTs that the vectors do not exercise
// ---------------------------------------------------------------------------

test('rejects octets after the signature attachment group', async () => {
  const bytes = utf8(fixture.vectors['direct-signed-only'].message + 'AAAA');
  await assert.rejects(
    () => tspOpen({ message: bytes, senderPublicKey: b64(ALICE.pkS) }),
    /trailing octets/,
  );
  assert.throws(() => peekEnvelope(bytes), /trailing octets/);
});

test('rejects a non-canonical primitive (non-zero lead byte)', () => {
  // '5BABAGhp' encodes the two bytes "hi" behind one zero lead byte. Setting that
  // lead byte to 'B' (non-zero) must be refused rather than silently stripped —
  // otherwise the same value has two encodings, and digests/signatures over
  // "the exact bytes" stop being sound.
  assert.deepEqual(peekMatter('5BABAGhp').raw, utf8('hi'));
  assert.throws(() => peekMatter('5BABBGhp'), NonCanonicalCesrError);
});

test('refuses a MAJOR version this build cannot process', async () => {
  const message = fixture.vectors['direct-signed-only'].message.replace('YTSP-BAA', 'YTSP-CAA');
  await assert.rejects(
    () => tspOpen({ message: utf8(message), senderPublicKey: b64(ALICE.pkS) }),
    /unsupported TSP version/,
  );
});

test('a confidential payload carries the real sender VID (ESSR)', async () => {
  const vector = fixture.vectors['direct-hpke-base'];
  const sealed = await tspSeal({
    vidSender: ALICE.id,
    vidReceiver: BOB.id,
    payload: { type: 'TSP_GEN', body: utf8('hello world') },
    signingSecretKey: b64(ALICE.skS),
    seal: { recipientAgreementKey: b64(BOB.pkE) },
    deterministicSenderIkm: b64(vector.ikmE!),
  });

  // The plaintext of a confidential payload carries the sender VID, and it is
  // the same one the envelope names — the receiver checks exactly that.
  const { openPayload } = await import('../../src/tsp/wire/hpke.js');
  const { cesrBinaryToText, cesrTextToBinary } = await import('../../src/tsp/wire/cesr-guards.js');
  const messageText = text(sealed);
  const frameLen = 4; // '-E##' for a message of this size
  const envelope = messageText.slice(frameLen, messageText.indexOf('-CAX'));
  const cipherStart = envelope.indexOf('4F');
  const opened = await openPayload({
    cipherText: envelope.slice(cipherStart),
    aad: cesrTextToBinary(envelope.slice(0, cipherStart)),
    keys: BOB_KEYS,
  });
  assert.ok(opened, 'the payload opens under the recipient key');
  const plaintext = cesrBinaryToText(opened.plaintext);
  assert.ok(plaintext.includes('XSCS' + encodeVidField(ALICE.id)), 'inner sender VID present');
  assert.ok(!plaintext.includes('XSCS4BAA'), 'inner sender VID is not the NULL VID');

  // And a signed-only payload may carry the NULL VID instead.
  const clear = encodePayload({ type: 'TSP_GEN', body: utf8('x') }, null);
  assert.equal(decodePayload(clear).payloadVidSender, null);
});

