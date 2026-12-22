// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-TrustStackers-Commercial
// Copyright (C) 2026 Trust Stackers

/**
 * Unit tests for the shared RFI/RFA/RFD digest rules (TSP 1.0 §7.2.1, §7.6).
 *
 * This module is the SINGLE implementation both handshake responders use — the
 * agent's `RelationshipManager` and the utility server's `tsp-bridge` — so these
 * tests pin the rules both sides share.
 *
 * Run with:
 *   node --conditions=development --experimental-strip-types --loader ./test-loader.mjs \
 *     --test test/relationship/handshake-verify.test.ts
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { computeSaidDigest } from '../../src/tsp/wire/payload.js';
import {
  verifyRfiDigest,
  verifyRfaDigests,
  classifyRfd,
  sameDigest,
} from '../../src/relationship/handshake-verify.js';
import type { TspDigest } from '../../src/tsp/wire/types.js';

const ALICE = 'did:scid:vh:1:zAlice';
const BOB = 'did:scid:vh:1:zBob';
const CAROL = 'did:scid:vh:1:zCarol';
const NONCE = new Uint8Array(16).fill(0x33);

function rfiDigest(sender: string, receiver: string, payloadVidSender: string | null = sender): TspDigest {
  return computeSaidDigest({
    kind: 'RFI',
    vidSender: sender,
    vidReceiver: receiver,
    payloadVidSender,
    nonce: NONCE,
  });
}

function reasonOf(result: { ok: boolean }): string {
  return (result as unknown as { reason: string }).reason;
}

// ---------------------------------------------------------------------------
// RFI
// ---------------------------------------------------------------------------

test('verifyRfiDigest: accepts an invite computed for us', () => {
  assert.deepEqual(
    verifyRfiDigest({
      vidSender: ALICE, localDid: BOB, payloadVidSender: ALICE, nonce: NONCE, digest: rfiDigest(ALICE, BOB),
    }),
    { ok: true },
  );
});

test('verifyRfiDigest: accepts an invite whose envelope receiver is us', () => {
  assert.deepEqual(
    verifyRfiDigest({
      vidSender: ALICE, localDid: BOB, payloadVidSender: ALICE, nonce: NONCE,
      digest: rfiDigest(ALICE, BOB), receiverVid: BOB,
    }),
    { ok: true },
  );
});

test('verifyRfiDigest: an invite addressed to a THIRD party is reported precisely', () => {
  // The stale/mismatched-OOBI case: the invite is internally consistent but was
  // computed for CAROL, so it can never match BOB.
  const result = verifyRfiDigest({
    vidSender: ALICE, localDid: BOB, payloadVidSender: ALICE, nonce: NONCE,
    digest: rfiDigest(ALICE, CAROL), receiverVid: CAROL,
  });
  assert.equal(result.ok, false);
  assert.equal(reasonOf(result), 'rfi_addressed_elsewhere');
});

test('verifyRfiDigest: a tampered nonce is a digest mismatch', () => {
  const result = verifyRfiDigest({
    vidSender: ALICE, localDid: BOB, payloadVidSender: ALICE,
    nonce: new Uint8Array(16).fill(0x34),
    digest: rfiDigest(ALICE, BOB),
  });
  assert.equal(result.ok, false);
  assert.equal(reasonOf(result), 'rfi_digest_mismatch');
});

test('verifyRfiDigest: an invite with no digest is refused', () => {
  const result = verifyRfiDigest({
    vidSender: ALICE, localDid: BOB, payloadVidSender: ALICE, nonce: NONCE, digest: undefined,
  });
  assert.equal(result.ok, false);
  assert.equal(reasonOf(result), 'rfi_digest_mismatch');
});

test('verifyRfiDigest: a signed-only invite (NULL payload sender) verifies', () => {
  assert.deepEqual(
    verifyRfiDigest({
      vidSender: ALICE, localDid: BOB, payloadVidSender: null, nonce: NONCE,
      digest: rfiDigest(ALICE, BOB, null),
    }),
    { ok: true },
  );
});

test('verifyRfiDigest: a Blake2b-256 (F) digest verifies with the same hash', () => {
  const blake = computeSaidDigest({
    kind: 'RFI', vidSender: ALICE, vidReceiver: BOB, payloadVidSender: ALICE, nonce: NONCE, code: 'F',
  });
  assert.equal(blake.code, 'F');

// ---------------------------------------------------------------------------
// RFA
// ---------------------------------------------------------------------------

const REQUEST = rfiDigest(ALICE, BOB);
const REPLY: TspDigest = computeSaidDigest({
  kind: 'RFA', vidSender: BOB, vidReceiver: ALICE, payloadVidSender: BOB, requestDigest: REQUEST,
});

test('verifyRfaDigests: accepts an accept that echoes our invite and carries its own SAID', () => {
  assert.deepEqual(
    verifyRfaDigests({
      vidSender: BOB, localDid: ALICE, payloadVidSender: BOB,
      digest: REQUEST, replyDigest: REPLY, expectedRfiDigest: REQUEST,
    }),
    { ok: true },
  );
});

test('verifyRfaDigests: an accept that echoes a different invite is refused', () => {
  const result = verifyRfaDigests({
    vidSender: BOB, localDid: ALICE, payloadVidSender: BOB,
    digest: rfiDigest(ALICE, CAROL), replyDigest: REPLY, expectedRfiDigest: REQUEST,
  });
  assert.equal(result.ok, false);
  assert.equal(reasonOf(result), 'rfa_digest_mismatch');
});

test('verifyRfaDigests: a forged Reply_Digest is refused', () => {
  const result = verifyRfaDigests({
    vidSender: BOB, localDid: ALICE, payloadVidSender: BOB,
    digest: REQUEST, replyDigest: { code: 'I', bytes: new Uint8Array(32) }, expectedRfiDigest: REQUEST,
  });
  assert.equal(result.ok, false);
  assert.equal(reasonOf(result), 'rfa_reply_digest_mismatch');
});

test('verifyRfaDigests: an accept addressed to a third party is reported precisely', () => {
  const result = verifyRfaDigests({
    vidSender: BOB, localDid: ALICE, payloadVidSender: BOB,
    digest: REQUEST, replyDigest: REPLY, receiverVid: CAROL,
  });
  assert.equal(result.ok, false);
  assert.equal(reasonOf(result), 'rfa_addressed_elsewhere');
});

// ---------------------------------------------------------------------------
// RFD (§7.6)
// ---------------------------------------------------------------------------

test('classifyRfd: matches the Digest or the Reply_Digest, and nothing else', () => {
  assert.equal(classifyRfd({ digest: REQUEST, rfiDigest: REQUEST, replyDigest: REPLY }), 'decline');
  assert.equal(classifyRfd({ digest: REPLY, rfiDigest: REQUEST, replyDigest: REPLY }), 'cancel');
  assert.equal(
    classifyRfd({ digest: rfiDigest(ALICE, CAROL), rfiDigest: REQUEST, replyDigest: REPLY }),
    'none',
    'an unmatched digest must never cancel a relationship',
  );
  assert.equal(classifyRfd({ digest: undefined, rfiDigest: REQUEST }), 'none');
});

test('sameDigest: compares bytes only, and never equates a missing digest', () => {
  assert.equal(sameDigest(REQUEST, { code: 'F', bytes: REQUEST.bytes }), true);
  assert.equal(sameDigest(REQUEST, undefined), false);
  assert.equal(sameDigest(REQUEST, { code: 'I', bytes: new Uint8Array(32) }), false);
});

  assert.deepEqual(
    verifyRfiDigest({
      vidSender: ALICE, localDid: BOB, payloadVidSender: ALICE, nonce: NONCE, digest: blake,
    }),
    { ok: true },
  );
});
