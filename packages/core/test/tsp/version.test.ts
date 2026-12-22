// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-TrustStackers-Commercial
// Copyright (C) 2026 Trust Stackers

/**
 * Tests for the TSP version string codec.
 *
 * Run with:
 *   node --conditions=development --experimental-strip-types --loader ./test-loader.mjs \
 *     --test test/tsp/version.test.ts
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  encodeTspVersion,
  decodeTspVersion,
  isSupportedVersion,
  assertSupportedVersion,
  TSP_VERSION_CODE,
  TSP_VERSION_1_0,
  TSP_CURRENT_VERSION,
  TSP_CURRENT_VERSION_STRING,
  TspVersionUnsupportedError,
} from '../../src/tsp/version.js';

test('encode 1.0 produces YTSP-BAA', () => {
  assert.equal(encodeTspVersion(1, 0), 'YTSP-BAA');
});

test('TSP_VERSION_1_0 equals YTSP-BAA and decodes to 1.0', () => {
  assert.equal(TSP_VERSION_1_0, 'YTSP-BAA');
  assert.deepEqual(decodeTspVersion(TSP_VERSION_1_0), { major: 1, minor: 0 });
});

test('the version this build speaks is 1.0', () => {
  assert.deepEqual(TSP_CURRENT_VERSION, { major: 1, minor: 0 });
  assert.equal(TSP_CURRENT_VERSION_STRING, 'YTSP-BAA');
  assert.ok(TSP_CURRENT_VERSION_STRING.startsWith(TSP_VERSION_CODE));
});

test('isSupportedVersion accepts MAJOR 1 only', () => {
  assert.equal(isSupportedVersion('YTSP-BAA'), true);
  assert.equal(isSupportedVersion(encodeTspVersion(1, 7)), true, 'a newer MINOR is compatible');
  assert.equal(isSupportedVersion('YTSP-AAC'), false, 'the 0.2 draft is not processable');
  assert.equal(isSupportedVersion(encodeTspVersion(2, 0)), false);
  assert.equal(isSupportedVersion('nonsense'), false);
  assert.throws(() => assertSupportedVersion('YTSP-AAC'), TspVersionUnsupportedError);
});

test('encode/decode round trips across the value range', () => {
  const cases: Array<[number, number]> = [
    [0, 0], [0, 1], [0, 2], [0, 63], [0, 64], [0, 4095],
    [1, 0], [1, 1], [63, 0], [63, 4095], [10, 123],
  ];
  for (const [major, minor] of cases) {
    const encoded = encodeTspVersion(major, minor);
    assert.equal(encoded.length, 8, `${major}.${minor} should be 8 chars`);
    assert.ok(encoded.startsWith(TSP_VERSION_CODE), `${encoded} should start with YTSP-`);
    assert.deepEqual(decodeTspVersion(encoded), { major, minor });
  }
});

test('minor encoding uses base64url: YTSP-AAC => minor 2, YTSP-AA_ => minor 63', () => {
  assert.deepEqual(decodeTspVersion('YTSP-AA_'), { major: 0, minor: 63 });
  assert.deepEqual(decodeTspVersion('YTSP-AA-'), { major: 0, minor: 62 });
});

test('encodeTspVersion rejects out-of-range values', () => {
  assert.throws(() => encodeTspVersion(64, 0), RangeError);
  assert.throws(() => encodeTspVersion(-1, 0), RangeError);
  assert.throws(() => encodeTspVersion(0, 4096), RangeError);
  assert.throws(() => encodeTspVersion(0, -1), RangeError);
  assert.throws(() => encodeTspVersion(0.5, 0), RangeError);
});

test('decodeTspVersion rejects malformed strings', () => {
  assert.throws(() => decodeTspVersion('YTSP-AA'), SyntaxError);        // too short
  assert.throws(() => decodeTspVersion('YTSP-AACC'), SyntaxError);      // too long
  assert.throws(() => decodeTspVersion('KERI-AAC'), SyntaxError);       // wrong prefix
  assert.throws(() => decodeTspVersion('YTSP-AA$'), SyntaxError);       // bad char
});
