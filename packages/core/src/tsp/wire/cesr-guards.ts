// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-TrustStackers-Commercial
// Copyright (C) 2026 Trust Stackers

/**
 * CESR parsing guards required by TSP 1.0 §3.6 (Receiver Procedure).
 *
 * The `cesr` library is a *lenient* parser: it strips lead bytes and pad bits
 * without checking that they were zero, and `Matter.peek` will happily accept a
 * `5B` primitive whose lead byte is non-zero. TSP 1.0 requires a receiver to
 * reject exactly that, because digests and signatures are computed over the
 * exact encoded bytes — a non-canonical encoding would admit two distinct byte
 * sequences for one value.
 *
 * ## How canonicality is enforced
 *
 * Every primitive is re-encoded from its parsed value and compared with the
 * exact text that was consumed. A non-zero lead byte or a non-zero pad bit
 * cannot survive that round trip, so the comparison catches both. It is
 * library-independent (it needs no cooperation from `cesr`) and it also catches
 * any future divergence between the library's encoder and its own decoder.
 */

import { Matter, Counter } from 'cesr';

/** A parsed CESR primitive: its code, raw bytes and the text length consumed. */
export interface PeekedMatter {
  /** Resolved code, e.g. `4B`, `5B`, `I`, `D`. */
  code: string;
  /** Raw payload bytes (lead pad bytes excluded, as CESR defines `raw`). */
  raw: Uint8Array;
  /** Number of characters consumed from the input. */
  n: number;
}

/** A parsed CESR counter: its code, count and the text length consumed. */
export interface PeekedCounter {
  /** Counter code, e.g. `-E`, `--E`, `-Z`, `-J`, `-C`, `-K`. */
  code: string;
  /** Count in quadlets. */
  count: number;
  /** Number of characters consumed from the input. */
  n: number;
}

/** Thrown when a primitive is not encoded canonically (non-zero lead bytes or pad bits). */
export class NonCanonicalCesrError extends SyntaxError {
  readonly canonical: string;
  readonly received: string;
  constructor(what: string, received: string, canonical: string) {
    super(
      `non-canonical CESR ${what}: received ${JSON.stringify(received)} but the value ` +
      `re-encodes canonically as ${JSON.stringify(canonical)} (lead bytes and pad bits must be zero)`,
    );
    this.name = 'NonCanonicalCesrError';
    this.received = received;
    this.canonical = canonical;
  }
}

export function utf8(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

export function text(b: Uint8Array): string {
  return new TextDecoder().decode(b);
}

/**
 * Decode a quadlet-aligned CESR text string to its binary (B-domain) form.
 *
 * TSP messages are entirely base64url, and every field boundary is a quadlet
 * boundary, so a single decode of a concatenation equals the concatenation of
 * each field's binary — which is exactly how the spec defines the aad
 * ("the CESR serialized octet sequence of the cleartext message fields") and the
 * digest input.
 */
export function cesrTextToBinary(s: string): Uint8Array {
  if (s.length % 4 !== 0) {
    throw new SyntaxError(`cesrTextToBinary: string length ${s.length} is not quadlet-aligned`);
  }
  return new Uint8Array(Buffer.from(s, 'base64url'));
}

/** Binary (B-domain) form of a CESR text string, as bytes (see {@link cesrTextToBinary}). */
export function binaryOf(text: string): Uint8Array {
  return cesrTextToBinary(text);
}

/**
 * The inverse: re-encode a B-domain byte string as CESR text.
 *
 * A decrypted confidential payload arrives as the binary form of the `-Z##`
 * payload, so it must be re-encoded before it can be parsed as text. The length
 * is always a whole number of triplets because it came from quadlet-aligned text.
 */
export function cesrBinaryToText(bytes: Uint8Array): string {
  if (bytes.length % 3 !== 0) {
    throw new SyntaxError(
      `cesrBinaryToText: ${bytes.length} bytes is not a whole number of CESR triplets`,
    );
  }
  return Buffer.from(bytes).toString('base64url');
}

/**
 * Peek a primitive at the start of `input`, rejecting a non-canonical encoding.
 * @throws SyntaxError if the text is not a primitive
 * @throws NonCanonicalCesrError if its lead bytes or pad bits are not zero
 */
export function peekMatter(input: string): PeekedMatter {
  let peek: ReturnType<typeof Matter.peek>;
  try {
    peek = Matter.peek(utf8(input));
  } catch {
    throw new SyntaxError(`not a CESR primitive: ${JSON.stringify(input.slice(0, 8))}`);
  }
  if (!peek.frame) {
    throw new SyntaxError(`not a CESR primitive: ${JSON.stringify(input.slice(0, 8))}`);
  }
  const consumed = input.slice(0, peek.n);
  const canonical = peek.frame.text();
  if (canonical !== consumed) {
    throw new NonCanonicalCesrError('primitive', consumed, canonical);
  }
  return { code: peek.frame.code, raw: new Uint8Array(peek.frame.raw), n: peek.n };
}

/**
 * Peek a counter at the start of `input`, rejecting a non-canonical encoding.
 * @throws SyntaxError if the text is not a counter
 * @throws NonCanonicalCesrError if its pad bits are not zero
 */
export function peekCounter(input: string): PeekedCounter {
  let peek: ReturnType<typeof Counter.peek>;
  try {
    peek = Counter.peek(utf8(input));
  } catch {
    throw new SyntaxError(`not a CESR counter: ${JSON.stringify(input.slice(0, 8))}`);
  }
  if (!peek.frame) {
    throw new SyntaxError(`not a CESR counter: ${JSON.stringify(input.slice(0, 8))}`);
  }
  const consumed = input.slice(0, peek.n);
  const canonical = peek.frame.text();
  if (canonical !== consumed) {
    throw new NonCanonicalCesrError('counter', consumed, canonical);
  }
  return { code: peek.frame.code, count: peek.frame.count, n: peek.n };
}

/**
 * True when a counter code is one of the given counter letters, in EITHER form:
 * the small 4-char form (`-E##`) or the Big 8-char form (`--E#####`).
 *
 * CESR 2.0 emits the Big form once the count exceeds 4095 quadlets, which any
 * TSP message carrying long-form DIDs hits. `peek.n`/`peek.count` are correct
 * for either form; only the code comparison needed widening.
 */
export function isCounterFamily(code: string, letter: string): boolean {
  return code === `-${letter}` || code === `--${letter}`;
}

export function quadlets(s: string): number {
  if (s.length % 4 !== 0) {
    throw new Error(`quadlets: string length ${s.length} is not quadlet-aligned`);
  }
  return s.length / 4;
}
