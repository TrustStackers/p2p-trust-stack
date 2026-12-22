// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-TrustStackers-Commercial
// Copyright (C) 2026 Trust Stackers

/**
 * TSP 1.0 message sealing, opening and structural peeking.
 *
 * ## Wire format
 *
 *   -E## <version 8> <VID_sndr> <VID_rcvr|4BAA> <payload | cipher> <-C## -K## sig>
 *
 * The signable portion is the envelope frame plus everything after it up to (and
 * excluding) the signature, and the signature is an attachment group:
 *
 *   -C## -K## <Indexer(B + index + 86-char Ed25519 sig) | 1AAQ + ML-DSA-65 sig>
 *
 * `-E##`/`--E#####` and `-Z##`/`--Z#####` are chosen by CESR from the count, so
 * every message carrying long-form DIDs already uses the Big forms.
 *
 * ## Order of operations (spec §3.6 Receiver Procedure)
 *
 *   peek → version check → resolve VID_sndr → verify signature → decrypt →
 *   check the inner sender VID matches the envelope → process payload fields
 *
 * A receiver therefore cannot know the payload type of a confidential message
 * until it has decrypted it, which is why `peekEnvelope` only reports a payload
 * type for a signed-only message.
 */

import { Counter, Indexer } from 'cesr';
import { encodeEnvelopeTag } from '../../crypto/cesr-v2.js';
import {
  ED25519_PUBLIC_KEY_BYTES,
  ED25519_SECRET_KEY_BYTES,
  signEd25519,
  verifyEd25519,
} from '../../crypto/primitives.js';
import {
  ML_DSA_65_PK_BYTES,
  ML_DSA_65_SK_BYTES,
  decodeMlDsa65Signature,
  encodeMlDsa65Signature,
  mlDsa65Sign,
  mlDsa65Verify,
} from '../../crypto/pqc.js';
import { assertSupportedVersion, TSP_CURRENT_VERSION_STRING } from '../version.js';
import { NULL_VID, encodeVid } from '../fields.js';
import {
  cesrBinaryToText,
  cesrTextToBinary,
  isCounterFamily,
  peekCounter,
  peekMatter,
  quadlets,
  text,
  utf8,
} from './cesr-guards.js';
import { openPayload, sealPayload } from './hpke.js';
import {
  computeSaidDigest,
  decodePayload,
  encodePayload,
  isSealedPayload,
  type DecodedPayload,
} from './payload.js';
import type {
  PeekedEnvelope,
  TspEnvelope,
  TspOpenParams,
  TspPayload,
  TspSealParams,
  Vid,
} from './types.js';

// ---------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------

/**
 * Seal-time sanity bound on the signable portion (`version + VID_sndr +
 * VID_rcvr + payload`), in CESR text characters. The Big counter form can
 * represent far more, so this is not a wire-format limit — it is a guard against
 * emitting a single multi-megabyte TSP message by accident.
 *
 * The effective END-TO-END ceiling belongs to the transport: `Libp2pTransport`
 * refuses a sealed frame larger than its `maxMessageBytes` (default 1 MiB) with
 * a `TransportFrameTooLargeError`.
 */
export const TSP_MAX_SIGNABLE_CHARS = 4 * 1024 * 1024;

/** Throw when a signable portion exceeds {@link TSP_MAX_SIGNABLE_CHARS}. */
export function assertSignableWithinLimit(signableChars: number): void {
  if (signableChars > TSP_MAX_SIGNABLE_CHARS) {
    throw new RangeError(
      `tspSeal: signable portion is ${signableChars} chars, over the ` +
      `${TSP_MAX_SIGNABLE_CHARS}-char limit for a single TSP message`,
    );
  }
}

// ---------------------------------------------------------------------------
// Envelope helpers
// ---------------------------------------------------------------------------

function encodeVidStr(vid: Vid): string {
  return encodeVid(utf8(vid));
}

/** A parsed message: its frame, envelope fields, payload position and attachment. */
interface ParsedMessage {
  /** The `-E##` frame plus everything it counts (i.e. the signed bytes). */
  envelope: string;
  version: string;
  vidSender: Vid;
  vidReceiver: Vid | null;
  /** The `-Z##` payload, or the HPKE cipher primitive when confidential. */
  payloadText: string;
  /** The attachment group text (`-C##-K##<sig>`), never empty. */
  attachments: string;
}

/**
 * Parse the outer structure of a message: frame, envelope fields, payload
 * position and attachment. Enforces the framing rules a receiver MUST apply
 * before it spends any work on keys or crypto:
 *
 *  - the version is one this build can process;
 *  - every primitive and counter is canonically encoded;
 *  - nothing follows the signature attachment group.
 */
function parseMessage(message: string): ParsedMessage {
  const env = peekCounter(message);
  if (!isCounterFamily(env.code, 'E')) {
    throw new SyntaxError(
      `expected an -E signable-data envelope (small or Big form), got ${JSON.stringify(env.code)}`,
    );
  }

  const envelope = message.slice(0, env.n + env.count * 4);
  const version = envelope.slice(env.n, env.n + 8);
  assertSupportedVersion(version);

  const sndr = peekMatter(envelope.slice(env.n + 8));
  const vidSender = text(sndr.raw);
  const rcvr = peekMatter(envelope.slice(env.n + 8 + sndr.n));
  const vidReceiver = rcvr.raw.length === 0 ? null : text(rcvr.raw);
  const payloadOffset = env.n + 8 + sndr.n + rcvr.n;
  const payloadText = envelope.slice(payloadOffset);

  if (payloadText.length === 0) {
    throw new SyntaxError('TSP message carries no payload');
  }

  const attachments = message.slice(envelope.length);
  assertAttachmentFraming(attachments);

  return { envelope, version, vidSender, vidReceiver, payloadText, attachments };
}

/**
 * Check the signature attachment group and that it ends the message.
 *
 * The attachment count covers the indexed-signature group's own code plus its
 * primitives, so the two counts together must account for every remaining
 * character — anything after them is octets following the signature group, which
 * a receiver MUST reject.
 */
function assertAttachmentFraming(attachments: string): void {
  if (attachments.length === 0) {
    throw new SyntaxError('TSP message carries no signature attachment');
  }
  const attach = peekCounter(attachments);
  if (!isCounterFamily(attach.code, 'C')) {
    throw new SyntaxError(
      `expected a -C## attachment group, got counter ${JSON.stringify(attach.code)}`,
    );
  }
  const rest = attachments.slice(attach.n);
  if (attach.count * 4 !== rest.length) {
    throw new SyntaxError(
      `attachment group count covers ${attach.count * 4} chars but ${rest.length} follow it (trailing octets)`,
    );
  }
  const idx = peekCounter(rest);
  if (!isCounterFamily(idx.code, 'K')) {
    throw new SyntaxError(
      `expected a -K## indexed-signature group, got counter ${JSON.stringify(idx.code)}`,
    );
  }
  const sigs = rest.slice(idx.n);
  if (idx.count * 4 !== sigs.length) {
    throw new SyntaxError(
      `indexed-signature group count covers ${idx.count * 4} chars but ${sigs.length} follow it (trailing octets)`,
    );
  }
  if (sigs.length === 0) {
    throw new SyntaxError('indexed-signature group is empty');
  }
}

/**
 * The binary form of the envelope prefix: version + both VIDs, exactly as they
 * appear on the wire. This is the HPKE `aad` (spec §8.2.2) and the leading input
 * of the self-addressing digest (§7.2.1).
 */
function envelopePrefixBinary(p: Pick<ParsedMessage, 'version' | 'vidSender' | 'vidReceiver'>): Uint8Array {
  return cesrTextToBinary(
    p.version + encodeVidStr(p.vidSender) + (p.vidReceiver ? encodeVidStr(p.vidReceiver) : NULL_VID),
  );
}


// ---------------------------------------------------------------------------
// Signing
// ---------------------------------------------------------------------------

/**
 * Sign the binary envelope, choosing Ed25519 or ML-DSA-65 by key length.
 *
 * The Ed25519 signature is emitted as the INDEXED form `B#` (an
 * `Ed25519_Crt_Sig` indexer): `B`, one base64 character giving the index of the
 * signing key in the VID's key list (always `0` here — a VID in this stack has a
 * single signing key), two lead-pad bytes, then the 64-byte signature.
 */
function signMessage(signable: Uint8Array, secretKey: Uint8Array): string {
  if (secretKey.length === ED25519_SECRET_KEY_BYTES) {
    return Indexer.from(Indexer.Code.Ed25519_Crt_Sig, signEd25519(signable, secretKey), 0).text();
  }
  if (secretKey.length === ML_DSA_65_SK_BYTES) {
    return encodeMlDsa65Signature(mlDsa65Sign(signable, secretKey));
  }
  throw new Error(
    `signMessage: unsupported signing key length ${secretKey.length} — supported: ` +
    `${ED25519_SECRET_KEY_BYTES} (Ed25519), ${ML_DSA_65_SK_BYTES} (ML-DSA-65)`,
  );
}

/** Extract the raw signature bytes from the parsed attachment group. */
function extractSignature(attachments: string): Uint8Array {
  const attach = peekCounter(attachments);
  const idx = peekCounter(attachments.slice(attach.n));
  const prims = attachments.slice(attach.n + idx.n);

  if (prims.startsWith('1AAQ')) {
    return decodeMlDsa65Signature(prims);
  }

  const peek = Indexer.peek(utf8(prims));
  if (!peek.frame) {
    throw new SyntaxError('extractSignature: malformed indexed signature');
  }
  const consumed = prims.slice(0, peek.n);
  if (peek.frame.text() !== consumed) {
    throw new SyntaxError(
      `extractSignature: non-canonical indexed signature ${JSON.stringify(consumed)}`,
    );
  }
  return new Uint8Array(peek.frame.raw);
}

/**
 * Verify a signature over the binary envelope, choosing the algorithm by key
 * length.
 *
 * Throws for an unsupported length rather than returning false: that is a key
 * resolution/config error, not a bad signature, and conflating the two would
 * report a valid peer as an impostor.
 */
function verifyMessage(sigBytes: Uint8Array, signable: Uint8Array, publicKey: Uint8Array): boolean {
  if (publicKey.length === ED25519_PUBLIC_KEY_BYTES) {
    return verifyEd25519(sigBytes, signable, publicKey);
  }
  if (publicKey.length === ML_DSA_65_PK_BYTES) {
    return mlDsa65Verify(sigBytes, signable, publicKey);
  }
  throw new Error(
    `verifyMessage: unsupported public key length ${publicKey.length} — supported: ` +
    `${ED25519_PUBLIC_KEY_BYTES} (Ed25519), ${ML_DSA_65_PK_BYTES} (ML-DSA-65). ` +
    `The peer's verification key does not match the key it signs with`,
  );
}


// ---------------------------------------------------------------------------
// Seal
// ---------------------------------------------------------------------------

/**
 * Seal a TSP message.
 *
 * The payload's own `VID_sndr` field carries the real sender VID when the
 * message is confidential (a MUST), and the NULL VID when it is signed-only.
 * A relationship-forming payload's self-addressing digest is derived here — it
 * depends on that field, so it can only be derived once sealing is decided.
 */
export async function tspSeal(params: TspSealParams): Promise<Uint8Array> {
  const { vidSender, vidReceiver, signingSecretKey, seal } = params;

  const version = TSP_CURRENT_VERSION_STRING;
  const vidSndr = encodeVidStr(vidSender);
  const vidRcvr = vidReceiver ? encodeVidStr(vidReceiver) : NULL_VID;
  const payloadVidSender: Vid | null = seal ? vidSender : null;

  // Relationship-forming payloads carry a self-addressing digest, derived here
  // (never trusted from the caller) so the wire bytes are always spec-conformant.
  const payload = deriveDigests(params.payload, {
    vidSender,
    vidReceiver,
    payloadVidSender,
  });

  const plaintext = encodePayload(payload, payloadVidSender);

  let payloadText: string;
  if (seal) {
    const aad = cesrTextToBinary(version + vidSndr + vidRcvr);
    payloadText = (await sealPayload({
      plaintext: cesrTextToBinary(plaintext),
      aad,
      target: seal,
      senderIkm: params.deterministicSenderIkm,
    })).cipherText;
  } else {
    payloadText = plaintext;
  }

  const signable = version + vidSndr + vidRcvr + payloadText;
  assertSignableWithinLimit(signable.length);

  const envelope = encodeEnvelopeTag(quadlets(signable)) + signable;
  const sigPrim = signMessage(cesrTextToBinary(envelope), signingSecretKey);
  const sigGroup = Counter.v2.ControllerIdxSigs(quadlets(sigPrim)).text() + sigPrim;
  const attachment = Counter.v2.AttachmentGroup(quadlets(sigGroup)).text() + sigGroup;

  return utf8(envelope + attachment);
}

/** Derive the digest slot(s) a relationship-forming payload carries. */
function deriveDigests(
  payload: TspPayload,
  ids: { vidSender: Vid; vidReceiver: Vid | null; payloadVidSender: Vid | null },
): TspPayload {
  if (payload.type === 'TSP_RFI') {
    return {
      ...payload,
      digest: computeSaidDigest({
        kind: 'RFI',
        vidSender: ids.vidSender,
        vidReceiver: ids.vidReceiver,
        payloadVidSender: ids.payloadVidSender,
        nonce: payload.nonce,
      }),
    };
  }
  if (payload.type === 'TSP_RFA') {
    return {
      ...payload,
      replyDigest: computeSaidDigest({
        kind: 'RFA',
        vidSender: ids.vidSender,
        vidReceiver: ids.vidReceiver,
        payloadVidSender: ids.payloadVidSender,
        requestDigest: payload.digest,
      }),
    };
  }
  return payload;
}


// ---------------------------------------------------------------------------
// Open
// ---------------------------------------------------------------------------

/**
 * Open a TSP message: verify the signature, decrypt if sealed, and check the
 * payload's sender VID against the envelope.
 *
 * The inner-sender check is the ESSR binding: a confidential payload MUST carry
 * the real sender VID and it MUST equal the envelope's, so a party holding the
 * receiver's key cannot attribute a message to a sender that did not compose it.
 */
export async function tspOpen(params: TspOpenParams): Promise<TspEnvelope> {
  const messageText = text(params.message);
  const parsed = parseMessage(messageText);

  // Step 5: verify the signature over the exact encoded envelope bytes.
  const sigBytes = extractSignature(parsed.attachments);
  if (!verifyMessage(sigBytes, cesrTextToBinary(parsed.envelope), params.senderPublicKey)) {
    throw new Error('tspOpen: signature verification failed');
  }

  const confidential = isSealedPayload(parsed.payloadText);

  let decoded: DecodedPayload;
  let kem: 'classical' | 'hybrid' | undefined;

  if (confidential) {
    if (!params.decryption) {
      throw new Error(
        'tspOpen: this message is confidential but no decryption keys were supplied',
      );
    }
    // Step 6: decrypt. A decryption failure is a verification failure.
    const opened = await openPayload({
      cipherText: parsed.payloadText,
      aad: envelopePrefixBinary(parsed),
      keys: params.decryption,
    });
    if (!opened) {
      throw new TspDecryptError(
        'it is not addressed to this identity, or the frame is corrupt',
      );
    }
    kem = opened.kem;
    // The decrypted plaintext is the payload in its BINARY (CESR octet) form,
    // so it is re-encoded to text before it is parsed.
    decoded = decodePayload(cesrBinaryToText(opened.plaintext));
  } else {
    decoded = decodePayload(parsed.payloadText);
  }

  // Step 7: the payload's sender VID must match the envelope's.
  if (confidential && decoded.payloadVidSender === null) {
    throw new SyntaxError(
      'tspOpen: a confidential payload must carry the real sender VID, found the NULL VID',
    );
  }
  if (decoded.payloadVidSender !== null && decoded.payloadVidSender !== parsed.vidSender) {
    throw new SyntaxError(
      `tspOpen: payload sender VID ${JSON.stringify(short(decoded.payloadVidSender))} does not ` +
      `match the envelope sender ${JSON.stringify(short(parsed.vidSender))}`,
    );
  }

  return {
    version: parsed.version,
    vidSender: parsed.vidSender,
    vidReceiver: parsed.vidReceiver,
    payload: decoded.payload,
    payloadVidSender: decoded.payloadVidSender,
    confidential,
    kem,
  };
}

function short(vid: string): string {
  return vid.length > 32 ? `${vid.slice(0, 32)}…` : vid;
}

/**
 * Thrown when a confidential payload could not be opened with either KEM.
 *
 * Distinct from a signature failure: a decryption failure is conclusive (the
 * message is not addressed to this identity, or the frame is corrupt) and is NOT
 * repaired by re-resolving the sender's keys.
 */
export class TspDecryptError extends Error {
  constructor(detail: string) {
    super(`tspOpen: could not decrypt the payload with either KEM — ${detail}`);
    this.name = 'TspDecryptError';
  }
}

// ---------------------------------------------------------------------------
// Peek (structure only — no signature verification, no decryption)
// ---------------------------------------------------------------------------

/**
 * Parse a message's envelope WITHOUT verifying the signature or decrypting.
 *
 * Used by the relationship layer to resolve the sender VID to its verification
 * key before calling {@link tspOpen}. It still enforces every structural rule,
 * so a malformed or unsupported-version frame is refused before any key
 * resolution work is done.
 *
 * For a confidential message the payload type is unknown at this point; only
 * `confidential` is reported.
 */
export function peekEnvelope(message: Uint8Array): PeekedEnvelope {
  const parsed = parseMessage(text(message));
  const confidential = isSealedPayload(parsed.payloadText);

  if (confidential) {
    return {
      version: parsed.version,
      vidSender: parsed.vidSender,
      vidReceiver: parsed.vidReceiver,
      confidential: true,
    };
  }

  const decoded = decodePayload(parsed.payloadText);
  const digest =
    decoded.payload.type === 'TSP_RFI' ||
    decoded.payload.type === 'TSP_RFA' ||
    decoded.payload.type === 'TSP_RFD'
      ? decoded.payload.digest
      : undefined;

  return {
    version: parsed.version,
    vidSender: parsed.vidSender,
    vidReceiver: parsed.vidReceiver,
    confidential: false,
    payloadType: decoded.payload.type,
    digest,
  };
}

// Re-export the nonce length used by relationship code.
export { NONCE_BYTES } from '../../crypto/cesr-v2.js';

