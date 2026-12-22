// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-TrustStackers-Commercial
// Copyright (C) 2026 Trust Stackers

/**
 * TSP 1.0 wire codec — public API.
 */

export {
  tspSeal,
  tspOpen,
  peekEnvelope,
  assertSignableWithinLimit,
  TSP_MAX_SIGNABLE_CHARS,
} from './message.js';

export {
  computeSaidDigest,
  encodePayload,
  decodePayload,
  encodeBodyGroup,
  encodeVidField,
  decodeVidField,
  isSealedPayload,
  digestHex,
  UnsupportedTspFeatureError,
  EMPTY_PADDING,
  EMPTY_ROUTING_FIELD,
  TSP_HPKE_INFO,
  type DecodedPayload,
} from './payload.js';

export { sealPayload, openPayload, X25519_ENC_SIZE, type ConfidentialKem } from './hpke.js';
export { TspDecryptError } from './message.js';

export {
  NonCanonicalCesrError,
  cesrTextToBinary,
  peekMatter,
  peekCounter,
  isCounterFamily,
  quadlets,
  type PeekedMatter,
  type PeekedCounter,
} from './cesr-guards.js';

export type {
  Vid,
  TspDigest,
  TspPayload,
  TspPayloadType,
  TspGenPayload,
  TspCtlPayload,
  TspRfiPayload,
  TspRfaPayload,
  TspRfdPayload,
  TspPadPayload,
  TspEnvelope,
  PeekedEnvelope,
  TspSealParams,
  TspSealTarget,
  TspOpenParams,
  TspDecryptionKeys,
} from './types.js';
