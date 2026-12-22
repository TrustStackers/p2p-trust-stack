// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-TrustStackers-Commercial
// Copyright (C) 2026 Trust Stackers

/**
 * The self-resolving **contact VID** — the identity a peer names on the TSP wire.
 *
 * ## Why this exists
 *
 * TSP 1.0 tells a receiver to RESOLVE `VID_sndr` before it can verify anything,
 * and it has no field in which a sender may hand over its own document. A
 * long-form `did:peer:4` embeds its document and therefore resolves offline,
 * with no resolver and no network — which is exactly what a first contact needs.
 *
 * An agent whose *identity* is a `did:scid:vh` (or any other VID type that needs
 * a support system to resolve) would otherwise be unreachable on first contact:
 * its peer cannot obtain its keys. So every identity also publishes a long-form
 * `did:peer:4` contact VID **built from the same signing/agreement keys**, and
 * that is what it names itself by in the envelope. Control of the contact VID is
 * proven by the message signature, and because the document is built from the
 * identity's own keys, the two are bound together.
 *
 * For an identity that already *is* a long-form `did:peer:4`, the contact VID is
 * the identity DID itself and nothing changes on the wire.
 */

import { encodePeer4 } from '../did/numalgo4.js';
import { buildCleanPeer4FromDocument } from './key-extract.js';
import type { DidDocument } from '../did/types.js';
import type { LocalIdentity } from './types.js';

/** True when `did` is a did:peer:4 **long-form** DID (it embeds its document). */
export function isLongFormPeer4(did: string): boolean {
  return did.startsWith('did:peer:4') && did.slice('did:peer:4'.length).includes(':');
}

/**
 * Derive the contact VID for an identity.
 *
 * @returns the contact DID (long-form `did:peer:4`) and the document it commits
 *          to, which is also what a receiver will resolve
 */
export async function deriveContactDid(
  identity: Pick<LocalIdentity, 'did' | 'didDocument'>,
): Promise<{ did: string; document: DidDocument }> {
  if (isLongFormPeer4(identity.did)) {
    return { did: identity.did, document: identity.didDocument };
  }

  // Rebuild a minimal did:peer:4 document from the identity's CURRENT keys and
  // service endpoint, then encode it. Its hash commits to those keys, so a peer
  // that resolves it gets a self-certifying view of this identity's keys.
  const document = buildCleanPeer4FromDocument(identity.didDocument);
  const { did } = await encodePeer4(document);
  return { did, document };
}

/**
 * The contact VID to use on the wire, without deriving one.
 *
 * Falls back to the identity DID when the caller has not derived a contact VID
 * yet (a long-form `did:peer:4` identity needs no derivation).
 */
export function contactVidOf(identity: Pick<LocalIdentity, 'did' | 'contactDid'>): string {
  return identity.contactDid ?? identity.did;
}
