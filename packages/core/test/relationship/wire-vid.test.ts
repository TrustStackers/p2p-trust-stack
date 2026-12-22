// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-TrustStackers-Commercial
// Copyright (C) 2026 Trust Stackers

/**
 * The VID forms this endpoint puts on the wire after a relationship exists.
 *
 * TSP 1.0 resolves a sender by its VID — there is no inline document — so a
 * `did:peer:4` sender is verifiable ONLY in its long form (the one that embeds
 * the document and hashes to itself). `RelationshipManager.wireVidFor` used to
 * shorten that to `did:peer:4<hash>` once a relationship was established, on the
 * assumption that the peer then holds the document.
 *
 * The utility server does not hold it under the wire VID: it stores the document
 * under the peer's REAL `did:scid:vh`, and its addressee check accepts only its
 * real DID and the long-form contact VID. The result, seen in the field
 * (2026-12-22): the RFI succeeds — `sendRfi` names the long form directly — and
 * then EVERY post-handshake frame is dropped with
 *
 *   [tsp-bridge] sender VID did:peer:4zQ… is not a peer4 DID and its document is
 *   not stored — dropping (cannot verify a signature without a key)
 *
 * which surfaced as a name registration that hung on "checking availability".
 *
 * `manager.test.ts` cannot catch this: its stub identities use `did:test:` DIDs
 * (deliberately, so `verifyDidPeer4` is skipped), and `shortDid` only ever
 * touches `did:peer:4`. This test therefore derives REAL long-form contact VIDs
 * with `deriveContactDid`, the same call the agent runtime makes at start.
 *
 * Run with:
 *   node --conditions=development --experimental-strip-types --loader ./test-loader.mjs \
 *     --test test/relationship/wire-vid.test.ts
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';

import { generateEd25519KeyPair, generateX25519KeyPair } from '../../src/crypto/primitives.js';
import { cesrEncode, CESR_CODES } from '../../src/crypto/cesr.js';
import { runMigrations } from '../../src/db/migrate.js';
import { getMigrationsDir } from '../../src/db/migrations-dir.js';
import { IdentityResolver } from '../../src/services/identity-resolver.js';
import { RelationshipStore } from '../../src/relationship/store.js';
import { RelationshipManager } from '../../src/relationship/manager.js';
import { deriveContactDid } from '../../src/relationship/contact-did.js';
import { peekEnvelope } from '../../src/tsp/wire/message.js';
import type { LocalIdentity } from '../../src/relationship/types.js';
import type { TspTransport, TransportAddress } from '../../src/transport/types.js';
import type { DidDocument } from '../../src/did/types.js';


// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/** A transport that only records what was sent. */
class CapturingTransport implements TspTransport {
  public sent: Uint8Array[] = [];
  async start(): Promise<void> {}
  async stop(): Promise<void> {}
  async send(message: Uint8Array): Promise<void> {
    this.sent.push(new Uint8Array(message));
  }
  onMessage(): void {}
}

function base58btcEncode(bytes: Uint8Array): string {
  const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  let value = BigInt(0);
  for (const byte of bytes) value = value * BigInt(256) + BigInt(byte);
  let out = '';
  while (value > BigInt(0)) {
    out = alphabet[Number(value % BigInt(58))] + out;
    value = value / BigInt(58);
  }
  for (const byte of bytes) {
    if (byte === 0) out = '1' + out;
    else break;
  }
  return out;
}

function encodeMultikey(rawKey: Uint8Array, prefix: number[]): string {
  return 'z' + base58btcEncode(new Uint8Array([...prefix, ...rawKey]));
}

/** An identity whose DID is NOT a long-form peer4, so no verifier is triggered. */
function makeIdentity(): LocalIdentity {
  const signing = generateEd25519KeyPair();
  const agreement = generateX25519KeyPair();
  const vid = cesrEncode(CESR_CODES.ED25519_PUBLIC_KEY, signing.publicKey);
  const did = `did:test:${vid.slice(1, 17)}`;
  const didDocument: DidDocument = {
    '@context': ['https://www.w3.org/ns/did/v1'],
    id: did,
    verificationMethod: [
      {
        id: `${did}#key-1`,
        type: 'Multikey',
        controller: did,
        publicKeyMultibase: encodeMultikey(signing.publicKey, [0xed, 0x01]),
      },
      {
        id: `${did}#key-2`,
        type: 'Multikey',
        controller: did,
        publicKeyMultibase: encodeMultikey(agreement.publicKey, [0xec, 0x01]),
      },
    ],
    authentication: [`${did}#key-1`],
    keyAgreement: [`${did}#key-2`],
    service: [],
  };
  return { cesrVid: vid, did, didDocument, signingKeyPair: signing, agreementKeyPair: agreement };
}

// ---------------------------------------------------------------------------
// The regression
// ---------------------------------------------------------------------------

test('post-handshake frames keep the LONG-FORM contact VIDs (never the short form)', async () => {
  const local = makeIdentity();
  const remote = makeIdentity();

  // The exact call the agent runtime makes at start(): a real long-form peer4.
  const localContact = (await deriveContactDid(local)).did;
  const remoteContact = (await deriveContactDid(remote)).did;
  local.contactDid = localContact;

  assert.ok(localContact.length > 100, 'sanity: the derived contact VID is the long form');
  assert.notEqual(localContact, local.did, 'sanity: contact VID differs from the identity DID');

  const db = new DatabaseSync(':memory:');
  runMigrations(db, getMigrationsDir());
  const resolver = new IdentityResolver(db);
  resolver.resolveLocalIdentity({
    did: local.did,
    name: 'local',
    method: 'did:peer:4',
    peerId: '12D3KooWLocalForTest',
    cesrVid: local.cesrVid,
    didDocumentJson: JSON.stringify(local.didDocument),
  });
  const store = new RelationshipStore(db, resolver);

  const remoteAddr: TransportAddress = {
    peerId: '12D3KooWRemoteForTest',
    multiaddrs: ['/ip4/127.0.0.1/tcp/4002'],
  };
  store.insertOutbound({
    localDid: local.did,
    localMethod: 'did:peer:4',
    remoteDid: remoteContact,
    remoteMethod: 'did:peer:4',
    didDocument: remote.didDocument,
    remoteTransport: remoteAddr,
  });
  store.confirmBidirectional({
    localDid: local.did,
    remoteDid: remoteContact,
    remoteTransport: remoteAddr,
  });

  const transport = new CapturingTransport();
  const manager = new RelationshipManager({
    transport,
    store,
    identity: local,
    resolvePeerDocument: async () => undefined,
  });
  manager.start();

  await manager.sendMessage(remoteContact, new TextEncoder().encode('hello'));

  assert.equal(transport.sent.length, 1, 'sendMessage must put exactly one frame on the wire');
  const frame = peekEnvelope(transport.sent[0]);

  // THE REGRESSION. Before the fix both were shortened to `did:peer:4<hash>`,
  // which the utility server cannot resolve as a sender and does not accept as
  // an addressee — so it dropped every frame and the caller waited forever.
  assert.equal(frame.vidSender, localContact, 'sender VID must stay the long form');
  assert.equal(frame.vidReceiver, remoteContact, 'receiver VID must stay the long form');
});
