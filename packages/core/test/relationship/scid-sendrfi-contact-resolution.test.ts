// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-TrustStackers-Commercial
// Copyright (C) 2026 Trust Stackers

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { base58btc } from 'multiformats/bases/base58';
import { createDidPeer4 } from '../../src/did/create.js';
import { ScidVhMethod } from '../../src/did/scid-vh-method.js';
import { runMigrations } from '../../src/db/migrate.js';
import { getMigrationsDir } from '../../src/db/migrations-dir.js';
import { IdentityResolver } from '../../src/services/identity-resolver.js';
import { RelationshipStore } from '../../src/relationship/store.js';
import { RelationshipManager } from '../../src/relationship/manager.js';
import { encodeOobi } from '../../src/relationship/oobi.js';
import { generateEd25519KeyPair, ed25519ToX25519 } from '../../src/crypto/primitives.js';
import { cesrEncode, CESR_CODES } from '../../src/crypto/cesr.js';
import type { LocalIdentity } from '../../src/relationship/types.js';
import type { TspTransport, TransportAddress } from '../../src/transport/types.js';

/** A mock transport that captures sent frames and never touches the network. */
class MockTransport implements TspTransport {
  public sent: Array<{ message: Uint8Array; to: TransportAddress }> = [];
  private handler?: (message: Uint8Array, fromAddr: TransportAddress) => void;
  async start(): Promise<void> {}
  async stop(): Promise<void> {}
  async send(message: Uint8Array, to: TransportAddress): Promise<void> {
    this.sent.push({ message: new Uint8Array(message), to });
  }
  onMessage(handler: (message: Uint8Array, fromAddr: TransportAddress) => void): void {
    this.handler = handler;
  }
}

/** Decode a Multikey Ed25519 publicKeyMultibase to raw 32 bytes. */
function decodeEd25519Multikey(publicKeyMultibase: string): Uint8Array {
  return base58btc.decode(publicKeyMultibase).slice(2); // strip 0xed 0x01
}

/**
 * REGRESSION: a did:scid:vh agent's sendRfi must resolve the peer's long-form
 * did:peer:4 CONTACT VID OFFLINE (via the peer4 method), so the relationship
 * stub carries the peer's keys. Before this fix, a scid agent routed the peer4
 * contact VID through its own ScidVhMethod (which throws) and fell through to
 * the server resolver — and when that was unavailable the stub was created
 * key-less (a bare `Peer #` shell that cannot encrypt chat or verify a
 * personhood ack).
 */
test('sendRfi: a did:scid:vh agent resolves a long-form peer4 contact VID offline so the stub has keys', async () => {
  // Local did:scid:vh identity.
  const local = await new ScidVhMethod({}).create();
  const identity: LocalIdentity = {
    cesrVid: cesrEncode(CESR_CODES.ED25519_PUBLIC_KEY, local.signingKeyPair.publicKey),
    did: local.did,
    didDocument: local.document,
    signingKeyPair: local.signingKeyPair,
    agreementKeyPair: local.agreementKeyPair,
  };

  const db = new DatabaseSync(':memory:');
  runMigrations(db, getMigrationsDir());
  const resolver = new IdentityResolver(db);
  resolver.resolveLocalIdentity({
    did: local.did,
    name: 'agent99',
    method: 'did:scid:vh',
    peerId: '12D3KooWLocal99',
    cesrVid: identity.cesrVid,
    didDocumentJson: JSON.stringify(local.document),
  });
  const store = new RelationshipStore(db, resolver);

  const transport = new MockTransport();
  // Deliberately NO server resolver: the contact VID must self-resolve offline.
  const manager = new RelationshipManager({
    transport,
    store,
    identity,
    didMethod: new ScidVhMethod({}), // the scid agent's own method cannot resolve peer4
    resolvePeerDocument: async () => undefined,
  });
  manager.start();

  // The peer is identified ONLY by its long-form did:peer:4 contact VID (the
  // OOBI's self-resolving address for a first contact).
  const peer = await createDidPeer4();
  const peerVid = cesrEncode(
    CESR_CODES.ED25519_PUBLIC_KEY,
    decodeEd25519Multikey(peer.document.verificationMethod[0].publicKeyMultibase),
  );
  const oobi = encodeOobi({
    cesrVid: peerVid,
    peerId: '12D3KooWPeer7',
    multiaddrs: ['/ip4/127.0.0.1/tcp/4007'],
    did: peer.did,
    contactDid: peer.did,
  });

  await manager.sendRfi(oobi); // must not throw despite the missing server

  const record = store.get(identity.did, peer.did);
  assert.ok(record, 'a relationship record must exist');
  assert.ok(record.remoteEd25519Key, 'the relationship stub must carry the peer Ed25519 key');
  assert.ok(record.remoteX25519Key, 'the relationship stub must carry the peer X25519 (encryption) key');
});

/** Regression guard: the fix must not disturb a normal peer4→peer4 connect. */
test('sendRfi: a did:scid:vh agent still rejects a self-connect', async () => {
  const local = await new ScidVhMethod({}).create();
  const identity: LocalIdentity = {
    cesrVid: cesrEncode(CESR_CODES.ED25519_PUBLIC_KEY, local.signingKeyPair.publicKey),
    did: local.did,
    didDocument: local.document,
    signingKeyPair: local.signingKeyPair,
    agreementKeyPair: local.agreementKeyPair,
  };
  const db = new DatabaseSync(':memory:');
  runMigrations(db, getMigrationsDir());
  const resolver = new IdentityResolver(db);
  const store = new RelationshipStore(db, resolver);
  const manager = new RelationshipManager({
    transport: new MockTransport(),
    store,
    identity,
    didMethod: new ScidVhMethod({}),
    resolvePeerDocument: async () => undefined,
  });
  const selfOobi = encodeOobi({
    cesrVid: identity.cesrVid,
    peerId: '12D3KooWSelf',
    multiaddrs: [],
    did: identity.did,
    contactDid: identity.did,
  });
  await assert.rejects(() => manager.sendRfi(selfOobi), /Cannot connect to yourself/);
});