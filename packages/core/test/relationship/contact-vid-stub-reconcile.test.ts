// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-TrustStackers-Commercial
// Copyright (C) 2026 Trust Stackers

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { runMigrations } from '../../src/db/migrate.js';
import { getMigrationsDir } from '../../src/db/migrations-dir.js';
import { IdentityResolver, type RemoteIdentityRecord } from '../../src/services/identity-resolver.js';
import { generateEd25519KeyPair, ed25519ToX25519 } from '../../src/crypto/primitives.js';
import { cesrEncode, CESR_CODES } from '../../src/crypto/cesr.js';
import { didToUuid } from '../../src/db/uuid-helpers.js';

/**
 * The foundational re-key: a handshake relationship is keyed to the peer's
 * CONTACT VID (a nameless did:peer:4 stub), but the peer's real did:scid:vh
 * identity (with its name) is only learned when its identity record arrives via
 * store_remote_vrc / storeRemoteIdentityCopy. Both rows share the same Ed25519
 * key. When the real identity is copied in, every reference (relationship, VRC
 * credential, did_documents) must be re-pointed onto the real identity and the
 * stub retired — otherwise the co-admin checklist and trust graph keep showing
 * the nameless stub (CESR fallback / a bare `Peer #`).
 */
function makeHarness(): { db: DatabaseSync; resolver: IdentityResolver } {
  const db = new DatabaseSync(':memory:');
  runMigrations(db, getMigrationsDir());
  const resolver = new IdentityResolver(db);
  return { db, resolver };
}

test('storeRemoteIdentityCopy folds the contact-VID stub onto the real identity', () => {
  const { db, resolver } = makeHarness();

  const liveEd = generateEd25519KeyPair();
  const liveX = ed25519ToX25519(liveEd.secretKey).publicKey;

  // The peer's contact VID (long-form did:peer:4) is what the TSP wire names.
  const contactDid = `did:peer:4:zContactVid${Buffer.from(liveEd.publicKey).toString('hex').slice(0, 24)}`;
  const stubUuid = didToUuid(contactDid);
  const meUuid = didToUuid('did:scid:vh:1:zMeLocalIdentity');

  // --- Simulate the handshake: a nameless stub identity + key + contact-VID doc,
  // a relationship keyed to the stub, and a VRC credential issued to the stub.
  db.prepare(
    `INSERT INTO identities (uuid, role, subject_kind, custody, created_at, updated_at)
     VALUES (?, 'vta', 'human', 'local', 0, 0)`,
  ).run(meUuid);
  db.prepare(
    `INSERT INTO identities (uuid, role, subject_kind, custody, created_at, updated_at)
     VALUES (?, 'vta', 'human', 'remote', 0, 0)`,
  ).run(stubUuid);
  db.prepare(
    `INSERT INTO keys (uuid, identity_uuid, key_type, public_key, rotation_version, created_at)
     VALUES (?, ?, 'ed25519', ?, 0, 0)`,
  ).run('key-stub', stubUuid, Buffer.from(liveEd.publicKey));
  db.prepare(
    `INSERT INTO did_documents (uuid, identity_uuid, did, method, is_primary, status, created_at)
     VALUES (?, ?, ?, 'did:peer:4', 1, 'active', 0)`,
  ).run('doc-stub', stubUuid, contactDid);
  db.prepare(
    `INSERT INTO relationships
       (uuid, local_identity_uuid, remote_identity_uuid, direction, status, created_at, updated_at)
     VALUES ('rel-stub', ?, ?, 'bidirectional', 'established', 0, 0)`,
  ).run(meUuid, stubUuid);
  db.prepare(
    `INSERT INTO credentials
       (uuid, vc_type, issuer_identity_uuid, subject_identity_uuid, status, valid_from, created_at)
     VALUES ('cred-stub', 'vrc', ?, ?, 'issued', 0, 0)`,
  ).run(stubUuid, meUuid);

  // --- The peer's real identity record arrives (name + real did:scid:vh + the
  // SAME live Ed25519 key).
  const realDid = 'did:scid:vh:1:zAgent99RealDid';
  const record: RemoteIdentityRecord = {
    uuid: didToUuid(realDid),
    realDid,
    did: realDid,
    method: 'did:scid:vh',
    name: 'agent99',
    role: 'vta',
    subjectKind: 'human',
    custody: 'local',
    peerId: '12D3KooWPeer99',
    vid: cesrEncode(CESR_CODES.ED25519_PUBLIC_KEY, liveEd.publicKey),
    didDocument: { id: realDid, alsoKnownAs: [] },
    publicKeys: {
      ed25519: Buffer.from(liveEd.publicKey).toString('base64'),
      x25519: Buffer.from(liveX).toString('base64'),
    },
  };

  resolver.storeRemoteIdentityCopy(record);

  // --- Assertions
  const rel = db.prepare('SELECT remote_identity_uuid FROM relationships WHERE uuid = ?')
    .get('rel-stub') as { remote_identity_uuid: string };
  assert.equal(rel.remote_identity_uuid, record.uuid, 'relationship is re-pointed onto the real identity');

  const cred = db.prepare('SELECT issuer_identity_uuid FROM credentials WHERE uuid = ?')
    .get('cred-stub') as { issuer_identity_uuid: string };
  assert.equal(cred.issuer_identity_uuid, record.uuid, 'VRC credential is re-pointed onto the real identity');

  const doc = db.prepare(
    'SELECT identity_uuid, is_primary, context_type, did FROM did_documents WHERE uuid = ?',
  ).get('doc-stub') as { identity_uuid: string; is_primary: number; context_type: string | null; did: string };
  assert.equal(doc.identity_uuid, record.uuid, 'the contact-VID doc is folded under the real identity');
  // The contact VID stays PRIMARY so `RelationshipRecord.remoteDid` — the VRC
  // ceremony session key — does not flip to the real DID when the relationship
  // is re-pointed (which would orphan the in-flight ceremony session).
  assert.equal(doc.is_primary, 1, 'the contact-VID doc stays the PRIMARY document');

  // The relationship's remoteDid must be UNCHANGED by the re-key (still the
  // contact VID), so a ceremony session keyed on it does not drift.
  const relRow = db.prepare(
    `SELECT rid.did AS remote_did FROM relationships r
        JOIN did_documents rid ON rid.identity_uuid = r.remote_identity_uuid AND rid.is_primary = 1
       WHERE r.uuid = 'rel-stub'`,
  ).get() as { remote_did: string };
  assert.equal(relRow.remote_did, contactDid, 'remoteDid is stable (contact VID) across the re-key');
  assert.equal(doc.context_type, 'relationship', 'the contact-VID doc is scoped to the relationship');

  const stub = db.prepare('SELECT superseded_by FROM identities WHERE uuid = ?')
    .get(stubUuid) as { superseded_by: string | null };
  assert.equal(stub.superseded_by, record.uuid, 'the stub records its replacement');

  const byContact = resolver.lookupByDid(contactDid);
  assert.equal(byContact?.identityUuid, record.uuid, 'the contact VID now resolves to the real identity');
  assert.equal(resolver.lookupByDid(realDid)?.identityUuid, record.uuid, 'the real DID resolves to the real identity');
});
test('storeRemoteIdentityCopy reconcile is a no-op when no stub shares the key', () => {
  const { db, resolver } = makeHarness();
  const liveEd = generateEd25519KeyPair();
  const realDid = 'did:scid:vh:1:zIsolatedPeer';
  const record: RemoteIdentityRecord = {
    uuid: didToUuid(realDid),
    realDid,
    did: realDid,
    method: 'did:scid:vh',
    name: 'peer',
    role: 'vta',
    subjectKind: 'human',
    custody: 'local',
    peerId: '12D3KooWPeerX',
    vid: cesrEncode(CESR_CODES.ED25519_PUBLIC_KEY, liveEd.publicKey),
    didDocument: { id: realDid, alsoKnownAs: [] },
    publicKeys: { ed25519: Buffer.from(liveEd.publicKey).toString('base64'), x25519: '' },
  };
  resolver.storeRemoteIdentityCopy(record);
  const real = db.prepare('SELECT uuid FROM identities WHERE uuid = ?').get(record.uuid);
  assert.ok(real, 'the real identity is stored');
  const stubs = db.prepare('SELECT COUNT(*) AS c FROM identities WHERE superseded_by IS NOT NULL').get() as { c: number };
  assert.equal(stubs.c, 0, 'no identity is superseded when there is no stub');
});

test('storeRemoteIdentityCopy folds a KEY-LESS stub by contact DID (not by shared key)', () => {
  const { db, resolver } = makeHarness();

  const liveEd = generateEd25519KeyPair();
  const contactDid = `did:peer:4:zKeylessContact${Buffer.from(liveEd.publicKey).toString('hex').slice(0, 20)}`;
  const stubUuid = didToUuid(contactDid);
  const meUuid = didToUuid('did:scid:vh:1:zMeKeylessLocal');

  // A KEY-LESS stub: identity row + contact-VID doc, but NO keys table row. This
  // is the `Peer #` shell the shared-key reconcile could never reach.
  db.prepare(
    `INSERT INTO identities (uuid, role, subject_kind, custody, created_at, updated_at)
     VALUES (?, 'vta', 'human', 'local', 0, 0)`,
  ).run(meUuid);
  db.prepare(
    `INSERT INTO identities (uuid, role, subject_kind, custody, created_at, updated_at)
     VALUES (?, 'vta', 'human', 'remote', 0, 0)`,
  ).run(stubUuid);
  db.prepare(
    `INSERT INTO did_documents (uuid, identity_uuid, did, method, is_primary, status, created_at)
     VALUES (?, ?, ?, 'did:peer:4', 1, 'active', 0)`,
  ).run('doc-keyless', stubUuid, contactDid);
  db.prepare(
    `INSERT INTO relationships
       (uuid, local_identity_uuid, remote_identity_uuid, direction, status, created_at, updated_at)
     VALUES ('rel-keyless', ?, ?, 'bidirectional', 'established', 0, 0)`,
  ).run(meUuid, stubUuid);
  db.prepare(
    `INSERT INTO credentials
       (uuid, vc_type, issuer_identity_uuid, subject_identity_uuid, status, valid_from, created_at)
     VALUES ('cred-keyless', 'vrc', ?, ?, 'issued', 0, 0)`,
  ).run(stubUuid, meUuid);

  const realDid = 'did:scid:vh:1:zKeylessRealPeer';
  const record: RemoteIdentityRecord = {
    uuid: didToUuid(realDid),
    realDid,
    did: realDid,
    method: 'did:scid:vh',
    name: 'G7WIN11',
    role: 'vta',
    subjectKind: 'human',
    custody: 'local',
    peerId: '12D3KooWPeerKeyless',
    vid: cesrEncode(CESR_CODES.ED25519_PUBLIC_KEY, liveEd.publicKey),
    didDocument: { id: realDid, alsoKnownAs: [] },
    publicKeys: { ed25519: Buffer.from(liveEd.publicKey).toString('base64'), x25519: '' },
  };

  // The KEY-LESS stub has no ed25519 key, so only the contactDid path finds it.
  resolver.storeRemoteIdentityCopy(record, { contactDid });

  const rel = db.prepare('SELECT remote_identity_uuid FROM relationships WHERE uuid = ?')
    .get('rel-keyless') as { remote_identity_uuid: string };
  assert.equal(rel.remote_identity_uuid, record.uuid, 'key-less stub relationship is re-pointed via contact DID');

  const cred = db.prepare('SELECT issuer_identity_uuid FROM credentials WHERE uuid = ?')
    .get('cred-keyless') as { issuer_identity_uuid: string };
  assert.equal(cred.issuer_identity_uuid, record.uuid, 'key-less stub VRC is re-pointed via contact DID');

  const stub = db.prepare('SELECT superseded_by FROM identities WHERE uuid = ?')
    .get(stubUuid) as { superseded_by: string | null };
  assert.equal(stub.superseded_by, record.uuid, 'the key-less stub records its replacement');
});
