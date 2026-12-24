// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-TrustStackers-Commercial
// Copyright (C) 2026 Trust Stackers

/**
 * Regression: a received VRC's SUBJECT must resolve to THIS agent's local
 * identity — not mint a phantom identity for the agent's own contact VID.
 *
 * The sender addresses the subject of its VRC by the recipient's CONTACT VID
 * (its ceremony session key). `storeReceivedDtgVrc` resolved that DID via
 * `resolveRemoteIdentity`, which does not know the local identity (stored only
 * under its real did:scid:vh) — so it CREATED a nameless identity row for the
 * agent's own contact VID. The trust graph then drew a second, phantom
 * "VRC to Peer #<uuid>" edge that does not exist.
 *
 * Run with:
 *   node --experimental-strip-types --loader ./test-loader.mjs --test test/agent/vrc-receive-subject.test.ts
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SqliteDataSource } from '@p2p-trust-stack/core/db/sqlite-data-source.js';
import { runMigrations } from '@p2p-trust-stack/core/db/migrate.js';
import { TX_SCHEMA_SQL, applyTxSchemaAdditions } from '@p2p-trust-stack/core/tx/schema.js';
import { IdentityResolver } from '@p2p-trust-stack/core/services/identity-resolver.js';
import { VtcStore } from '@p2p-trust-stack/core/vtc/store.js';
import { didToUuid } from '@p2p-trust-stack/core/db/uuid-helpers.js';
import { getMigrationsDir } from '@p2p-trust-stack/core/db/migrations-dir.js';
import { VrcReceiveParticipant } from '../../src/runtime/tx/vrc-receive-participant.js';
import type { Operation } from '@p2p-trust-stack/core/tx/types.js';

const MIGRATIONS_DIR = getMigrationsDir();

test('VrcReceiveParticipant: received VRC subject is the LOCAL identity (no phantom Peer # node)', async () => {
  // App DB: the agent's own schema.
  const appDs = new SqliteDataSource(':memory:');
  runMigrations(appDs.getRawDb(), MIGRATIONS_DIR);
  const resolver = new IdentityResolver(appDs.getRawDb());
  const vtcStore = new VtcStore(appDs.getRawDb(), resolver);

  // Local agent (did:scid:vh) + its contact VID (the address the sender knows it by).
  const localDid = 'did:scid:vh:1:zLocalAgent99';
  const localContactVid = 'did:peer:4:zContactVidOfLocalAgent99';
  resolver.resolveLocalIdentity({
    did: localDid, name: 'agent99', method: 'did:scid:vh', peerId: '12D3KooWLocal99',
  });
  const localUuid = didToUuid(localDid);

  // Tx coordinator DB (own schema).
  const txDb = new SqliteDataSource(':memory:');
  await txDb.exec(TX_SCHEMA_SQL);
  await applyTxSchemaAdditions(txDb);

  const participant = new VrcReceiveParticipant(
    `peer:${localDid}`, appDs, txDb, vtcStore, resolver, localDid,
  );

  // The PEER's VRC: issuer = peer (real identity record travels with it),
  // subject = our contact VID (the sender's session key for us).
  const issuerDid = 'did:scid:vh:1:zG7WIN11';
  const issuerIdentity = {
    uuid: didToUuid(issuerDid),
    realDid: issuerDid,
    did: issuerDid,
    method: 'did:scid:vh',
    name: 'G7WIN11',
    role: 'vta',
    subjectKind: 'human',
    custody: 'local',
    peerId: '12D3KooWPeer7',
    vid: 'DExampleVid',
    didDocument: { '@context': ['https://www.w3.org/ns/did/v1'], id: issuerDid, verificationMethod: [] },
    publicKeys: { ed25519: '', x25519: '' },
  };
  const op = {
    op: 'store_remote_vrc',
    params: {
      w3cVcJson: JSON.stringify({ id: 'vrc-received-1', type: ['VerifiableCredential', 'RelationshipCredential'] }),
      issuerDid,
      subjectDid: localContactVid,
      issuerContactDid: 'did:peer:4:zContactVidOfG7WIN11',
      issuerIdentity,
    },
  } as unknown as Operation;

  const vote = await participant.prepare('tx-1', [op]);
  assert.equal(vote, 'yes', 'prepare must vote yes');

  // The credential's subject is the LOCAL identity — not a phantom row.
  const cred = await appDs.get<{ subject_identity_uuid: string; issuer_identity_uuid: string }>(
    "SELECT subject_identity_uuid, issuer_identity_uuid FROM credentials WHERE vc_type = 'vrc'",
  );
  assert.ok(cred, 'the received VRC must be stored');
  assert.equal(cred!.subject_identity_uuid, localUuid, 'subject must be the local identity');
  assert.equal(cred!.issuer_identity_uuid, didToUuid(issuerDid), 'issuer is the peer identity');

  // No phantom identity was minted for the local contact VID.
  const phantom = await appDs.get<{ uuid: string }>(
    'SELECT uuid FROM identities WHERE uuid = ?', didToUuid(localContactVid),
  );
  assert.equal(phantom, null, 'no phantom identity may be created for the local contact VID');

  // And the local did:scid:vh document was not rewritten to method 'peer4'
  // (resolveRemoteIdentity used to upsert the subject's document).
  const docRow = await appDs.get<{ method: string }>(
    'SELECT method FROM did_documents WHERE identity_uuid = ?', localUuid,
  );
  assert.equal(docRow?.method, 'did:scid:vh', 'the local DID document method must be preserved');
});
