// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-TrustStackers-Commercial
// Copyright (C) 2026 Trust Stackers

/**
 * `groupVtnOptions()` projection tests.
 *
 * This is the ONE place a discovery record becomes a joinable VTN option, and it
 * has no network dependencies at all (it is a pure fold over
 * `DiscoveredPeer[]`), so it is tested directly rather than through the agent —
 * unlike `connectivity.test.ts`, which drives the public barrel against a real
 * node.
 *
 * It exists because `connectVtn()` became strict in the TSP 1.0 work: it refuses
 * to dial a server whose `contactDid` it does not have (nothing else can be
 * resolved about a server it has never met). The projection was not updated to
 * carry the field, so every join failed before a single dial — while the
 * discovery payload itself carried a 7 KB contact VID. A field that one function
 * requires and another silently drops needs a test exactly here.
 *
 * Run with:
 *   node --conditions=development --experimental-strip-types --loader ./test-loader.mjs \
 *     --test test/trust_app_api/vtn-options.test.ts
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';

import type { DiscoveredPeer } from '@p2p-trust-stack/core/transport/bootstrap-client.js';
import { groupVtnOptions } from '../../src/domains/connectivity.js';

const CONTACT_DID = 'did:peer:4zQmExample:zLongFormContactVid';

/** A discovered utility server with just enough set to be joinable. */
function utilityServer(overrides: Partial<DiscoveredPeer> = {}): DiscoveredPeer {
  return {
    peerId: '12D3KooWUtilityServer',
    multiaddrs: ['/ip4/192.168.1.248/tcp/4003/p2p/12D3KooWUtilityServer'],
    connected: true,
    reachable: true,
    peerType: 'utility_server',
    vid: 'DPZuJ2Q3SlotAVid',
    did: 'did:scid:vh:1:zServerDid',
    contactDid: CONTACT_DID,
    net: 'p2pts',
    vtnName: 'Trust Stackers',
    ...overrides,
  };
}

test('carries the server contactDid through to the VTN option', () => {
  const options = groupVtnOptions([utilityServer()]);
  assert.equal(options.length, 1);
  // The regression: `connectVtn()` reads `option.contactDid` and hard-fails
  // without it, so dropping it here made every join a no-op.
  assert.equal(options[0].contactDid, CONTACT_DID);
});

test('omits contactDid when the server advertises none', () => {
  const options = groupVtnOptions([utilityServer({ contactDid: undefined })]);
  assert.equal(options.length, 1);
  // Absent, not `undefined`-valued: the OOBI builder distinguishes "no contact
  // VID" from "a contact VID I failed to read".
  assert.equal('contactDid' in options[0], false);
});

test('keeps the rest of the OOBI inputs intact alongside contactDid', () => {
  const options = groupVtnOptions([utilityServer({ relayAddr: '/dns/relay.example/tcp/4001/p2p/R/p2p-circuit/p2p/12D3KooWUtilityServer' })]);
  const [option] = options;
  assert.equal(option.vtnKey, 'p2pts');
  assert.equal(option.vtnName, 'Trust Stackers');
  assert.equal(option.peerId, '12D3KooWUtilityServer');
  assert.equal(option.did, 'did:scid:vh:1:zServerDid');
  assert.equal(option.vid, 'DPZuJ2Q3SlotAVid');
  assert.equal(option.relayAddr, '/dns/relay.example/tcp/4001/p2p/R/p2p-circuit/p2p/12D3KooWUtilityServer');
});

test('ignores peers that are not utility servers, or have no namespace/did', () => {
  assert.deepEqual(groupVtnOptions([utilityServer({ peerType: 'agent' })]), []);
  assert.deepEqual(groupVtnOptions([utilityServer({ net: undefined })]), []);
  assert.deepEqual(groupVtnOptions([utilityServer({ did: undefined })]), []);
});
