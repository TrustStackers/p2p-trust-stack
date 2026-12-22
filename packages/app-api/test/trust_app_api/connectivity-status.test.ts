// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-TrustStackers-Commercial
// Copyright (C) 2026 Trust Stackers

/**
 * `connectivity.status()` must survive `JSON.stringify`.
 *
 * The runtime's relay snapshot carries `bytesRemaining` as a **`bigint`** (that
 * is how libp2p exposes a relay grant). Fastify serializes route results with
 * `JSON.stringify`, which THROWS on a bigint — so `GET /api/bootstrap/status`
 * answered `500 Do not know how to serialize a BigInt` on any agent holding a
 * relay grant, i.e. exactly when an operator opens the status page to find out
 * why a join is failing.
 *
 * Driven without a real agent: the domain only needs `getConnectivityStatus`
 * plus the two bootstrap accessors the DTO reads.
 *
 * Run with:
 *   node --conditions=development --experimental-strip-types --loader ./test-loader.mjs \
 *     --test test/trust_app_api/connectivity-status.test.ts
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';

import type { ConnectivityStatus } from '@p2p-trust-stack/core/transport/relay-health.js';
import type { DomainContext } from '../../src/domains/context.js';
import { createConnectivityApi } from '../../src/domains/connectivity.js';

/** A healthy snapshot whose relayed connection reports a bigint byte grant. */
function statusWithBigintGrant(): ConnectivityStatus {
  return {
    layer: 'connected',
    bootstrapConnected: true,
    utilityServerConnected: true,
    relay: {
      relayed: [
        {
          peerId: '12D3KooWRelayForTest',
          direction: 'outbound',
          remoteAddr:
            '/ip4/127.0.0.1/tcp/4001/p2p/12D3KooWRelayForTest/p2p-circuit/p2p/12D3KooWPeerForTest',
          secondsRemaining: 3600,
          bytesRemaining: 1024n,
        },
      ],
      reservations: ['12D3KooWRelayForTest'],
      hasRelayedConnection: true,
      hasReservation: true,
      soonestExpiryMs: 3_600_000,
    },
    hasRelayReservation: true,
    message: 'Connected to the utility server.',
    degraded: false,
    consecutiveFailures: 0,
  };
}

test('connectivity.status() narrows the relay bigint so the DTO is JSON-safe', async () => {
  const ctx = {
    getAgent: () => ({
      getConnectivityStatus: () => statusWithBigintGrant(),
      isBootstrapConnected: () => true,
      getBootstrapRelayAddr: () => undefined,
      getDiscoveredPeers: () => [],
    }),
    bus: { emit: () => {} },
  } as unknown as DomainContext;

  const api = createConnectivityApi(ctx);
  const dto = await api.status();

  assert.equal(dto.connectivity?.relay.relayed[0].bytesRemaining, 1024);
  assert.doesNotThrow(
    () => JSON.stringify(dto),
    'the status route serializes this with JSON.stringify — a bigint here is a 500',
  );
});
