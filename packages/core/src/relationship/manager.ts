// SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-TrustStackers-Commercial
// Copyright (C) 2026 Trust Stackers

/**
 * RelationshipManager — stateful RFI/RFA orchestrator — Step 4, Tasks 4.2–4.5.
 * Extended in Step 6 with TSP_GEN application-message send/receive.
 *
 * Owns a TspTransport, RelationshipStore, and local identity. Registers the
 * single onMessage handler on the transport and dispatches by payload type:
 *   - TSP_RFI → processRfi() (verify, store, send RFA)
 *   - TSP_RFA → processRfa() (verify, confirm bidirectional)
 *   - TSP_GEN → processGen() (verify against relationship table, invoke onGenMessage handler)
 *
 * ## Usage
 *
 * ```typescript
 * const manager = new RelationshipManager({ transport, store, identity });
 * manager.start();  // registers onMessage handler
 *
 * // Initiate a relationship with a remote peer:
 * await manager.sendRfi(encodedOobi);
 *
 * // After the handshake completes:
 * const record = manager.getRelationship(remoteDid);
 * // record.direction === 'bidirectional'
 *
 * // Register a handler for incoming application messages:
 * manager.onGenMessage((remoteDid, body) => {
 *   console.log('Received from', remoteDid, ':', new TextDecoder().decode(body));
 * });
 *
 * // Send an application message to an established peer:
 * await manager.sendMessage(remoteDid, new TextEncoder().encode('Hello!'));
 * ```
 *
 * Reference: docs/implementation-plan-step4.md, docs/implementation-plan-step6.md
 */

import { tspSeal, tspOpen, peekEnvelope, TspDecryptError } from '../tsp/wire/message.js';
import { computeSaidDigest } from '../tsp/wire/payload.js';
import type {
  TspRfiPayload,
  TspRfaPayload,
  TspDigest,
  TspEnvelope,
  TspDecryptionKeys,
  TspSealTarget,
  Vid,
} from '../tsp/wire/types.js';
import { DidPeer4Method } from '../did/did-peer4-method.js';
import type { DidMethod } from '../did/did-method.js';

import type { TspTransport, TransportAddress } from '../transport/types.js';
import type { DidDocument } from '../did/types.js';
import { ceremonyTrace } from './ceremony-trace.js';
import { classifyRfd, verifyRfiDigest, verifyRfaDigests } from './handshake-verify.js';
import { isLongFormPeer4 } from './contact-did.js';
import { decodeOobi, verifyOobiSignature } from './oobi.js';
import { RelationshipStore } from './store.js';
import type { LocalIdentity, OobiPayload, RelationshipRecord } from './types.js';
import {
  extractEd25519PublicKey,
  extractHybridKemPublicKey,
  extractMlDsa65PublicKey,
  extractX25519PublicKey,
} from './key-extract.js';
import { logger } from '../util/logger.js';


// ---------------------------------------------------------------------------
// RelationshipManager
// ---------------------------------------------------------------------------

/**
 * What to do when an inbound OOBI's ML-DSA-65 introduction signature does not
 * check out (H2, decision D-2).
 *
 *  - `off`     — do not check at all (no verification, no logging).
 *  - `warn`    — check and report; never abort. The DEFAULT, because an OOBI that
 *                predates PQ provisioning (or a peer whose PQ key rotated without
 *                re-issuing it) is a *legitimate* introduction that enforcing
 *                would refuse — and refusing it means you cannot connect.
 *  - `enforce` — refuse the introduction (throw) when it is unsigned, publishes
 *                no ML-DSA key, or carries a signature that does not verify.
 *
 * ## What `enforce` is, and is not
 *
 * It is an INTEGRITY control: it detects a stripped, truncated or altered
 * introduction. It is **not** an authentication control against an active
 * attacker, because the key it verifies against is resolved from the OOBI's own
 * `did` — and for a long-form `did:peer:4` that document travels *inside* the
 * same artifact, so an attacker who can rewrite the OOBI can rewrite the DID,
 * substitute their own ML-DSA key and re-sign. It becomes a real authentication
 * control only where `did` resolution is anchored outside the artifact
 * (e.g. a did:scid:vh resolved from a log the attacker cannot rewrite).
 *
 * ## Prerequisites before defaulting a deployment to `enforce`
 *
 *  1. every peer is PQ-provisioned (otherwise every pre-G7e peer is refused);
 *  2. the utility server signs its own OOBI (today it does not — see
 *     `routes/layer2-spanning/relationships.ts`), or no agent can connect to it;
 *  3. a rotation-aware OOBI re-issue flow exists, so an honest peer that rotated
 *     its ML-DSA key is not locked out.
 */
export type OobiSignaturePolicy = 'off' | 'warn' | 'enforce';

/** The environment variable that sets the policy when no explicit option is passed. */
export const OOBI_SIGNATURE_POLICY_ENV = 'TSP_OOBI_SIGNATURE_POLICY';

/** Resolve the effective policy: explicit option → environment → `warn`. */
function resolveOobiSignaturePolicy(explicit?: OobiSignaturePolicy): OobiSignaturePolicy {
  if (explicit) return explicit;
  const raw = (process.env[OOBI_SIGNATURE_POLICY_ENV] ?? '').trim().toLowerCase();
  if (raw === 'off' || raw === 'warn' || raw === 'enforce') return raw;
  if (raw) {
    logger.warn(
      `[RM] ${OOBI_SIGNATURE_POLICY_ENV}="${raw}" is not one of off|warn|enforce — using "warn"`,
    );
  }
  return 'warn';
}

export class RelationshipManager {
  private readonly transport: TspTransport;
  private readonly store: RelationshipStore;
  private readonly identity: LocalIdentity;
  private readonly didMethod: DidMethod;
  /**
   * The did:peer:4 method, used to resolve a peer's CONTACT VID whatever our own
   * identity's method is (a did:scid:vh agent still receives did:peer:4 VIDs).
   */
  private readonly peer4Method: DidMethod = new DidPeer4Method();
  private readonly oobiSignaturePolicy: OobiSignaturePolicy;
  private readonly resolvePeerDocument?: (did: string) => Promise<DidDocument | undefined>;
  private genMessageHandler?: (remoteDid: Vid, body: Uint8Array, confidential: boolean) => void;
  private readonly onBidirectional?: (remoteDid: Vid) => void;

  constructor(params: {
    transport: TspTransport;
    store: RelationshipStore;
    identity: LocalIdentity;
    /**
     * Optional DidMethod override (Step 9 — DID-method abstraction layer).
     * Defaults to DidPeer4Method (did:peer:4) when omitted. Used to verify
     * inbound RFI/RFA DID documents in a method-agnostic way.
     */
    didMethod?: DidMethod;
    /** Callback invoked after a bidirectional relationship is confirmed (for VRC minting). */
    onBidirectional?: (remoteDid: Vid) => void;
    /**
     * OOBI introduction-signature policy (H2). Defaults to
     * `process.env[OOBI_SIGNATURE_POLICY_ENV]` and then to `warn`.
     */
    oobiSignaturePolicy?: OobiSignaturePolicy;
    /**
     * Optional anchored resolver for a peer's DID document — the LAST source the
     * introduction check consults, after the DID itself and the pinned key.
     *
     * Its whole purpose is the case the other two cannot cover: a FIRST contact
     * with a `did:scid:vh` peer, whose document cannot be resolved locally
     * (`DidPeer4Method.resolve` handles only peer4; `ScidVhMethod.resolve` needs
     * that DID's rotation log) and for which nothing has been pinned yet.
     *
     * The anchor must be something the caller trusts independently of the artifact
     * being checked — for the agent that is the utility server (a pull of
     * `exchange:identity-lookup` over the already-authenticated TSP relationship);
     * for the utility server it is its own database. Returning `undefined` simply
     * leaves the introduction unverifiable, which is reported honestly.
     */
    resolvePeerDocument?: (did: string) => Promise<DidDocument | undefined>;
  }) {
    this.transport = params.transport;
    this.store = params.store;
    this.identity = params.identity;
    this.didMethod = params.didMethod ?? new DidPeer4Method();
    this.onBidirectional = params.onBidirectional;
    this.oobiSignaturePolicy = resolveOobiSignaturePolicy(params.oobiSignaturePolicy);
    this.resolvePeerDocument = params.resolvePeerDocument;
    // State the active policy once, so the mode is never ambiguous in a log.
    logger.info(
      `[RM] OOBI introduction integrity policy: ${this.oobiSignaturePolicy}` +
      (this.oobiSignaturePolicy === 'warn'
        ? ' (reported, not enforced — set ' + OOBI_SIGNATURE_POLICY_ENV + '=enforce to refuse bad introductions)'
        : ''),
    );
  }


  // ---------------------------------------------------------------------------
  // VID forms, keys and resolution (TSP 1.0 receive procedure)
  // ---------------------------------------------------------------------------

  /**
   * The short form of a `did:peer:4` long-form DID.
   *
   * The long form embeds the whole document (thousands of characters) and is what
   * a receiver needs to resolve a sender it has never met. Once a relationship
   * exists both sides hold each other's document, so messages can name the short
   * form (57 characters) and cut a typical message by ~95%. Only `did:peer:4` is
   * shortened: other methods have their own forms.
   */
  private shortDid(did: string): string {
    if (!did.startsWith('did:peer:4')) return did;
    const parts = did.split(':');
    return parts.length > 3 ? parts.slice(0, 3).join(':') : did;
  }

  /**
   * The VID to name for a peer on the wire.
   *
   * A long-form `did:peer:4` is SELF-CERTIFYING: a receiver resolves our keys
   * straight from the VID, with no prior state. Its short form carries only the
   * hash, so it is resolvable ONLY by a peer that has aliased that exact string —
   * and the utility server does not: it stores the document under the REAL
   * `did:scid:vh`, and its addressee check (`localVids()`) accepts only its real
   * DID and the long-form contact VID.
   *
   * Shortening an established relationship's VID therefore broke BOTH halves of
   * every post-handshake frame: the server could not resolve the sender
   * ("sender VID … is not a peer4 DID and its document is not stored — dropping")
   * and would not have recognised the short receiver form either. The handshake
   * itself always worked, because `sendRfi` names the long form directly — which
   * is exactly the asymmetry that made this look like a name-service failure.
   *
   * Keep the long form. The bytes it costs are the price of a receiver being able
   * to verify us without having aliased us first.
   */
  private wireVidFor(did: string, established: boolean): string {
    return established && !isLongFormPeer4(did) ? this.shortDid(did) : did;
  }

  /**
   * The contact VID this endpoint names itself by: a long-form `did:peer:4` that
   * a peer can resolve offline, which is what TSP 1.0's receiver-side resolution
   * needs on first contact. Equals the identity DID for a `did:peer:4` identity.
   */
  private get contactVid(): string {
    return this.identity.contactDid ?? this.identity.did;
  }

  /**
   * True when `vid` names this endpoint, in any form we answer to: the identity
   * DID, the self-resolving contact VID, or either one's short form.
   */
  private isOurVid(vid: Vid | null): boolean {
    if (!vid) return false;
    for (const ours of [this.identity.did, this.contactVid]) {
      if (vid === ours || vid === this.shortDid(ours)) return true;
    }
    return false;
  }

  /** This endpoint's decryption keys, with the expected KEM first. */
  private decryptionKeys(expectHybrid: boolean): TspDecryptionKeys {
    return {
      agreementKeyPair: this.identity.agreementKeyPair,
      hybridKemKeyPair: this.identity.hybridKemKeyPair,
      expectHybrid,
    };
  }

  /** Whether our stored view of a peer says it publishes a hybrid KEM key. */
  private peerExpectsHybrid(remoteDid: string): boolean {
    const record = this.store.get(this.identity.did, remoteDid);
    return !!record?.remoteHybridKemKey;
  }

  /**
   * Resolve a sender VID to its DID document, and hence to its verification key.
   *
   * The order is deliberate and each step is strictly stronger than the next:
   *
   *  1. a LONG-FORM `did:peer:4` embeds its document, and its hash commits to it,
   *     so it resolves offline and self-certifies — this is what makes a first
   *     contact work with no inline document and no network;
   *  2. a SHORT-FORM DID we already hold a document for (any established
   *     relationship, in either direction);
   *  3. the caller's anchored lookup (the agent asks its VTA; the utility server
   *     reads its own database) — the only source for a `did:scid:vh` peer.
   *
   * @returns the canonical (long-form) DID plus its document, or `undefined`
   */
  private async resolveSenderDocument(
    vid: Vid,
  ): Promise<{ did: string; document: DidDocument } | undefined> {
    if (isLongFormPeer4(vid)) {
      try {
        // Resolve with the PEER4 method, never with this endpoint's own method:
        // a did:scid:vh agent still receives did:peer:4 contact VIDs, and
        // resolving one through the scid:vh method asks for a rotation log that
        // does not exist for it.
        const document = this.peer4Method.resolve(vid);
        // The hash commits to the document: a tampered long form fails here.
        if (await this.peer4Method.verify(vid)) return { did: vid, document };
        logger.warn(`[RM:resolve] long-form DID ${shortVid(vid)} does not verify against its own hash`);
      } catch (err) {
        logger.warn(`[RM:resolve] could not resolve long-form DID ${shortVid(vid)}: ${(err as Error)?.message ?? err}`);
      }
    }

    const stored = this.store.findDidDocument(vid);
    if (stored) return stored;

    if (this.resolvePeerDocument) {
      const document = await this.resolvePeerDocument(vid);
      if (document?.id) return { did: document.id, document };
    }

    return undefined;
  }

  /**
   * Where to seal a message for a peer, from the document we resolved for it.
   *
   * `undefined` when the document publishes no encryption key: the caller must
   * then send signed-only rather than invent a key.
   */
  private sealTargetFor(document: DidDocument): TspSealTarget | undefined {
    let hybridKemKey: Uint8Array | undefined;
    let agreementKey: Uint8Array | undefined;
    try {
      hybridKemKey = extractHybridKemPublicKey(document);
    } catch {
      hybridKemKey = undefined;
    }
    try {
      agreementKey = extractX25519PublicKey(document);
    } catch {
      agreementKey = undefined;
    }
    if (!hybridKemKey && !agreementKey) return undefined;
    return { recipientKemKey: hybridKemKey, recipientAgreementKey: agreementKey };
  }

  // ---------------------------------------------------------------------------
  // Start — register the onMessage handler
  // ---------------------------------------------------------------------------

  /**
   * Register the onMessage handler on the transport.
   *
   * Dispatches by payload.type:
   *   TSP_RFI → processRfi()
   *   TSP_RFA → processRfa()
   *   TSP_GEN → processGen() (Step 6)
   *
   * Must be called before any messages can be received.
   */
  start(): void {
    this.transport.onMessage((message, fromAddr) => {
      // Fire-and-forget: errors are logged but not propagated to the transport.
      this.handleMessage(message, fromAddr).catch((err: unknown) => {
        logger.error('[RelationshipManager] handleMessage error:', err);
      });
    });
  }

  // ---------------------------------------------------------------------------
  // sendRfi — initiate a relationship
  // ---------------------------------------------------------------------------
  /**
   * Check an inbound OOBI's ML-DSA-65 introduction signature against the ML-DSA
   * key the peer publishes in its DID document.
   *
   * Returns a verdict instead of logging inline so the caller can apply the
   * configured policy (H2): `warn` reports it, `enforce` refuses the
   * introduction. See {@link OobiSignaturePolicy} for what enforcement does and
   * does not buy you.
   *
   * ## Where the key comes from
   *
   * The signature is verified against the ML-DSA key of the identity the OOBI
   * NAMES (`oobi.did`), found in this order:
   *
   *  1. **The DID itself.** A long-form `did:peer:4` embeds its document, so the
   *     key is self-contained — this is the only source that works on a true
   *     first contact.
   *  2. **The relationship record** (`remoteMlDsa65Key`) — a TOFU pin taken from
   *     the document the peer presented in a handshake or identity push we already
   *     accepted. This is what makes the check work for a `did:scid:vh` peer
   *     (including the utility server): its DID cannot be resolved locally
   *     (`DidPeer4Method.resolve` handles only peer4, and `ScidVhMethod.resolve`
   *     needs that DID's rotation log), so before this fallback existed every
   *     scvh introduction was reported `oobi_key_unresolvable` and could never be
   *     enforced.
   *
   * A first contact with an UNKNOWN `did:scid:vh` peer still cannot be checked —
   * there is genuinely nothing to verify against, and inventing a key would be
   * worse than reporting the gap.
   */
  private async checkOobiIntroductionIntegrity(oobi: OobiPayload): Promise<{
    ok: boolean;
    reason?: 'oobi_key_unresolvable' | 'oobi_no_published_key' | 'oobi_unsigned' | 'oobi_signature_invalid';
    detail: string;
  }> {
    const prefix = oobi.did.slice(0, 24);

    let publishedKey: Uint8Array | undefined;
    let keySource = 'did';
    let resolveError: string | undefined;
    let resolvedDocument: DidDocument | undefined;
    try {
      resolvedDocument = this.didMethod.resolve(oobi.did);
      publishedKey = extractMlDsa65PublicKey(resolvedDocument);
    } catch (err) {
      resolveError = (err as Error)?.message ?? String(err);
    }

    if (!publishedKey) {
      // Fall back to the key pinned when we first accepted this peer's document.
      // Looked up by IDENTITY, so a peer we know but hold no live relationship
      // with is still checkable (an introduction often precedes the relationship).
      const pinned = this.store.getRemoteMlDsa65Key(oobi.did);
      if (pinned) {
        publishedKey = pinned;
        keySource = 'pinned document (accepted on an earlier handshake or identity push)';
      }
    }

    if (!publishedKey && this.resolvePeerDocument) {
      // Last source: an ANCHORED lookup the caller trusts independently of the
      // artifact being checked (the agent asks its VTA; the server reads its own
      // database). This is what makes a first contact with a did:scid:vh peer
      // checkable at all — the two sources above cannot cover it.
      try {
        const anchored = await this.resolvePeerDocument(oobi.did);
        const anchoredKey = anchored ? extractMlDsa65PublicKey(anchored) : undefined;
        if (anchoredKey) {
          publishedKey = anchoredKey;
          keySource = 'anchored document lookup (VTA / local database)';
          resolvedDocument = anchored;
        } else if (anchored) {
          // The anchor knows the identity but its document carries no ML-DSA key:
          // a pre-PQ peer, and the honest diagnosis is "no published key".
          resolvedDocument = anchored;
        }
      } catch (err) {
        resolveError = `anchored lookup failed: ${(err as Error)?.message ?? err}`;
      }
    }

    if (!publishedKey) {
      // Two genuinely different situations, kept apart because the remedies are
      // different: a peer we could not resolve (no local document — nothing to
      // check against yet) versus a peer whose document we DID read and which
      // simply publishes no PQ key (pre-G7e).
      if (resolvedDocument) {
        return {
          ok: false,
          reason: 'oobi_no_published_key',
          detail:
            `${prefix}… publishes no ML-DSA key in its own document, and this node has no pinned ` +
            `ML-DSA key for it (it predates PQ provisioning)`,
        };
      }
      return {
        ok: false,
        reason: 'oobi_key_unresolvable',
        detail:
          `no ML-DSA-65 key is available for ${prefix}…: it cannot be resolved locally` +
          (resolveError ? ` (${resolveError})` : '') +
          ` and this node has no pinned document for it (no completed handshake or identity push yet)`,
      };
    }

    if (!oobi.mlDsa65Signature) {
      return {
        ok: false,
        reason: 'oobi_unsigned',
        detail:
          `${prefix}… is UNSIGNED although a ML-DSA-65 key is published for it ` +
          `(source: ${keySource})`,
      };
    }

    if (!verifyOobiSignature(oobi, publishedKey)) {
      return {
        ok: false,
        reason: 'oobi_signature_invalid',
        detail:
          `${prefix}… signature INVALID against the key from ${keySource} — the introduction may ` +
          `have been altered, or the peer rotated its PQ key without re-issuing the OOBI`,
      };
    }

    // A key that came from the peer's own document (peer4) proves only that the
    // artifact is internally consistent; a PINNED key is the stronger case,
    // because the document it came from was accepted on an earlier handshake.
    return {
      ok: true,
      detail: `${prefix}… ML-DSA-65 signature verified (key from ${keySource})`,
    };
  }

  /**
   * Apply the configured OOBI introduction-integrity policy.
   *
   * `off` skips everything; `warn` reports and returns; `enforce` throws a named
   * error — which is what makes this a control rather than a log line. The throw
   * is deliberate: every `sendRfi` caller must be able to distinguish "refused
   * this introduction" from "the connection silently did not happen", which is
   * the failure mode G2 and G6 spent their effort removing.
   */
  private async applyOobiSignaturePolicy(oobi: OobiPayload): Promise<void> {
    if (this.oobiSignaturePolicy === 'off') return;

    const verdict = await this.checkOobiIntroductionIntegrity(oobi);

    if (verdict.ok) {
      logger.info(`[RM:sendRfi] ✓ OOBI introduction ${verdict.detail}`);
      return;
    }

    // The INVALID case is an error in both modes: it means the artifact was
    // altered or the peer's key rotated. The others are warnings under `warn`.
    const loud = verdict.reason === 'oobi_signature_invalid';
    const line = `[RM:sendRfi] ${loud ? '✗' : '⚠'} OOBI introduction ${verdict.reason}: ${verdict.detail}`;

    if (this.oobiSignaturePolicy === 'enforce') {
      throw new Error(
        `${line} — refusing the introduction (${OOBI_SIGNATURE_POLICY_ENV}=enforce). ` +
        `Set the policy to "warn" to connect anyway.`,
      );
    }
    if (loud) logger.error(line);
    else logger.warn(line);
  }



  /**
   * Initiate a relationship with a remote peer.
   *
   * Decodes the OOBI, builds and sends a TSP_RFI, and stores the
   * outbound-pending record in the relationship table.
   *
   * @param encodedOobi  CESR-encoded OOBI string (as produced by encodeOobi)
   * @param subjectKind  Optional subject kind for the remote identity
   *                     ('human' | 'organization'). Defaults to 'human'.
   */
  async sendRfi(encodedOobi: string, subjectKind?: string): Promise<void> {
    const oobi = decodeOobi(encodedOobi);

    // Connecting to yourself is never valid. Reject BEFORE any relationship
    // row or RFI is created — otherwise the outbound-pending record is written
    // first and then the send to our own transport fails, leaving a stale
    // pending self-connection line in the UI.
    //
    // Deliberately BEFORE the integrity policy: an OOBI you generated yourself
    // is unsigned (`encodeOobi` does not sign; `signOobi` does), so under
    // `enforce` the integrity check would otherwise report a policy failure for
    // what is really a self-connect — a confusing diagnosis for a definite one.
    if (oobi.cesrVid === this.identity.cesrVid || oobi.did === this.identity.did) {
      throw new Error('Cannot connect to yourself — share this OOBI with a peer instead.');
    }

    // PQ introduction integrity (G7e, policy in H2): check the OOBI's ML-DSA-65
    // signature against the key the peer publishes in its DID document.
    await this.applyOobiSignaturePolicy(oobi);

    const remoteTransport: TransportAddress = {
      peerId: oobi.peerId,
      multiaddrs: oobi.multiaddrs,
    };

    // The CONTACT VID is what a peer resolves: a long-form did:peer:4 that
    // embeds the document, so a first contact needs no resolver and no network.
    // The identity DID may need a support system (did:scid:vh needs its rotation
    // log), which TSP 1.0 gives a receiver no way to obtain from the message.
    const remoteContactDid = oobi.contactDid ?? oobi.did;
    const remoteDid = remoteContactDid;
    const remoteMethod = methodOf(remoteDid);

    // That document is self-describing, so the invite can be sealed to the peer's
    // published encryption key with no network round trip — which is what lets a
    // first contact be confidential.
    let peerDocument: DidDocument | undefined;
    // The contact VID is a self-resolving long-form `did:peer:4` that EMBEDS its
    // document, so it resolves offline with the peer4 method regardless of this
    // endpoint's own DID method. A did:scid:vh agent must NOT route a peer4
    // contact VID through its own ScidVhMethod (which would throw and fall to the
    // utility-server lookup). Resolving it here guarantees the relationship stub
    // carries the peer's keys — without them the stub is a bare, key-less shell
    // (a `Peer #` node) that cannot encrypt chat or verify a personhood ack.
    if (isLongFormPeer4(remoteContactDid)) {
      try {
        peerDocument = this.peer4Method.resolve(remoteContactDid);
      } catch {
        peerDocument = undefined;
      }
    }
    if (!peerDocument) {
      try {
        peerDocument = this.didMethod.resolve(remoteContactDid);
      } catch {
        peerDocument = await this.resolvePeerDocument?.(remoteContactDid);
      }
    }

    const { sealed, digest } = await buildRfi({
      localWireVid: this.contactVid,
      remoteWireVid: remoteContactDid,
      seal: peerDocument ? this.sealTargetFor(peerDocument) : undefined,
      signingSecretKey: this.identity.signingKeyPair.secretKey,
    });

    // Store the outbound-pending record before sending (so we can match the RFA).
    // The initiator does NOT have the remote peer's DID document yet — only the
    // OOBI's DID and transport info. The responder's document is resolved when
    // its accept arrives.
    this.store.insertOutbound({
      localDid: this.identity.did,
      localMethod: this.didMethod.methodName,
      remoteDid,
      remoteMethod,
      // The peer's contact document is self-describing, so we can store it (and
      // its keys) immediately instead of waiting for the accept.
      didDocument: peerDocument,
      remoteTransport,
      rfiDigest: digest.bytes,
      rfiDigestCode: digest.code,
      subjectKind,
    });

    ceremonyTrace.rfiSent({ remoteDid: oobi.cesrVid, localDid: this.identity.did });
    try {
      await this.transport.send(sealed, remoteTransport);
    } catch (err) {
      // ── ROLLBACK (field fix 2026-10-29) ──────────────────────────────────
      // The row is written BEFORE the send so an RFA that arrives immediately
      // can be matched. But if the send itself fails, that row is a LIE: nothing
      // is in flight, and no RFA will ever arrive to complete it.
      //
      // Leaving it behind is not a cosmetic leak. An outbound-pending row is
      // read as "a handshake is in progress" by the reconnect path, which then
      // only WAITS for it (`TspBridge.connect` → `waitForBidirectional`), and a
      // re-send is impossible while the row exists (`insertOutbound` throws
      // `already exists`). So ONE transient dial failure used to disable the
      // handshake for the life of the process — the row is only reclaimed by
      // `pruneStaleOutbound`, which runs at the NEXT agent start.
      //
      // Field symptom (MBP2014, 2026-10-29): a single `[RM:sendRfi]` line
      // followed by five identical 30 s `TspBridge: timed out waiting for
      // bidirectional relationship` errors, on a machine whose bootstrap and
      // relay connections were demonstrably healthy. Recoverable only by
      // restarting the app and waiting out the 5-minute prune window.
      //
      // A partial send (the frame was written, then the stream close threw) is
      // safe to roll back: the peer holds a relationship and answers the fresh
      // RFI this rollback makes possible, and the new row carries the new digest
      // that the new RFA matches.
      this.store.deleteRecord(this.identity.did, remoteDid);
      throw err;
    }
  }

  // ---------------------------------------------------------------------------
  // Relationship queries
  // ---------------------------------------------------------------------------

  /**
   * Look up a relationship record by remote VID.
   * Returns undefined if no relationship exists.
   */
  getRelationship(remoteDid: Vid): RelationshipRecord | undefined {
    return this.store.get(this.identity.did, remoteDid);
  }

  /**
   * List all relationship records for the local identity.
   */
  listRelationships(): RelationshipRecord[] {
    return this.store.list(this.identity.did);
  }

  /**
   * Update the transport address for a relationship.
   * Used when a remote peer's libp2p peer ID changes (e.g., server restart
   * without a persistent seed) and the agent discovers the new peer ID via
   * bootstrap.
   */
  updateTransport(remoteDid: Vid, transport: TransportAddress): void {
    this.store.updateTransport(this.identity.did, remoteDid, transport);
  }

  /**
   * Remove the relationship record with `remoteDid`, if one exists.
   *
   * Exists for the RECONNECT path (`TspBridge.connect`). An outbound-pending row
   * that never completed has to be cleared before the handshake can be re-driven,
   * because `sendRfi` refuses to insert a duplicate — `insertOutbound` throws
   * `relationship already exists`. Without this, the only way out of a stuck
   * pending row was to restart the process and wait out `pruneStaleOutbound`'s
   * 5-minute window (field bug, MBP2014, 2026-10-29 — see `sendRfi`'s rollback).
   *
   * Deliberately unconditional: it does NOT check status, so a caller can also
   * use it to drop an ESTABLISHED row when the peer's identity is known to have
   * been replaced. Callers own that judgement.
   */
  removeRelationship(remoteDid: Vid): void {
    this.store.deleteRecord(this.identity.did, remoteDid);
  }

  /**
   * Update the remote identity's subject_kind for a relationship.
   *
   * Used to self-heal a relationship that was previously stored with the
   * wrong subject kind (e.g., a utility server stored as 'human' before the
   * subject-kind tagging was introduced).
   */
  updateRemoteSubjectKind(remoteDid: Vid, subjectKind: string): void {
    this.store.updateRemoteSubjectKind(this.identity.did, remoteDid, subjectKind);
  }

  // ---------------------------------------------------------------------------
  // Internal: message dispatch
  // ---------------------------------------------------------------------------

  private async handleMessage(
    message: Uint8Array,
    fromAddr: TransportAddress,
  ): Promise<void> {
    // TSP 1.0 receive procedure (§3.6), in order:
    //   1. parse the envelope (structure, version, canonical encoding, framing)
    //   2. resolve VID_sndr to its document/keys
    //   3. verify the signature,
    //   4. decrypt (the payload type is unknowable before this for a sealed
    //      message), checking the inner sender VID against the envelope,
    //   5. dispatch on the decrypted payload type.
    let peeked: ReturnType<typeof peekEnvelope>;
    try {
      peeked = peekEnvelope(message);
    } catch (err) {
      // Structural/version failures are reported, never silently swallowed: a
      // hidden parse failure is what made the old handshake time out with no
      // explanation anywhere.
      logger.warn(
        `[RM:handleMessage] rejecting malformed message from peerId=${fromAddr.peerId?.slice(0, 12) ?? 'none'}: ` +
        `${(err as Error)?.message ?? err}`,
      );
      return;
    }

    // Step 1/2: the pair must name us, and we must be able to resolve the sender.
    if (!this.isOurVid(peeked.vidReceiver)) {
      logger.warn(
        `[RM:handleMessage] ignoring message addressed to ${shortVid(peeked.vidReceiver)} ` +
        `(not one of this endpoint's DIDs)`,
      );
      return;
    }

    let resolved: { did: string; document: DidDocument } | undefined;
    try {
      resolved = await this.resolveSenderDocument(peeked.vidSender);
    } catch (err) {
      logger.warn(`[RM:handleMessage] sender resolution threw: ${(err as Error)?.message ?? err}`);
      return;
    }
    if (!resolved) {
      logger.warn(
        `[RM:handleMessage] cannot resolve sender ${shortVid(peeked.vidSender)} — no local document, ` +
        `no anchored lookup; dropping (a relationship cannot be formed without its keys)`,
      );
      return;
    }

    const senderPublicKey = extractEd25519PublicKey(resolved.document);

    // Steps 3–4: verify the signature, decrypt, and check the inner sender VID.
    let envelope: TspEnvelope;
    try {
      envelope = await tspOpen({
        message,
        senderPublicKey,
        decryption: this.decryptionKeys(this.peerExpectsHybrid(resolved.did)),
      });
    } catch (err) {
      if (err instanceof TspDecryptError) {
        logger.warn(
          `[RM:handleMessage] could not open a confidential message from ${shortVid(peeked.vidSender)}: ` +
          `${err.message}`,
        );
      } else {
        logger.warn(
          `[RM:handleMessage] tspOpen rejected a message from ${shortVid(peeked.vidSender)}: ` +
          `${(err as Error)?.message ?? err}`,
        );
      }
      return;
    }

    // Step 5: dispatch on the payload that was actually inside.
    const canonicalDid = resolved.did;
    logger.info(
      `[RM:handleMessage] ← type=${envelope.payload.type} from=${shortVid(envelope.vidSender)} ` +
      `confidential=${envelope.confidential} msgLen=${message.length}`,
    );

    switch (envelope.payload.type) {
      case 'TSP_PAD':
        // A padding message carries no information: discard it silently (§7.7.1).
        return;

      case 'TSP_RFI':
        ceremonyTrace.rfiReceived({ vidSender: envelope.vidSender, fromPeerId: fromAddr.peerId });
        await this.processRfi(envelope, resolved, fromAddr, canonicalDid);
        return;

      case 'TSP_RFA':
        ceremonyTrace.rfaReceived({ vidSender: envelope.vidSender, digestMatch: true });
        await this.processRfa(envelope, resolved, fromAddr, canonicalDid);
        return;

      case 'TSP_RFD':
        await this.processRfd(envelope, resolved, fromAddr, canonicalDid);
        return;

      case 'TSP_GEN':
      case 'TSP_CTL':
        await this.processGen(envelope, fromAddr, canonicalDid);
        return;

      default:
        logger.warn('[RM:handleMessage] unhandled payload type after open');
        return;
    }
  }


  // ---------------------------------------------------------------------------
  // Internal: processRfi
  // ---------------------------------------------------------------------------

  private async processRfi(
    envelope: TspEnvelope,
    resolved: { did: string; document: DidDocument },
    fromAddr: TransportAddress,
    canonicalDid: string,
  ): Promise<void> {
    const vidSender = envelope.vidSender;
    const payload = envelope.payload as TspRfiPayload;

    // Verify the self-addressing digest (spec 7.2.1) before acting on the invite.
    // The digest covers the RECEIVER VID as it appears on the wire, and the VID
    // the payload itself carried — which is the real sender for a confidential
    // invite and NULL for a signed-only one.
    const rfiCheck = verifyRfiDigest({
      vidSender,
      localDid: envelope.vidReceiver!, // proven to name us before this point
      payloadVidSender: envelope.payloadVidSender,
      nonce: payload.nonce,
      digest: payload.digest,
    });
    if (!rfiCheck.ok || !payload.digest) {
      const reason = rfiCheck.ok ? 'missing digest' : `${rfiCheck.reason} (${rfiCheck.detail})`;
      logger.error(
        `[RM:processRfi] REJECT ${reason} from=${shortVid(vidSender)} → declining with XRFD`,
      );
      ceremonyTrace.error('processRfi', rfiCheck.ok ? 'rfi_digest_mismatch' : rfiCheck.reason);
      await this.declineInvite(vidSender, payload.digest, fromAddr);
      return;
    }

    // Upsert the inbound record. Keyed by the CANONICAL (long-form) DID so a peer
    // that named itself by its short form still lands on the same row.
    const result = this.store.upsertInbound({
      localDid: this.identity.did,
      localMethod: this.didMethod.methodName,
      remoteDid: canonicalDid,
      remoteMethod: methodOf(canonicalDid),
      didDocument: resolved.document,
      remoteTransport: fromAddr,
      rfiDigest: payload.digest.bytes,
      rfiDigestCode: payload.digest.code,
    });

    // Self-heal the remote's endpoint: the RFI's live fromAddr.peerId is the
    // sender's CURRENT node key.
    if (fromAddr?.peerId) {
      this.store.recordEndpointForRemote(this.identity.did, canonicalDid, fromAddr.peerId);
    }

    ceremonyTrace.relationshipUpdated({
      localDid: this.identity.did,
      remoteDid: vidSender,
      direction: result === 'rejected-lower-digest' ? 'outbound' : 'inbound',
      status: result === 'rejected-lower-digest' ? 'pending' : 'established',
    });

    if (result === 'rejected-lower-digest') {
      // Our own invite's digest is lower, so ours wins (§7.2.3): stay quiet and
      // wait for their accept instead of answering theirs.
      logger.info(
        `[RM:processRfi] crossing invites with ${shortVid(vidSender)}: our digest is lower, waiting for their RFA`,
      );
      return;
    }

    // Answer with an accept, sealed to the peer's published encryption key.
    const { sealed, replyDigest } = await buildRfa({
      localWireVid: this.contactVid,
      remoteWireVid: vidSender,
      rfiDigest: payload.digest,
      seal: this.sealTargetFor(resolved.document),
      signingSecretKey: this.identity.signingKeyPair.secretKey,
    });

    await this.transport.send(sealed, fromAddr);

    this.store.setRfaReplyDigest(this.identity.did, canonicalDid, replyDigest.bytes);
    this.store.confirmBidirectional({
      localDid: this.identity.did,
      remoteDid: canonicalDid,
      remoteTransport: fromAddr,
      rfaReplyDigest: replyDigest.bytes,
    });

    ceremonyTrace.bidirectional({ remoteDid: vidSender });
    this.onBidirectional?.(canonicalDid);
  }


  // ---------------------------------------------------------------------------
  // sendMessage — send a TSP_GEN application message (Step 6)
  // ---------------------------------------------------------------------------

  /**
   * Send a signed non-confidential application message (TSP_GEN) to an established peer.
   *
   * The relationship must be bidirectional before sending. The message is signed
   * with the local identity's Ed25519 key and sent via the transport to the
   * remote peer's stored transport address.
   *
   * @param remoteDid  CESR-encoded Ed25519 public key of the remote peer
   * @param body       Application-level message body (arbitrary bytes)
   * @throws Error if no bidirectional relationship exists for remoteDid
   * @throws Error if the relationship record has no stored remoteTransport
   */
  /**
   * Send a CONFIDENTIAL application message to an established peer.
   *
   * The whole payload — type code, the sender's VID, padding and body — is sealed
   * to the peer's published encryption key and then signed, which is what TSP 1.0
   * means by a confidential message. Use this for anything that carries content:
   * credentials, coordinator operations, chat.
   *
   * @param remoteDid  the peer's DID
   * @param body       application-level message body (arbitrary bytes)
   * @throws Error if no bidirectional relationship exists, or the peer publishes
   *         no encryption key (in which case signed-only is the only option)
   */
   async sendConfidentialMessage(
     remoteDid: Vid,
     body: Uint8Array,
     _onStatus?: (message: string) => void,
   ): Promise<void> {
     const didShort = shortVid(remoteDid);

     const record = this.store.get(this.identity.did, remoteDid);
     if (!record || record.direction !== 'bidirectional') {
       logger.warn(`[RM:sendConfidential] FAIL: no bidirectional relationship with ${didShort}`);
       throw new Error(
         `RelationshipManager.sendConfidentialMessage: no bidirectional relationship with ${didShort}`,
       );
     }

     // The KEM follows the RECIPIENT's published key type: hybrid when it
     // publishes `#key-kem`, DHKEM(X25519) otherwise.
     const seal = record.remoteHybridKemKey
       ? { recipientKemKey: record.remoteHybridKemKey }
       : record.remoteX25519Key
         ? { recipientAgreementKey: record.remoteX25519Key }
         : undefined;
     if (!seal) {
       logger.warn(`[RM:sendConfidential] FAIL: peer ${didShort} publishes no encryption key`);
       throw new Error(
         `RelationshipManager.sendConfidentialMessage: ${didShort} publishes no encryption key — ` +
         `send signed-only instead`,
       );
     }

     const sealed = await tspSeal({
       vidSender: this.wireVidFor(this.contactVid, true),
       vidReceiver: this.wireVidFor(record.remoteDid, true),
       payload: { type: 'TSP_GEN', body },
       signingSecretKey: this.identity.signingKeyPair.secretKey,
       seal,
     });

     logger.info(
       `[RM:sendConfidential] → ${didShort} sealed with the ` +
       `${record.remoteHybridKemKey ? 'MLKEM768-X25519 hybrid' : 'DHKEM(X25519) classical'} KEM`,
     );

     await this.sendDirect(record, sealed);
   }

    async sendMessage(
      remoteDid: Vid,
      body: Uint8Array,
      onStatus?: (message: string) => void,
    ): Promise<void> {
      const didShort = shortVid(remoteDid);

      const record = this.store.get(this.identity.did, remoteDid);
      if (!record || record.direction !== 'bidirectional') {
        const err = `RelationshipManager.sendMessage: no bidirectional relationship with ${didShort}`;
        logger.warn(`[RM:sendMessage] FAIL: ${err}`);
        throw new Error(err);
      }

      // Signed-only: the payload travels in the clear under the same -Z## framing
      // a confidential payload has once decrypted. Its sender field is the NULL
      // VID, which a TSP 1.0 receiver accepts for a non-confidential payload.
      const sealed = await tspSeal({
        vidSender: this.wireVidFor(this.contactVid, true),
        vidReceiver: this.wireVidFor(record.remoteDid, true),
        payload: { type: 'TSP_GEN', body },
        signingSecretKey: this.identity.signingKeyPair.secretKey,
      });
      logger.info(
        `[RM:sendMessage] signing pubKey=${Buffer.from(this.identity.signingKeyPair.publicKey).toString('hex')} ` +
        `localDid=${shortVid(this.identity.did)} → ${didShort}`,
      );

      onStatus?.(`Sending to ${didShort}... (${body.length} bytes)`);
      try {
        await this.sendDirect(record, sealed);
        onStatus?.(`Sent to ${didShort}...`);
      } catch (sendErr: unknown) {

        // Refresh the record and the transport after the failure
        const freshRecord = this.store.get(this.identity.did, remoteDid);
        if (!freshRecord || freshRecord.direction !== 'bidirectional') {
          throw new Error(`RelationshipManager.sendMessage: relationship lost during retry for ${didShort}...`);
        }

        // Re-resolve live addresses from libp2p and re-dial.
        // This covers the NAT relay case where the circuit reservation lapsed.
        const stored = freshRecord.remoteTransport;
        if (stored) {
          const liveAddrs = this.transport.getPeerMultiaddrs?.(stored.peerId);
          if (liveAddrs && liveAddrs.length > 0) {
            const storedAddrs = stored.multiaddrs ?? [];
            if (JSON.stringify(liveAddrs.sort()) !== JSON.stringify(storedAddrs.sort())) {
              freshRecord.remoteTransport = { peerId: stored.peerId, multiaddrs: liveAddrs };
              this.store.updateTransport(this.identity.did, remoteDid, freshRecord.remoteTransport);
            }
          }
        }

        onStatus?.(`Retrying send to ${didShort}...`);
        await this.sendDirect(freshRecord, sealed);
        onStatus?.(`Sent to ${didShort}...`);
      }
    }

   // ---------------------------------------------------------------------------
   // invalidateConnection — drop a cached connection the transport can no longer trust
   // ---------------------------------------------------------------------------

   /**
    * Close the transport's cached connection(s) to `remoteDid`'s peer so the next
    * send re-dials instead of reusing a possibly-dead one.
    *
    * Called when a REQUEST to this peer timed out with no response. Unlike a
    * write failure, a half-open / black-holed connection accepts the write
    * silently — `dialProtocol` + `write` + `close` all succeed and the peer never
    * sees the frame — so without this the same wedged connection is reused for
    * every subsequent request and one silent loss becomes an indefinite stream of
    * 30s `TSP request … timed out` failures against that peer.
    *
    * Best-effort: no relationship, no stored peerId, or a transport without the
    * capability is a no-op.
    */
   async invalidateConnection(remoteDid: Vid): Promise<void> {
     const record = this.getRelationship(remoteDid);
     const peerId = record?.remoteTransport?.peerId;
     if (!peerId) return;
     try {
       await this.transport.invalidatePeer?.(peerId, 'request timed out — reuse of a silent connection avoided');
     } catch {
       // best-effort: the caller is already failing or retrying
     }
   }

   // ---------------------------------------------------------------------------
   // Internal: direct send (no automatic reconnection)
   // ---------------------------------------------------------------------------

   /**
    * Send a sealed message to a peer's stored transport address.
    *
    * Reconnection is handled at the Agent layer via ConnectivityModule,
    * which uses bootstrap-discovered addresses and circuit relay.
    * The RelationshipManager does NOT perform automatic reconnection here,
    * keeping the transport interface clean (no concrete-type casts).
    */
   private async sendDirect(
     record: RelationshipRecord,
     sealed: Uint8Array,
   ): Promise<void> {
     const stored = record.remoteTransport;
     const didShort = (record.remoteDid ?? stored?.peerId ?? 'unknown').slice(0, 12);
     if (!stored) {
       throw new Error(
         `RelationshipManager: no remoteTransport stored for ${didShort}...`,
       );
     }

     // Refresh transport addresses from libp2p's live connection state.
     // The stored multiaddrs from the RFI/RFA handshake may be stale.
     let transportAddr = stored;
     const liveAddrs = this.transport.getPeerMultiaddrs?.(stored.peerId);
     if (liveAddrs && liveAddrs.length > 0) {
       const storedAddrs = stored.multiaddrs ?? [];
       const addrsChanged = JSON.stringify(liveAddrs.sort()) !== JSON.stringify(storedAddrs.sort());
       if (addrsChanged) {
         transportAddr = { peerId: stored.peerId, multiaddrs: liveAddrs };
         // Persist the refreshed address so future sends don't need the refresh
         this.store.updateTransport(this.identity.did, record.remoteDid ?? stored.peerId, transportAddr);
       }
     }

     const addrs = transportAddr.multiaddrs?.join(', ') ?? 'none';
     const isConn = this.transport.isConnected?.(stored.peerId) ?? true; // default true if method absent
     logger.info(`[RM:sendDirect] → ${didShort}... peerId=${(stored.peerId ?? 'none').slice(0,12)}... addrs=[${addrs}] isConnected=${isConn} sealedBytes=${sealed.length}`);

     await this.transport.send(sealed, transportAddr);
   }


  // ---------------------------------------------------------------------------
  // onGenMessage — register a handler for incoming TSP_GEN messages (Step 6)
  // ---------------------------------------------------------------------------

  /**
   * Register a handler for incoming TSP_GEN application messages.
   *
   * The handler is only invoked for messages from peers with an established
   * bidirectional relationship whose signature verifies against the stored
   * remoteEd25519Key. Messages from unknown or non-bidirectional peers are
   * silently discarded.
   *
   * Replaces any previously registered handler.
   *
   * @param handler  Called with (remoteDid, body) for each verified TSP_GEN message
   */
  onGenMessage(handler: (remoteDid: Vid, body: Uint8Array, confidential: boolean) => void): void {
    this.genMessageHandler = handler;
  }

  // ---------------------------------------------------------------------------
  // Internal: processGen (Step 6)
  // ---------------------------------------------------------------------------

  /**
   * Process an incoming TSP_GEN message.
   *
   * Looks up the sender's relationship record, verifies the signature using
   * the stored remoteEd25519Key, and invokes the registered genMessageHandler.
   *
   * @param message      Raw CESR-encoded TSP message bytes
   * @param vidSender    CESR-encoded sender VID (from peekPayloadType)
   */
  private async processGen(
    envelope: TspEnvelope,
    fromAddr?: TransportAddress,
    canonicalDid?: string,
  ): Promise<void> {
    const vidSender = envelope.vidSender;
    const remoteDid = canonicalDid ?? vidSender;

    // Step 1 of the receiver procedure: the (sender, receiver) pair must match a
    // relationship. `vidReceiver` was already proven to name this endpoint before
    // verification, so the remaining check is that we hold a relationship.
    const record = this.store.get(this.identity.did, remoteDid);
    if (!record || record.direction !== 'bidirectional') {
      logger.warn(
        `[RelationshipManager] processGen: no bidirectional relationship for ${shortVid(vidSender)}`,
      );
      return;
    }

    // Update the stored transport address if the sender's fromAddr has changed.
    if (fromAddr && fromAddr.peerId && fromAddr.peerId === record.remoteTransport?.peerId) {
      const storedAddrs = record.remoteTransport?.multiaddrs ?? [];
      const newAddrs = fromAddr.multiaddrs ?? [];
      const addrsChanged = newAddrs.length > 0 &&
        JSON.stringify(newAddrs.sort()) !== JSON.stringify(storedAddrs.sort());
      if (addrsChanged) {
        this.store.updateTransport(this.identity.did, record.remoteDid, fromAddr);
      }
    }

    if (fromAddr?.peerId && fromAddr.peerId !== record.remoteTransport?.peerId) {
      this.store.recordEndpointForRemote(this.identity.did, record.remoteDid, fromAddr.peerId);
    }

    if (envelope.payload.type === 'TSP_GEN') {
      // Report the CANONICAL (long-form) DID, not whatever form the peer chose to
      // name itself by on the wire: every record lookup above this layer is keyed
      // by the canonical DID, so the short form must not leak upwards.
      this.genMessageHandler?.(remoteDid, envelope.payload.body, envelope.confidential);
      return;
    }

    if (envelope.payload.type === 'TSP_CTL') {
      logger.info(
        `[RM:processGen] TSP_CTL from ${shortVid(vidSender)} (${envelope.payload.body.length} bytes) — no control handler registered, ignoring`,
      );
      return;
    }

    logger.warn('[RelationshipManager] processGen: unexpected payload type after open');
  }


  // ---------------------------------------------------------------------------
  // Internal: processRfa
  // ---------------------------------------------------------------------------
  private async processRfa(
    envelope: TspEnvelope,
    resolved: { did: string; document: DidDocument },
    fromAddr: TransportAddress,
    canonicalDid: string,
  ): Promise<void> {
    const vidSender = envelope.vidSender;
    const payload = envelope.payload as TspRfaPayload;

    // Look up the outbound-pending record to verify the digest matches.
    const existing = this.store.get(this.identity.did, canonicalDid);
    if (!existing) {
      ceremonyTrace.error('processRfa', `no relationship record for ${shortVid(canonicalDid)}`);
      return;
    }
    if (!existing.rfiDigest) {
      logger.warn('[RelationshipManager] received RFA but no RFI digest on record, ignoring');
      return;
    }

    // Verify BOTH digests: the echoed request digest must be the RFI we sent, and
    // the Reply_Digest must be the self-addressing digest of this accept.
    const rfaCheck = verifyRfaDigests({
      vidSender,
      localDid: envelope.vidReceiver!,
      payloadVidSender: envelope.payloadVidSender,
      digest: payload.digest,
      replyDigest: payload.replyDigest,
      expectedRfiDigest: { code: existing.rfiDigestCode, bytes: existing.rfiDigest },
    });
    if (!rfaCheck.ok) {
      logger.error(
        `[RM:processRfa] REJECT ${rfaCheck.reason} (${rfaCheck.detail}) ` +
        `from=${shortVid(vidSender)} — accept ignored, relationship NOT established`,
      );
      ceremonyTrace.error('processRfa', rfaCheck.reason);
      return;
    }

    // Store the responder's DID document (resolved above). This populates the
    // keys table with its Ed25519/X25519 keys so future signature verification
    // works without resolving again.
    this.store.storeRemoteDidDocument(this.identity.did, canonicalDid, resolved.document);

    // Self-heal the responder's endpoint from the live fromAddr.
    if (fromAddr?.peerId) {
      this.store.recordEndpointForRemote(this.identity.did, canonicalDid, fromAddr.peerId);
    }

    this.store.confirmBidirectional({
      localDid: this.identity.did,
      remoteDid: canonicalDid,
      remoteTransport: fromAddr,
      rfaReplyDigest: payload.replyDigest!.bytes,
    });

    ceremonyTrace.bidirectional({ remoteDid: vidSender });
    this.onBidirectional?.(canonicalDid);
  }


  // ---------------------------------------------------------------------------
  // Internal: decline an invite / handle a declined invite (TSP XRFD)
  // ---------------------------------------------------------------------------

  /**
   * Decline an invite we could not accept.
   *
   * `XRFD` carries the digest of the message being declined (spec), which lets
   * the initiator correlate the decline with the exact RFI it sent — the reason
   * itself stays in this node's log. Best-effort: a failed send must never throw
   * into the inbound-message handler.
   */
  private async declineInvite(
    remoteDid: Vid,
    declinedDigest: TspDigest | undefined,
    toAddr: TransportAddress,
    seal?: TspSealTarget,
  ): Promise<void> {
    if (!declinedDigest) return;
    await this.sendRfd(remoteDid, declinedDigest, toAddr, seal, 'decline');
  }

  /** Send one `XRFD`: a decline of an invite, or the echo of a cancellation. */
  private async sendRfd(
    remoteDid: Vid,
    digest: TspDigest,
    toAddr: TransportAddress,
    seal: TspSealTarget | undefined,
    why: 'decline' | 'cancel-echo',
  ): Promise<void> {
    try {
      const sealed = await tspSeal({
        vidSender: this.contactVid,
        vidReceiver: remoteDid,
        payload: { type: 'TSP_RFD', digest },
        signingSecretKey: this.identity.signingKeyPair.secretKey,
        seal,
      });
      await this.transport.send(sealed, toAddr);
      logger.info(
        `[RM:sendRfd] → XRFD (${why}) sent to ${shortVid(remoteDid)} ` +
        `(digest=${Buffer.from(digest.bytes.subarray(0, 8)).toString('hex')})`,
      );
    } catch (err) {
      logger.warn(`[RM:sendRfd] failed to send XRFD: ${(err as Error)?.message ?? err}`);
    }
  }

  /**
   * Handle an inbound `XRFD` (§7.6).
   *
   * The signature has already been verified and the payload decrypted by the
   * caller, so the only remaining question is WHAT it cancels:
   *
   *  - a Digest equal to our Reply_Digest, on an established relationship ⇒ the
   *    peer is cancelling: echo once, then drop the row;
   *  - a Digest equal to our RFI Digest ⇒ either our invite was declined (still
   *    pending) or the peer is cancelling: reject / drop accordingly;
   *  - anything else ⇒ ignore. Acting on an unmatched digest would let any peer
   *    that can sign a message cancel an arbitrary relationship.
   */
  private async processRfd(
    envelope: TspEnvelope,
    resolved: { did: string; document: DidDocument },
    fromAddr: TransportAddress,
    canonicalDid: string,
  ): Promise<void> {
    const vidSender = envelope.vidSender;
    const payload = envelope.payload as { digest: TspDigest };
    const record = this.store.get(this.identity.did, canonicalDid);

    if (!record) {
      logger.info(
        `[RM:processRfd] ignoring XRFD from ${shortVid(vidSender)}: no relationship on record ` +
        `(this is the expected echo after our own cancellation)`,
      );
      return;
    }

    const outcome = classifyRfd({
      digest: payload.digest,
      rfiDigest: record.rfiDigest
        ? { code: record.rfiDigestCode, bytes: record.rfiDigest }
        : undefined,
      replyDigest: record.rfaReplyDigest
        ? { code: 'I', bytes: record.rfaReplyDigest }
        : undefined,
    });

    const digestHex = Buffer.from(payload.digest.bytes.subarray(0, 8)).toString('hex');

    if (outcome === 'none') {
      logger.error(
        `[RM:processRfd] ignoring XRFD from ${shortVid(vidSender)}: digest ${digestHex} matches ` +
        `neither the Digest nor the Reply_Digest of the relationship`,
      );
      return;
    }

    if (outcome === 'decline' && record.direction === 'outbound') {
      const rejected = this.store.markRejected(this.identity.did, canonicalDid);
      logger.error(
        `[RM:processRfd] peer DECLINED our invite from=${shortVid(vidSender)} digest=${digestHex} ` +
        `statusRejected=${rejected} — the reason is in the PEER's log ([RM:processRfi] REJECT …)`,
      );
      ceremonyTrace.error('processRfd', 'invite declined by peer');
      return;
    }

    // A cancellation of an established (or pending-inbound) relationship.
    if (record.direction === 'bidirectional') {
      // Reply FIRST (while we still hold the row), then remove it. The peer
      // removed its own row when it sent the cancellation, so our echo finds no
      // record there and cannot ping-pong.
      await this.sendRfd(
        vidSender,
        payload.digest,
        fromAddr,
        this.sealTargetFor(resolved.document),
        'cancel-echo',
      );
    }

    this.store.deleteRecord(this.identity.did, canonicalDid);
    logger.error(
      `[RM:processRfd] relationship with ${shortVid(vidSender)} CANCELLED by the peer (digest=${digestHex})`,
    );
    ceremonyTrace.error('processRfd', 'relationship cancelled by peer');
  }
}

// ---------------------------------------------------------------------------
// Internal helpers: build RFI / RFA
// ---------------------------------------------------------------------------

/**
 * Build and sign a TSP_RFI message.
 *
 * The invite is sealed whenever the peer's published document carries an
 * encryption key — including on first contact, because the OOBI's DID is the
 * peer's long form and embeds that key.
 *
 * @returns sealed = the CESR-encoded TSP message bytes;
 *          digest = the invite's self-addressing digest (stored for RFA matching)
 */
async function buildRfi(params: {
  localWireVid: Vid;
  remoteWireVid: Vid;
  seal: TspSealTarget | undefined;
  signingSecretKey: Uint8Array;
}): Promise<{ sealed: Uint8Array; digest: TspDigest }> {
  const { localWireVid, remoteWireVid, seal, signingSecretKey } = params;

  // 16-byte (128-bit) random nonce.
  const nonce = crypto.getRandomValues(new Uint8Array(16));

  // The digest covers the payload's own sender field, which is the real sender
  // for a confidential invite and the NULL VID otherwise (§7.2.1).
  const digest = computeSaidDigest({
    kind: 'RFI',
    vidSender: localWireVid,
    vidReceiver: remoteWireVid,
    payloadVidSender: seal ? localWireVid : null,
    nonce,
  });

  const sealed = await tspSeal({
    vidSender: localWireVid,
    vidReceiver: remoteWireVid,
    payload: { type: 'TSP_RFI', nonce, digest },
    signingSecretKey,
    seal,
  });

  return { sealed, digest };
}

/**
 * Build and sign a TSP_RFA message.
 *
 * @returns sealed = the CESR-encoded TSP message bytes;
 *          replyDigest = this accept's own self-addressing digest
 */
async function buildRfa(params: {
  localWireVid: Vid;
  remoteWireVid: Vid;
  rfiDigest: TspDigest;
  seal: TspSealTarget | undefined;
  signingSecretKey: Uint8Array;
}): Promise<{ sealed: Uint8Array; replyDigest: TspDigest }> {
  const { localWireVid, remoteWireVid, rfiDigest, seal, signingSecretKey } = params;

  const replyDigest = computeSaidDigest({
    kind: 'RFA',
    vidSender: localWireVid,
    vidReceiver: remoteWireVid,
    payloadVidSender: seal ? localWireVid : null,
    requestDigest: rfiDigest,
  });

  const sealed = await tspSeal({
    vidSender: localWireVid,
    vidReceiver: remoteWireVid,
    payload: { type: 'TSP_RFA', digest: rfiDigest, replyDigest },
    signingSecretKey,
    seal,
  });

  return { sealed, replyDigest };
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/** The DID method a DID string belongs to, as this codebase names them. */
function methodOf(did: string): string {
  return did.startsWith('did:scid:vh:') ? 'did:scid:vh' : 'did:peer:4';
}

/** Short, log-safe rendering of a VID. */
function shortVid(vid: Vid | null | undefined): string {
  if (!vid) return 'none';
  return vid.length > 32 ? `${vid.slice(0, 32)}…` : vid;
}

