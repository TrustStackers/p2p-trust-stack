# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- **TSP 1.0 (wire `YTSP-BAA`).** The stack now speaks Trust Spanning Protocol
  Release 1.0 and no longer emits or accepts the Rev 3 draft (`YTSP-AAC`) wire
  form. There is no dual-mode path: a peer on the old draft cannot form a
  relationship with this build, and that is deliberate (the stack is
  pre-production). The cores of the change:
  - **Version**: `YTSP-BAA` is emitted, and a message whose MAJOR is not 1 is
    refused (`TspVersionUnsupportedError`) instead of being read and ignored.
  - **Confidential payloads** are the WHOLE `-Z##` payload — type code, the
    sender VID, padding and body — sealed in the CESR binary domain, with
    `aad = CONCAT(TSP_Version, VID_sndr, VID_rcvr)` (the binary envelope prefix)
    and `info = "YTSP-"`. The receiver decrypts and then checks that the inner
    sender VID equals the envelope's (ESSR).
  - **Payload types** follow the 1.0 layouts and carry the real `VID_sndr` when
    sealed: `XSCS`, `XCTL`, `XRFI` (Digest, Nonce, Reply_Path, Referral,
    Padding), `XRFA` (Digest, Reply_Digest, Padding), `XRFD` (Digest, Padding —
    no nonce) and `XPAD` (discarded on receipt). `XHOP` (nested/routed) is
    refused with a named `UnsupportedTspFeatureError`.
  - **Signature**: Ed25519 is emitted as the indexed `B#` form
    (`Ed25519_Crt_Sig`); ML-DSA-65 stays `1AAQ`.
  - **Receiver MUSTs**: non-canonical CESR (non-zero lead bytes or pad bits) and
    octets after the signature attachment group are rejected; an `-A##` group
    must hold exactly one Bytes primitive with a matching count.
  - **Digests** are hash-agile (`I` SHA2-256, `F` Blake2b-256) and are verified
    with the hash the digest's own code names; the accept echoes the invite's
    digest verbatim, so the code is persisted per relationship
    (`relationships.rfi_digest_code`, migration `0021`).
  - **Relationship forming** is confidential, carries no inline DID document,
    and resolves `VID_sndr` instead: a long-form `did:peer:4` self-resolves
    offline, a short form is looked up among documents already held, and
    anything else goes through the caller's anchored resolver (VTA / server DB).
  - **Crossing invites** are broken by comparing the raw digest bytes as
    unsigned strings (lower wins, a proper prefix counts as lower), so the loser
    becomes the responder instead of both sides waiting forever.
  - **`XRFD`** is acted on only when its Digest matches the relationship's
    Digest or Reply_Digest, is verified, and a matched cancel removes the
    relationship (echoing one `XRFD` first, so the peer learns it was received).
  - **Receiver VID** is checked on every inbound message: a message addressed to
    anything but one of this endpoint's DIDs is dropped.

### Added

- `@p2p-trust-stack/core/tsp/wire` — the TSP 1.0 codec (`tspSeal`, `tspOpen`,
  `peekEnvelope`, `computeSaidDigest`, `decodePayload`, the CESR guards). It
  replaces `@p2p-trust-stack/core/tsp/v3`.
- `@p2p-trust-stack/core/crypto/cesr-vid` — the `CesrVid` brand, moved out of the
  TSP directory (it describes a CESR key encoding, not a TSP field).
- Golden-vector tests against the published TSP 1.0 Appendix A vectors
  (`test/tsp/vectors/tsp-1.0.json`, extracted from the specification by
  `scripts/extract-tsp-vectors.mjs`). Every direct-mode vector is regenerated
  **byte for byte** — including the HPKE ciphertexts, whose `ikmE` the vectors
  publish for exactly that purpose.

### Changed (behaviour)

- `messaging.send()` is confidential by DEFAULT; pass `{ confidential: false }`
  for a signed-only message.
- Coordinator traffic (`tx:`, `exchange:`), credential delivery, governance,
  ceremony and identity-push messages are all sent sealed.
- Once a relationship exists both sides name each other by their SHORT
  `did:peer:4`; the long form (which embeds the document) is used only for first
  contact. A 1 KB application message therefore stays around 1.3 KB instead of
  ~21 KB.
- `tspSeal`/`tspOpen` are now `async` (HPKE is), and `tspSeal` takes a `seal`
  target instead of a pre-encrypted `TSP_GEN_CONFIDENTIAL` payload. Core
  embedders calling the codec directly will need to update; the public
  `TrustStack` surface (`messaging.send`, `relationships.connect`, the event
  bus) is unchanged.
- `RelationshipManager.sendMessage` remains the explicit signed-only path;
  `sendConfidentialMessage` is the sealed one.

### Removed

- The Rev 3 draft wire format, the inline DID document in RFI/RFA, the
  `TSP_GEN_CONFIDENTIAL` payload type, `encodeAad`, `verifySenderDocumentBinding`
  and `openConfidentialBody`.

## Peer-to-peer VID resolution: the contact VID (decided)

TSP 1.0 requires a receiver to RESOLVE `VID_sndr`, and it has no field in which a
sender may hand over its own document — that field was a local extension and is
gone. Resolution therefore depends on the VID type:

- a long-form `did:peer:4` embeds its document and resolves offline, so any peer
  using one is reachable on first contact;
- a `did:scid:vh` VID needs that DID's rotation log, or an anchored lookup.

Rather than require a resolver for a first contact, **every identity now derives
a self-resolving CONTACT VID** (`relationship/contact-did.ts`): a long-form
`did:peer:4` built from the identity's OWN signing/agreement keys, advertised in
the OOBI (5th item) and used as `VID_sndr` / `VID_rcvr` in the envelope. A peer
resolves it with no network and no support system, and the message signature
proves control of it.

Consequences worth knowing:

- a relationship is keyed by the peer's CONTACT VID; the witnessed identity DID
  is exchanged separately (identity push) and still drives credentials, names and
  governance;
- for an identity that already is a long-form `did:peer:4`, the contact VID is the
  identity DID and nothing changes on the wire;
- an OOBI is now 5 items (vid, peerId, multiaddrs, did, contactDid), or 6 with
  the ML-DSA-65 introduction signature. The 4-item form is gone — pre-production,
  same rule as the TSP version.



## [0.2.0] - 2026-10-30

### Added
- Leveled, dependency-free logger (`@p2p-trust-stack/core/util/logger`) — every log
  line the stack emits now routes through one gate, controlled by the `P2PTS_LOG_LEVEL`
  environment variable (`silent` | `error` | `warn` | `info` | `debug`) or programmatically
  with `setLogLevel()` / `setLogSink()`. The default is `warn`, so the packages are quiet
  unless a host asks for more.
- Logging from a config file (`@p2p-trust-stack/core/config/logging-env`) — an app can
  keep its verbosity in a `.env` (`P2PTS_LOG_LEVEL`, `CEREMONY_TRACE`) instead of an
  environment variable, because `P2PTS_LOG_LEVEL=info node …` is POSIX-shell syntax that
  cannot live in a `package.json` script on Windows and does not exist where a native host
  launches Node (Capacitor). Resolution order is `setLogLevel()` > config file >
  `P2PTS_LOG_LEVEL` > `warn`, and a missing or malformed file is never fatal.
  Entry points: `applyLoggingEnv()` / `getEffectiveLogging()`.
- `setCeremonyTrace()` / `isCeremonyTraceEnabled()` (`core/relationship/ceremony-trace`) —
  the `[CEREMONY]` OOBI→RFI→RFA trace is now switchable programmatically and from a config
  file, not only via the `CEREMONY_TRACE` environment variable.
- `createLoggingConfigApi()` (`@p2p-trust-stack/app-api`) — the `logging-config` domain, so
  every front end reads and applies the same `.env` logging block identically.
- Bootstrap/relay configuration domain (`@p2p-trust-stack/app-api`
  `domains/bootstrap-config`) — typed access to the bootstrap/relay `.env` for front ends,
  including the selectable-VTN role-split `.env`.
- Ordered dial-candidate ladder (`@p2p-trust-stack/core/transport/dial-candidates`) and a
  hardened relay-health check (`core/transport/relay-health`), so connections survive
  relay-only and NAT'd paths.

### Changed
- `explainFailure()` now distinguishes a `connection` failure (a join or connect — nothing
  was kept locally, and a retry may be running) from a `mutation` (accepted locally and
  queued for the server), so it no longer tells a user their "change has been kept locally"
  after a failed connection.

### Fixed
- Agents on separate routers behind NAT that share a `192.168.1.x` subnet are no longer
  treated as if they were on the same LAN.
- Transport: `bootstrap-client` and `libp2p-transport` no longer stall or crash on slow or
  interrupted server responses.

## [0.1.0] - TBD

### Added
- `@p2p-trust-stack/core` — initial public release of the protocol stack
  (`crypto`, `did`, `keystore`, `tsp`, `transport`, `relationship`, `vtc`, `tx`,
  plus the shared `db`, `services`, `platform`, `exchange` and `tsp-handlers`
  modules).
- `@p2p-trust-stack/app-api` — initial public release of the agent application
  API (`createAgentStack`, the `TrustStack` domains, the closed event
  catalogue, the `Host` seam, the durable stores and the DTOs).
- Initial public monorepo scaffold: two published packages
  (`@p2p-trust-stack/core` and `@p2p-trust-stack/app-api`), dual-license
  (GPL-3.0 + commercial), `exports` maps, build config, and governance docs.

[Unreleased]: https://github.com/TrustStackers/p2p-trust-stack/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/TrustStackers/p2p-trust-stack/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/TrustStackers/p2p-trust-stack/releases/tag/v0.1.0
