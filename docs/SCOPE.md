# ARQS E2EE V1 — library boundary and frozen feature scope

**Status:** authoritative for the reference project from Draft Revision 5 (2026-12-01). The normative
protocol remains [PROTOCOL_V1.md](PROTOCOL_V1.md); this document states what the reference libraries
own, what consuming applications own, and which features are frozen out of V1.

ARQS E2EE is a **transport-independent authenticated encryption protocol and security-state engine**.
It is not a communications framework: it does not send, receive, queue, schedule, discover or display
anything.

## 1. What the library owns

| Area | Responsibility | Where (Kotlin / Python) |
|---|---|---|
| Cryptographic composition | HPKE (X25519, HKDF-SHA256, AES-256-GCM) and Ed25519 COSE_Sign1 composed from maintained providers (Tink / `cryptography`); no custom primitives | `e2ee-core` `internal/Crypto` / `arqs_e2ee/crypto.py` |
| Serialization and validation | Deterministic CBOR, envelopes, signed objects, `e2ee1:` text artifacts; strict canonical parsing and size bounds before allocation | `codec`, `internal/Wire`, `ArtifactText` / `cbor.py`, `wire.py`, `text.py` |
| Identities and keys | Local identity generation, public-key validation, identity IDs and fingerprints | `E2ee.initialize`, `PublicIdentity` / `E2EE.initialize` |
| Pairing artifacts and state | Invitation, response, relationship derivation; PENDING/CONSUMED/CANCELLED/EXPIRED; clock high-water mark | `Pairing.kt`, `E2ee` / `api.py` |
| Trust enforcement | Approval binding to the inspected identity, one ACTIVE relationship per peer, cross-peer key-reuse restrictions (§6.4) | `E2ee`, `PairingApproval` / `api.py` |
| Revocation | Terminal tombstones; no reactivation | `revokeRelationship` / `revoke_relationship` |
| Explicit relationship replacement | Only when the application names the old relationship; atomic revoke-and-create at local completion (§6.4 K-07) | `PairingApproval.replacing` / `replace_relationship_id` |
| Replay protection | Durable acceptance records, DUPLICATE detection, message-ID conflict handling (§9) | `acceptVerified` / `accept_verified` |
| Bounded deferred ciphertext | Pre-deferral validation, quotas, holding period and deferral clock, reprocessing (§8.2, §8.2.1) | `DeferredEnvelopes` / `defer`, `reprocess_deferred` |
| Security persistence | Storage interfaces, transactional acceptance contract, schema migrations of the provided stores | `store.SecurityStore`, Android SQLite store / `store.py` |

Platform storage adapters are part of the library (the Android adapter's SQLite store and Keystore key
protector; Python's SQLite store) but the core depends on no particular database: any implementation
of the storage interface (`SecurityStore` in Kotlin) that meets its transactional contract may be used.

## 2. What applications own

- User intent and every trust decision: approving a peer, choosing to replace a relationship, revoking.
- Human identity and contact association (names, avatars, address books) and fingerprint display.
- QR rendering, camera scanning and any other artifact transfer user interface.
- Network discovery, transport selection and carrier integration.
- ARQS enrollment, linking and unlinking (the optional mapping in [ARQS_INTEGRATION.md](ARQS_INTEGRATION.md) is guidance, not library code).
- Outgoing queues, delivery retries, scheduling, backoff and outboxes.
- Application-level receipts, read state and notifications.
- Domain data, synchronization and conflict resolution (the library's acceptance transaction only calls the application's handler).
- Application lifecycle, background execution and user interfaces.

## 3. Configuration versus invariants

Applications may configure operational preferences within documented bounds: invitation lifetime,
payload and envelope size limits, deferral count, byte and residence limits, the clock source, the
storage implementation and key protection policy. Applications **cannot** disable a mandatory security
invariant: signature and context verification, strict parsing, replay protection, key-reuse checks,
revocation, the clock-rollback rules of §6.1 or the pre-deferral checks of §8.2.1. Test-only
conveniences (for example unprotected key storage) are separately named and must be chosen explicitly.

## 4. V1 feature freeze

The V1 feature set is frozen at Draft Revision 5. The following remain **deferred** and must not be
added to V1:

- Double Ratchet or any other ratcheting / forward-secrecy profile;
- automatic key rotation;
- identity migration and private-key export or import;
- group encryption;
- multi-device (shared) identities;
- single-scan pairing convenience (pairing with an authenticated return channel).

Still authorized within V1: security fixes, correctness fixes, interoperability corrections, API misuse
prevention, consumer integration fixes, testing and documentation. The wire format, identifiers,
cryptographic algorithms and two-artifact pairing architecture are preserved; a change to any of them
requires an actual defect and an explicitly approved normative revision.

## 5. Avoided by design

No component depends on ARQS transport APIs, Android UI, Room or a consuming application. The library
never emits network traffic, never shows UI and never interprets application payloads.
