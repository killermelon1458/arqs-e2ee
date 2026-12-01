# ARQS E2EE V1 — Implementation and validation plan

**Status:** Draft Revision 5 of the official project implementation baseline (supersedes revisions 2–4 once accepted); V1 feature scope frozen; production release pending validation.  
**Companion:** [PROTOCOL_V1.md](PROTOCOL_V1.md) (normative language-neutral contract), [SCOPE.md](SCOPE.md) (library/application boundary and V1 feature freeze), [ARQS_INTEGRATION.md](ARQS_INTEGRATION.md) (optional carrier).

### Revision 5 changelog (draft)

| Change | Section | Finding | Kind |
|---|---|---|---|
| Library/application boundary and V1 feature freeze moved to [SCOPE.md](SCOPE.md), which governs scope decisions for the reference project | Scope and authority | — | editorial (user-approved scope) |
| Required tests extended: deferral clock (forward and backward wall-clock jumps, unreliable clock, restarts, entries without anchor, duplicate delivery, temporary processing failure, no reactivation); shared Kotlin–Python state-transition scenarios (`test-vectors/v1/state-transitions.json`) | Required tests | KR4-02, PR4-07, PR4-09 | follows user-approved normative change |
| Persisted deferral custody includes the monotonic anchor; store schema migrations (Android SQLite v3, Python SQLite 2) | JVM storage contract, Android adapter | KR4-02 | implementation |

### Revision 4 changelog (draft)

| Change | Section | Finding | Kind |
|---|---|---|---|
| Required tests extended: encryption-key squatting by a later-revoked peer does not block the key's owner while historical signing-key reuse stays rejected; canonical R that is not a curve point is deferred, then rejected by the full rerun; mandatory exterior trimming; clock-failure EXPIRED only with independent evidence; deferral bookkeeping (retention through completion, fixed deadline, TRANSIENT retention, prompt rejection after complete revalidation, clock rollback keeps entries awaiting reprocess) | Required tests | KR-R8, SPEC-18, SPEC-06b, PY-F06b, PY-F08 | follows user-approved normative changes (PROTOCOL_V1.md Revision 4) |

### Revision 3 changelog (draft)

| Change | Section | Finding | Kind |
|---|---|---|---|
| Required tests extended: pre-deferral validation (key-independent signature encoding, tombstone matching by relationship ID only, inner payload limit) and uniform ARQS `received` ACK | Required tests | SPEC-02, SPEC-03, SPEC-05 | follows user-approved normative changes |
| "RFC 9180 published vectors" clarified as the RFC 9180 companion vectors (CFRG repository), since the RFC text has no vector for the V1 suite | Required interoperability vectors | SPEC-14 | editorial |
| Findings log consolidated in FINDINGS.md | Audit resolution and baseline tracking | — | editorial |

## Scope and authority

This plan governs the reference project, not independent implementations of the protocol. The protocol controls wire formats and security behavior. The platform profiles below are required for the reference JVM/Android deliverables; project structure and method names are illustrative. Do not resolve discrepancies by changing wire bytes locally. Report a blocker, obtain specification review, and update both implementations and fixtures if a normative revision is necessary.

Kotlin/JVM is the first production target, directly consumed by Pumping Tracker. Python is a real, reusable independent implementation, initially minimal; Java uses the same JVM artifact. Neither core depends on ARQS, Android, Room or consuming applications. Do not implement ratcheting, private-key migration, one-scan pairing, transport queues, or application logic in the core. The definitive library/application boundary and the frozen V1 feature list are in [SCOPE.md](SCOPE.md). No paid human audit is a release blocker. Independent AI-assisted clean-room work and adversarial review are valuable but must not be described as a professional audit.

## Provider feasibility gates (perform first)

- Verify maintained Google Tink Java/Kotlin HPKE and Ed25519 support with the exact RAW wire format. Demonstrate that `context_info` maps to RFC 9180 `info` and AAD is empty. Confirm public identity key import/export and private-key protection without exposing private material via public APIs.
- Verify strict key and signature acceptance predicates in PROTOCOL_V1.md §5, including cofactorless behavior and small-order R. Do not implement curve arithmetic, HPKE scheduling or primitives. Use a maintained supplementary dependency if needed. If exact semantics cannot be met, stop and report a reviewed profile amendment before implementing divergent behavior.
- Select a maintained Python provider for the exact suite; independent crypto provider where practical. Record versions, licenses, supported runtime versions, security advisories and test results. Verify actual Pumping Tracker minSdk/JVM/Gradle compatibility rather than assuming it.
- Minimal deterministic CBOR/COSE framing code is acceptable if a library lacks the fully specified -19 identifier. Do not substitute -8. Use schema-driven bounded decoding and verify deterministic encodings, exact signature input and all derivations.

## Platform requirements

### JVM storage contract

The Kotlin/JVM core MUST expose storage interfaces without Android dependencies. Persistent deployments require a protected key-storage backend and durable, transaction-capable trust/replay state. Use OS credential storage or a protected keyset with an independently protected wrapping key. Filesystem permissions alone should not be marketed as encrypted key storage. Test-only in-memory or deterministic providers must be explicitly selected and never silently used in production. Limit private-key access to provider and storage code; do not include secrets in debug objects, toString output, exceptions, tracing or logs.

### Android adapter

Use a non-exportable Android Keystore AES wrapping key with authenticated encryption to protect local private provider keysets. Use a fresh provider-managed nonce per wrap, bind the wrapping operation to the relevant local storage record/context, and persist the ciphertext atomically. Use app-private storage. Do not require biometric authentication for every message; the application may optionally restrict access, with corresponding background-use limitations. Keystore failures must be explicit, including key invalidation or missing keys. Private X25519 and Ed25519 key material may be present in process memory during provider operations; do not claim that these keys themselves are hardware-backed or non-exportable merely because the wrapping key is protected.

Exclude keysets, trust and replay state, pairing records and related security metadata from ordinary Android backup/restore and automatic device transfer, including applicable cloud and device-to-device rules. Ordinary backups may retain application data under that application's backup policy; the core does not encrypt that data. Restoring ordinary data MUST NOT roll back active security state. A new installation without its original security state needs a new identity and pairing. No private-key export or identity migration feature in V1. Explicit local reset MUST disable all old relationships and notify the application so any transport cleanup can be scheduled.


## Reference API and integration contracts

The API names below are illustrative. Actual Kotlin/Java/Python APIs may differ without changing the wire format. The reference project MUST expose these capabilities; the normative state and wire requirements are in PROTOCOL_V1.md.

| Capability | Contract |
|---|---|
| createIdentity / loadIdentity | Separate initialization from load; stable persisted identity; explicit error if unavailable |
| getPublicIdentity / fingerprint | Return public values, never private key bytes |
| createInvitation / cancelInvitation | Generate persisted single-use artifact; explicit cancellation |
| inspectArtifact | Strict parse, structural validation and signature verification; no trust mutation |
| acceptInvitation | Explicit approval; persist response and responder relationship atomically |
| completePairing | Explicit approval; validate pending state and consume atomically |
| listPeers / revokeRelationship | Enumerate trust state; immediate local revocation; no network dependency |
| seal | Resolve active pinned peer and profile; generate message ID; return immutable envelope and ID for durable retry |
| open | Authenticate and return immutable verified message; no acceptance side effects; structured deferred or rejection outcome |
| acceptVerified | Transaction-aware replay and trust validation; durable acceptance result |
| encodeArtifact / decodeArtifact | Canonical portable text conversion with bounds |

The core MUST use ordinary byte arrays (defensive copies where required), stable value types and Java-callable interfaces; avoid exposing coroutine-only APIs, Kotlin inline/value-class mangled signatures, or Kotlin default arguments as the sole Java entry points. Java consumer compilation and execution tests are required. Thread-safety and blocking behavior MUST be documented; concurrent pairing, revocation and acceptance must satisfy the state rules. Secure application context and selected profile are immutable within a relationship.

Suggested local error categories: INVALID_ARTIFACT, UNSUPPORTED_VERSION, UNSUPPORTED_PROFILE, PAIRING_EXPIRED, PAIRING_ALREADY_USED, PAIRING_CONFLICT, IDENTITY_UNAVAILABLE, UNKNOWN_PEER, PEER_REVOKED, INVALID_SIGNATURE, DECRYPTION_FAILED, WRONG_RECIPIENT, CONTEXT_MISMATCH, MESSAGE_ID_CONFLICT, PAYLOAD_TOO_LARGE, STORAGE_FAILURE. PAIRING_DEFERRED and TRANSIENT are distinct from permanent rejection; DUPLICATE and NEW are normal acceptance outcomes rather than cryptographic failures. The public API SHOULD provide structured errors without leaking sensitive data. Errors must not cause fallback to plaintext or automatic re-pairing. The precise error returned for an input violating multiple rules is not wire-observable and is implementation-defined. Do not return detailed crypto errors to remote peers automatically.

Applications own user identity labels, user authorization, QR/copy/share UI, transport selection, inbox/outbox scheduling, application payload schema, timestamps, stale-message policy, storage of plaintext and user-facing receipts. The library SHALL NOT depend on ARQS, Android UI, Room, pumping records or a messaging protocol. Android support belongs in a separate adapter.

## Implementation sequence (release gates required)

Use a standalone repository/module set in the ARQS ecosystem. Kotlin is the first production target; Pumping Tracker must consume the actual released/shared implementation rather than maintain a copy or separate crypto implementation. Python is an independently implemented, reusable library with a minimal initial feature and packaging scope. Java uses the Kotlin/JVM library. Suggested project organization:

```text
e2ee/
  docs/PROTOCOL_V1.md
  docs/IMPLEMENTATION_PLAN.md
  docs/ARQS_INTEGRATION.md
  test-vectors/v1/
  kotlin/e2ee-core/
  kotlin/e2ee-android/
  kotlin/e2ee-testing/
  python/
  examples/kotlin-cli/
  examples/java/
```

1. Review this draft for ambiguity and composition flaws; verify provider APIs, Android/JVM compatibility and raw key handling. Record dependency versions and licenses. Select maintained CBOR/COSE-compatible tooling; a minimal standards framing adapter is permitted, but no custom cryptographic primitives. Validate key checks and HPKE info/AAD behavior early. If a required capability is unavailable, report the blocker and propose a reviewed change before implementation divergence.
2. Implement the Kotlin core, strict codec, identity, offline pairing, envelope and replay contracts. Provide test-only storage, plus a minimal headless CLI for public-artifact exchange and encrypted file/byte round trips. Document how real persistent storage is supplied. Implement Java interop tests and usage example.
3. Independently implement Python from PROTOCOL_V1.md, using a maintained provider supporting the exact HPKE suite (not a handwritten replacement). A separate fresh agent/context should not inspect the Kotlin implementation before its own implementation is complete. Generate fixtures and report every ambiguity encountered. Use an independent cryptographic provider where practical; if both use the same provider, disclose that limitation. Python packaging polish is not a prerequisite for Kotlin integration.
4. Implement Android storage adapter and verify on supported Android versions, including actual Pumping Tracker build configuration. Integrate with the application's transactional database and sync outbox without moving domain logic into the E2EE core. Test local and ARQS carrier behavior separately. No one-scan convenience or ratchet work is required for this stage.
5. Run the release gates below, perform an adversarial review of the revised specification and implementations in a fresh review context, resolve findings, and publish the convention and versioned library with explicit security status.

## Required interoperability vectors

Publish byte-exact, machine-readable fixtures with test-only private keys, public identities, canonical CBOR payload bytes, COSE protected headers, Sig_structure bytes, signatures, invitation and response bytes and text encodings, hashes and relationship IDs, signed inner messages, outer header, HPKE info, empty AAD, encapsulated key, ciphertext and complete envelope. Include expected replay keys and digests. Label all fixture secrets as public/test-only. Use the RFC 9180 companion vectors (CFRG `draft-irtf-cfrg-hpke` repository; the RFC text has no vector for the V1 suite) and RFC 8032 published vectors for primitive correctness. Deterministic ephemeral randomness is allowed only in a test provider/harness; do not expose fixed ephemeral keys in production APIs. If Tink cannot inject deterministic randomness, test its decryption of independently generated vectors and verify both directions with randomized production-style encryption rather than weakening the API. Publish at least one successful fixed HPKE envelope vector and negative vectors. Fixture generation must be reproducible or accompanied by the exact generator/tool versions and procedure.

Noncryptographic framing examples for checking an encoder (hex, not full valid messages):

| Value | Expected CBOR hex |
|---|---|
| `C({1: -19})` | `a10132` |
| Protected header as bstr | `43a10132` |
| Empty external AAD | `40` |
| Empty unprotected map | `a0` |
| COSE tag 18 followed by four-element array header | `d284` |
| `C(["Signature1", h'a10132', h'', h'00'])` (synthetic payload) | `846a5369676e61747572653143a10132404100` |

No full cryptographic fixture is asserted by this draft. Publish one complete valid tagged COSE_Sign1 fixture and negative cases for -8, untagged or wrong tag, extra protected/unprotected headers, detached payload, S+L, and malformed R/A. Include all canonical X25519 low-order encodings and noncanonical variants, invalid/high-bit enc, Ed25519 small-order A/R, invalid encodings and mixed-order/cofactor verification cases, using established vectors such as Wycheproof plus independently checked fixtures for gaps. Validate the CDDL with a maintained validator and check each entry point, canonical bytes and derivations in both languages. Fixtures must be generated and verified during implementation, not fabricated or treated as already passing.

## Required tests

| Area | Minimum cases |
|---|---|
| Standards | Published HPKE and Ed25519 vectors, provider RAW interoperability, exact info and AAD binding |
| Cross-language | Kotlin → Python and Python → Kotlin invitation/response, message seal/open, fingerprints, hashes, rejection semantics |
| Pairing | Offline exchange, explicit approval, expired/cancelled/consumed invitation, exact retry, conflicting response, wrong transcript, simultaneous pairing, restart/crash, explicit replacement, abandoned responder, declined response, cancellation, exact response retries after restart, collision index, clock rollback before observed expiry, high-water recovery |
| Key checks | Malformed/noncanonical/low-order keys and encapsulations, all-zero DH, invalid signatures/scalars, wrong algorithm, key substitution, self-pairing; cross-peer key reuse (§6.4): signing key reserved in any state, encryption key blocked only by an ACTIVE peer, including cross-type byte equality |
| Envelope | Empty/binary/maximum payload; inner payload over the receiver's limit; altered header/info, encapsulation, ciphertext or tag; valid HPKE from unknown signer; wrong recipient, relationship, application, profile; signed plaintext re-encrypted to wrong recipient; pre-deferral validation (PROTOCOL_V1.md §8.2.1): S ≥ L, small-order or noncanonical R, well-encoded but wrong signature (deferred), relationship ID equal to a tombstone (rejected), revoked peer's sender ID with fresh relationship ID (deferred), inner payload over limit (rejected), canonical R that is not a curve point (deferred, rejected after pairing) |
| Serialization | Canonical encoding, wrong lengths/types/tags, duplicate keys, trailing data, malformed UTF-8, noncanonical Base64, oversized inputs, fuzzing and allocation limits |
| Replay | Same envelope twice; same signed message in different ciphertext/transport; same ID with different signed content; same ID in different relationships; delayed unseen message; concurrent acceptance, pending pairing deferral, expiry and quota limits, revoked deferred ciphertext, unknown sender remains unverified; §8.2 bookkeeping rules 1–5 (entries kept through pairing completion, deadline never extended, TRANSIENT keeps ciphertext, still-unverifiable entry rejected once no own invitation is pending, clock rollback does not discard entries awaiting reprocess) |
| Durability | Crashes before and after commit, ACK loss, failed insert, app write rollback, restart, state corruption and detected state rollback, storage exhaustion |
| Revocation | Pending verified object after revoke; no new acceptance; old messages after re-pair; no reactivation on artifact retry |
| Deferral clock (Rev 5) | Forward and backward wall-clock jumps; wall clock reported unreliable; restart with and without a usable wall clock; entries without a monotonic anchor; duplicate delivery and unrelated invitations never extend the holding period; temporary processing failure keeps custody within the original period; ended entries never reactivate |
| Shared state transitions (Rev 5) | Both implementations run `test-vectors/v1/state-transitions.json` (replacement, key reuse, pairing races, clock rollback, deferral retention and clock, revocation) |
| Android | Keystore protection, wrapping tamper, key invalidation, restart, backup/restore exclusions and reinstall; background use under chosen storage policy |
| Java | Compile and run a Java consumer with the published JVM artifact |
| Applications | Pumping Tracker sync replay and transaction integration, offline/LAN/ARQS delivery, route cleanup, packet size limits, queue head-of-line blocking, durable quarantine and custody ACK crash boundaries; every completed disposition acknowledged only with `received` and TRANSIENT left unacknowledged; no raw plaintext or secrets in transport logs |

Test the assumption that a hostile transport can deliver valid duplicates and forged routing identifiers. Review tests independently from implementation; passing round trips alone is insufficient. Keep provider versions pinned and maintain a reproducible build/test record. Review dependency security notices at release time.

## Release status and acceptance

Before declaring a stable V1 library/profile: pass all applicable standards vectors, independent cross-language interoperability, adversarial input and persistence tests, and first consumer acceptance tests; document limitations and resolve known critical/high-severity security findings. Publish known lower-severity issues and any untested environments. A development preview may precede first consumer integration but must be marked experimental. Independent AI-assisted specification/code review and independently produced test implementations are acceptable project requirements; a paid human audit is not a release prerequisite. Do not claim professional independent audit, formal security proof, audited security, or Signal-equivalent security unless those facts actually become true. Independent implementations may reproduce the same protocol flaw, and AI review cannot establish absence of vulnerabilities.


## Audit resolution and baseline tracking

The initial specification audit reported no critical/high finding but did not execute code. Revision 2 addresses A1–A14: CDDL and derivations, receiver outcomes, pairing transition tables, single context per identity, strict key validation, fixed-shape parsing, version naming, separation of normative and project material, reset/ARQS references, rollback handling, original signature bytes, -19 fixtures, required interoperability vectors and resource/freshness guidance. The project deliberately retains independent messages, no forward secrecy against later recipient key compromise, offline two-artifact pairing, single active relationship, local revocation and lifetime replay retention.

Revision 3 (draft) applies user-approved resolutions of the validation findings SPEC-02 (uniform ARQS acknowledgement), SPEC-03 (pre-deferral validation) and SPEC-05 (receive-side payload limit), plus editorial clarifications where both reference implementations already agree; remaining spec questions were listed as awaiting approval in [FINDINGS.md](FINDINGS.md). Revision 4 (draft) applies the user-approved resolutions of KR-R8, SPEC-18, SPEC-06 part b, PY-F06 part b and PY-F08, without any wire, identifier, algorithm or pairing-architecture change. Maintain a findings log ([FINDINGS.md](FINDINGS.md), with per-workstream detail in `docs/findings/`) for provider feasibility, test failures, specification changes and independent review. Each finding must record severity, evidence, resolution or accepted limitation and affected specification revision. Do not mark tests as passing without actual execution. Do not freeze the V1 wire format until the full vectors, independent interoperability and release checks are complete. The grammar, exact provider validation semantics and Android compatibility remain unexecuted gates at the time of this revision.

## References (implementation)

- [Tink hybrid encryption](https://developers.google.com/tink/hybrid), [Tink wire format](https://developers.google.com/tink/wire-format).
- [Android Keystore](https://developer.android.com/privacy-and-security/keystore), [Android backup configuration](https://developer.android.com/identity/data/autobackup).
- [Wycheproof](https://github.com/C2SP/wycheproof) test vectors; use applicable vectors and supplement for profile-specific checks.
- [Signal Double Ratchet](https://signal.org/docs/specifications/doubleratchet/) (future profile background only).
