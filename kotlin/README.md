# ARQS E2EE V1 — Kotlin/JVM implementation

**Status: experimental development preview of `hpke-ed25519.v1` (PROTOCOL_V1.md revision 2). Not
frozen, not audited.** Provider evidence: [../docs/feasibility/kotlin.md](../docs/feasibility/kotlin.md).
Workstream findings: [../docs/findings/kotlin.md](../docs/findings/kotlin.md).

## Modules

| Module | Artifact | Purpose |
|---|---|---|
| `e2ee-core` | `us.voidpoint.arqs:arqs-e2ee-core` | Pure JVM library (bytecode 11). Depends only on Tink 1.24.0 (+ transitive protobuf/gson). No ARQS, Android, Room or app code. |
| `e2ee-testing` | `arqs-e2ee-testing` | **Test-only**: in-memory and file stores, fault injection, insecure key protector, controllable clock, fixture generator/verifier (adds BouncyCastle for deterministic HPKE). Never a production fallback. |
| `e2ee-cli` | `e2ee-cli` (application) | **Test-only** headless CLI implementing `docs/INTEROP_CLI.md`; see [e2ee-cli/README.md](e2ee-cli/README.md). |
| `../examples/java` | `:example-java` | Plain Java consumer, compiled and executed by `check`. |
| `e2ee-android` | Android (opt-in build in `android/`) | Keystore-wrapped `KeyProtector`, durable SQLite / Room-shared `SecurityStore`, backup-exclusion rules. See [e2ee-android/README.md](e2ee-android/README.md). |

Core source map (`e2ee-core/src/main/kotlin/us/voidpoint/arqs/e2ee/`):

| File | Content |
|---|---|
| `E2ee.kt` | Engine: identity lifecycle (initialize/load/reset/probe), §6 pairing state machines, clock high-water mark, seal, open (§8.1), acceptVerified (§9) |
| `DeferredEnvelopes.kt` | Reusable bounded PAIRING_DEFERRED custody (§8.2) persisted in the store |
| `Pairing.kt`, `Messages.kt`, `Identifiers.kt`, `PublicIdentity.kt`, `ArtifactText.kt`, `Errors.kt`, `E2eeConfig.kt`, `E2eeClock.kt` | Public value types, results, errors, limits, time source, `e2ee1:` text |
| `JcaAesGcmKeyProtector.kt` | Production-capable `KeyProtector` using JCA AES-GCM with a caller-protected key |
| `store/` | Storage SPI: `SecurityStore`, `StoreTransaction`, records, `KeyProtector` |
| `codec/WireCodec.kt` | Public stateless wire codec/derivations for tooling (no trust state, no private keys) |
| `internal/Cbor.kt`, `internal/Wire.kt` | Strict bounded schema-driven deterministic CBOR; every Appendix A shape and Appendix B derivation |
| `internal/KeyPolicy.kt` | Exact §5.1 byte/integer prechecks (no curve arithmetic) |
| `internal/Crypto.kt` | The only provider-facing code (Tink HPKE, Ed25519, X25519 keygen) |

## Build and test

```
cd kotlin
./gradlew build            # compile, all tests, Java consumer compile+run
./gradlew test             # all JUnit tests
./gradlew :e2ee-core:test --tests '*ProviderFeasibilityTest*' -i | grep 'FEAS|'   # feasibility matrices
./gradlew :e2ee-cli:installDist   # -> e2ee-cli/build/install/e2ee-cli/bin/e2ee-cli
```

Gradle 9.3.1 wrapper, Kotlin 2.2.10, versions pinned in `gradle/libs.versions.toml`, dependency
locking (`gradle.lockfile` per module; refresh with `--write-locks` only deliberately).

## Using the core

```kotlin
val e2ee = E2ee.initialize(store, keyProtector, ApplicationContext.of("com.example.app"))  // first run only
val e2ee = E2ee.load(store, keyProtector)                                                  // every later run
val inv = e2ee.createInvitation()                         // durably PENDING before inv.text() is shown
val seen = peer.inspect(inv.text()) as InspectedInvitation // read-only
val acc = peer.acceptInvitation(seen, PairingApproval.of(seen.peerIdentityId)) // after the user compared the fingerprint
val done = e2ee.completePairing(e2ee.inspect(acc.responseText()) as InspectedResponse, PairingApproval.of(peerId))
val sealed = e2ee.seal(done.relationshipId, payload)       // keep sealed.envelopeBytes() in your outbox for retries
val r = peer.open(envelope)                                // VERIFIED / PAIRING_DEFERRED / PERMANENT_REJECT / TRANSIENT / IDENTITY_UNAVAILABLE
val a = peer.acceptVerified(r.verifiedMessage!!) { tx, m -> /* inbox write in the SAME transaction */ }
// only a.outcome == ACCEPTED or DUPLICATE permits releasing transport custody
```

Java: every entry point is a normal method or `@JvmStatic`/`@JvmOverloads` static; handlers are
functional interfaces (lambdas); no coroutines, value classes or default-argument-only methods.

### Thread safety and blocking

`E2ee` is safe for concurrent use. Every state transition is one `SecurityStore.inTransaction` call
that re-reads the state it depends on (compare-and-set against what the user inspected/approved), so
concurrent pairing, revocation and acceptance are correct if the store honours its isolation
contract (below). Clock readings for invitation gates are sampled inside the transaction that
compares and persists the high-water mark; the receive/deferral paths compare but never advance it.
All calls block on cryptography and storage I/O — never call them on a UI thread.

### Application obligations (the library cannot enforce these)

* **Storage**: implement `SecurityStore` on a durable, transactional database with EITHER
  (a) serializable transactions / a single writer (simplest; e.g. SQLite `BEGIN IMMEDIATE`/`EXCLUSIVE`,
  Room `runInTransaction`) — `StoreTransaction.bumpVersion` may then keep its no-op default — OR
  (b) snapshot isolation with first-committer-wins on every written row, in which case
  `bumpVersion(key)` MUST be a real row write and a lost conflict must roll back and throw
  `TransactionConflictException` (the engine re-runs the operation with backoff). Read-committed or
  "unique replay index only" isolation does not conform (review KR-R1/R2). The replay key must be
  unique; a partial unique index "one ACTIVE relationship per peer" is recommended. Run the inbox /
  business write in the same transaction via `AcceptanceHandler` and never touch security records
  through the handler's transaction. Never substitute an in-memory store on failure. Exclude all
  security state from backups/device transfer.
* **Key protection**: supply a real `KeyProtector` (OS credential store, hardware/Keystore wrapping
  key, or `JcaAesGcmKeyProtector` with an independently protected key). The engine hands raw private
  key bytes only to `KeyProtector.wrap` at creation and receives them from `unwrap` at load.
* **Untrusted input budget (§10)**: rate/concurrency/byte limits before calling `open`; recipient
  keys are public, so valid HPKE ciphertext can be produced by anyone.
* **Deferral custody (§8.2, §8.2.1)**: `open` reports PAIRING_DEFERRED only after every
  key-independent check of draft Rev 4 §8.2.1 passed (bounds, canonical envelope, header and
  recipient, strict `enc` + HPKE, canonical COSE_Sign1 and inner message, context/recipient/profile,
  ID lengths and payload limit, signature encoding: 64 bytes, S < L, R canonical and not small-order
  (R curve-point decodability is not a pre-deferral check);
  no REVOKED relationship with the inner relationship ID — the unauthenticated sender ID is never a
  reject key; an eligible PENDING unexpired invitation; deferral capacity, i.e. `offer` would admit
  it). Any failure is PERMANENT_REJECT. Deferred input is still unauthenticated. If you take custody,
  use `deferredEnvelopes().offer(envelope, result)` with the exact result `open` returned for those
  bytes (anything else is NOT_DEFERRABLE) before releasing the transport copy and call `reprocess()` after
  `completePairing`; reprocessing runs the complete `open` + `acceptVerified` sequence again (nothing
  from the earlier checks is reused). Retention follows the Rev 4 §8.2 bookkeeping rules: entries tied
  to a consumed invitation stay until reprocessed or their original deadline (never extended);
  TRANSIENT entries stay for a later `reprocess()`; an entry still unverifiable after reprocessing is
  rejected unless one of its own invitations is still pending.
  Emit no receipts for deferred input.
* **Clock acknowledgment (§6.1)**: after a detected rollback, invitation operations fail with
  CLOCK_UNRELIABLE until `acknowledgeClockCorrection()` (returns the number of invitations it retired).
* **Outbox / receipts / freshness / idempotency**: sender outbox, authenticated application receipts,
  operation IDs and staleness rules belong in the application payload.
* **Reset**: `E2ee.reset` revokes and removes all old state atomically and returns the relationships
  that were ACTIVE so transport routes can be cleaned up.

### Android adapter plug-in points (later phase)

`KeyProtector` (Android Keystore AES-GCM wrapping key bound to the identity record via associated
data), `SecurityStore` (Room transaction running the `TransactionBody`), `E2eeClock` (wall time plus
`SystemClock.elapsedRealtimeNanos()` with a boot-count domain). Android consumers must replace the
`com.google.crypto.tink:tink` dependency with `tink-android` (same classes, shaded protobuf-lite).

### Known limitations

* Detection of malicious local-state rollback is not implemented (V1 makes no such promise); corrupt
  state, a swapped identity record and key loss are detected and never cause key regeneration.
* Private keys are in process memory while loaded (Tink primitives); `toString()` of all types is
  redacted and exceptions carry fixed messages only.
* Android behaviour is not executed here. `ConscryptProviderPathTest` (e2ee-testing, test-only
  `conscrypt-openjdk-uber` 2.5.2 installed as the top JCA provider) runs the whole corpus with
  Conscrypt present, but Conscrypt for OpenJDK has no XDH, so Tink falls back to pure-Java X25519 on
  the JVM; the Conscrypt X25519 path must be checked on-device (findings K-04, K-16).
