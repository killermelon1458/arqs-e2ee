# Independent review guide (V1 review checkpoint)

For a reviewer (human or AI) starting without prior context. The V1 feature set is frozen at Draft
Revision 5 ([SCOPE.md](SCOPE.md)); the review checkpoint is the commit tagged
`checkpoint/0.2.0-dev.2` (see [CHECKPOINT_0.2.0-dev.2.md](CHECKPOINT_0.2.0-dev.2.md)). Earlier
AI-assisted reviews (`docs/reviews/`, [FINDINGS.md](FINDINGS.md)) are evidence, not an audit; a new
review should not assume their conclusions.

## 1. What is normative

| Document | Role |
|---|---|
| [PROTOCOL_V1.md](PROTOCOL_V1.md) | The contract: wire format, cryptographic composition, pairing, state machine, replay, deferral, persistence. Revision changelogs at the top list every change since Revision 2 |
| [SCOPE.md](SCOPE.md) | What the library owns vs. the application; frozen feature list |
| [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) | Reference-project requirements (platforms, API contracts, required tests, release gates) |
| [ARQS_INTEGRATION.md](ARQS_INTEGRATION.md) | Optional carrier mapping (informative for the libraries) |
| `test-vectors/v1/SCHEMA.md` | Fixture formats; fixtures are generated (wire bytes) or spec-derived (state scenarios) |

Priority areas: §5.1 key validation, §6.1 clock rules, §6.4 key reuse / replacement / revocation, §8.1–§8.2.1
receive and deferral (including rule 7, the deferral clock), §9 durable acceptance, §10 limits, §11 persistence.

## 2. Implementation entry points

**Kotlin/JVM** (`kotlin/`, production target; Java-callable):

| Concern | File |
|---|---|
| Public engine (pairing, seal/open, acceptance, revocation, clock) | `e2ee-core/src/main/kotlin/us/voidpoint/arqs/e2ee/E2ee.kt` |
| Deferral custody and the deferral clock | `.../e2ee/DeferredEnvelopes.kt` |
| Pairing approval, replacement designation | `.../e2ee/Pairing.kt` |
| Crypto composition (Tink HPKE, Ed25519) and key policy | `.../e2ee/internal/Crypto.kt`, `.../internal/KeyPolicy.kt` |
| CBOR and wire codecs | `.../e2ee/internal/Cbor.kt`, `.../internal/Wire.kt`, `.../codec/WireCodec.kt`, `.../ArtifactText.kt` |
| Storage SPI and records | `.../e2ee/store/SecurityStore.kt`, `.../store/Records.kt` |
| Android adapter (SQLite store, Keystore protector, boot-domain clock) | `e2ee-android/src/main/kotlin/us/voidpoint/arqs/e2ee/android/` (built from `kotlin/android/`) |
| Test CLI (interop) | `e2ee-cli/src/main/kotlin/us/voidpoint/arqs/e2ee/cli/Main.kt` |

**Python** (`python/arqs_e2ee/`, independent clean-room implementation): `api.py` (engine), `store.py`
(SQLite schema and migrations), `wire.py`, `cbor.py`, `text.py`, `crypto.py`, `clock.py`, `cli.py`.

## 3. Build and test

```sh
# Kotlin/JVM (JDK 21; no Android SDK needed)
cd kotlin && ./gradlew clean build :e2ee-cli:installDist
# Android adapter, JVM tests via Robolectric (needs platforms;android-36 and build-tools; see ANDROID_TEST_ENVIRONMENT.md)
cd kotlin && ANDROID_HOME=<sdk> ./gradlew -p android :e2ee-android:testDebugUnitTest :e2ee-android:lintDebug
# Python (3.12 used; offline-pinned dependencies in python/requirements-dev.lock)
cd python && python3 -m venv .venv && .venv/bin/pip install -e '.[test]' && .venv/bin/python -m pytest
```

## 4. Validation infrastructure

| Tool | Purpose | Command |
|---|---|---|
| Shared wire fixtures | Both implementations check `test-vectors/v1` and each other's generated sets | `kotlin/e2ee-cli/build/install/e2ee-cli/bin/e2ee-cli verify-vectors test-vectors/v1`, `python/.venv/bin/arqs-e2ee-test-cli verify-vectors test-vectors/v1` (also `.../generated/kotlin`, `.../generated/python`) |
| Shared state scenarios | Rev 4/5 state rules, run by both | `test-vectors/v1/state-transitions.json`; `StateTransitionFixturesTest`, `python/tests/test_state_transitions.py` |
| Fixture verifier | Schema + independent re-derivation of the spec corpus | `test-vectors/generator/verify_fixtures.py` (pinned `requirements.txt`) |
| Interop harness | Kotlin CLI ↔ Python CLI, 20 scenarios in each direction (40 scenario executions) | `python3 interop/harness.py --a <kotlin cli> --b <python cli>` ([INTEROP_CLI.md](INTEROP_CLI.md)) |
| CDDL | Appendix A grammar with two tools; known tool discrepancies | `python3 -I spec/cddl/validate.py` ([spec/cddl/README.md](../spec/cddl/README.md)) |
| External vectors | RFC 9180, RFC 8032, Wycheproof, speccheck, checksummed | `cd test-vectors/external && sha256sum -c SHA256SUMS` |
| Device tests | Android instrumented tests (deferred on the current host) | [ANDROID_TEST_ENVIRONMENT.md](ANDROID_TEST_ENVIRONMENT.md) |

Latest executed results and the list of what is **not** validated: [VALIDATION.md](VALIDATION.md).

## 5. Suggested review questions

- Can any input make either implementation accept, decrypt for, or trust something §8.1/§9 forbids?
- Do the two implementations ever classify the same input or state differently in a security-relevant way?
- Can a failure (crash, storage error, clock change, restart) leave state that later grants trust,
  revives a revoked or replaced relationship, loses a committed acceptance, or keeps custody unboundedly?
- Do the provider assumptions in `docs/feasibility/` and the §5.1 prechecks still hold for the pinned versions?
- Is any application-owned concern (SCOPE.md §2) implemented in, or required by, the core?

Report findings with severity, evidence (a failing test is best) and whether the issue is in the
specification or an implementation.
