# Validation record — Draft Revision 5 development preview

**Status: experimental development checkpoint (`0.2.0-dev.2`, see `docs/CHECKPOINT_0.2.0-dev.2.md`). V1 feature scope frozen; not audited.** Reviews below are
independent AI-assisted reviews in fresh contexts; they are not a professional security audit or a formal proof.

Recorded 2026-12-01 on `main` for Draft Revision 5 (deferral clock, §8.2 rule 7; shared state-transition
scenarios; scope freeze). Every non-emulator result below was re-run on the Revision 5 code. Previous record:
Draft Revision 4 / `0.2.0-dev.1` (2026-11-30). All results below were executed; "agent-executed" marks results
run by a workstream agent and not re-run by the lead. Device (emulator) results predate Revision 4: by
instruction, disk-intensive Android device testing is deferred to a machine with enough storage; only
non-emulator validation was rerun for Revision 4.

## Providers (pinned)

| Implementation | HPKE | Ed25519 verify | Notes |
|---|---|---|---|
| Kotlin/JVM | Tink 1.24.0 (`NO_PREFIX`) | Tink pure-Java `subtle.Ed25519Verify` + exact §5.1 prechecks | BouncyCastle 1.87 test-only (cofactored, K-02); Conscrypt 2.5.2 test-only |
| Android | `tink-android` 1.24.0 (Conscrypt XDH on API 36; pure Java on API 26) | same pinned pure-Java path | Conscrypt masks bit 255 / reduces u ≥ p (AND-01): core prevalidation required and verified |
| Python | pyca/cryptography 50.0.2 (OpenSSL 4.0.3) | PyNaCl 1.6.2 / libsodium 1.0.20 + supplementary checks | Independent of Tink |

## Results

| Check | Command (from repo root unless noted) | Result |
|---|---|---|
| Kotlin JVM build, no Android SDK | `cd kotlin && ./gradlew clean build :e2ee-cli:installDist --rerun-tasks` | rc 0; 197 tests (core 192 incl. 14 deferral-clock tests and 26 shared state-transition scenarios + header, cli 4, testing 1), 0 failed, 0 skipped; Java consumer ran. (Rev 4 `0.2.0-dev.1`: 156) |
| Android adapter JVM (Robolectric) | `cd kotlin && ANDROID_HOME=<sdk> ./gradlew -p android :e2ee-android:testDebugUnitTest --rerun-tasks` | 66/66 (Rev 5; adds the schema v2 → v3 migration test; Rev 4: 65) |
| Android build artifacts | `… -p android :e2ee-android:assembleDebugAndroidTest :e2ee-android:lintDebug` | rc 0 (Rev 5; APK built, not run) |
| Android instrumented, API 26 (8.0.0) | `am instrument` on emulator | agent-executed: 24/24 adapter + consumer RoomIntegrationTest 1/1 (after review fixes; **before Rev 4**, not rerun on Rev 4 or Rev 5) |
| Android instrumented, API 36.1 | `am instrument` on emulator | agent-executed **before** the AR fixes: 24/24 + corpus; not rerun after them or after Rev 4 |

Raw device output: `docs/validation-evidence/android/`. Reproduction: `docs/ANDROID_TEST_ENVIRONMENT.md`.
| On-device corpus (API 26 and 36.1) | instrumented corpus runner | agent-executed on the **Rev 3** corpus: key-validation 946/0, valid 98/0, negative envelopes/artifacts/text 105/233/28, 0 failed |
| Python suite | `cd python && .venv/bin/python -m pytest` | 1391 tests, 0 failed, 0 skipped (junit XML; Rev 5 adds 15 deferral-clock tests and 26 shared scenarios + header; Rev 4: 1349) |
| Shared state-transition scenarios | `test-vectors/v1/state-transitions.json` via `StateTransitionFixturesTest` and `tests/test_state_transitions.py` | 26/26 scenarios (263 steps) in Kotlin and 26/26 in Python (included in the two suites above) |
| Kotlin `verify-vectors` | spec corpus / generated/kotlin / generated/python | 973 / 95 / 89 passed, 0 failed, rc 0 (Rev 5; `state-transitions.json` is skipped here and run by the unit-test runners) |
| Python `verify-vectors` | spec corpus / generated/kotlin / generated/python | 1824 / 385 / 384 passed, 0 failed, rc 0 (Rev 5) |
| Cross-language harness | `python3 interop/harness.py --a <kotlin cli> --b <python cli>` | 20/20 scenarios in each direction (Kotlin→Python and Python→Kotlin), 40/40 scenario executions and 420 CLI invocations in total, rc 0 (Rev 5) |
| Spec corpus generator | `test-vectors/generator/gen_fixtures.py` (pinned `requirements.txt`) | reproduced the committed Rev 3 corpus byte-for-byte before the Rev 4 change |
| Spec corpus verifier | `test-vectors/generator/verify_fixtures.py` | 416 checks (adds the schema check of `state-transitions.json`), 17 unknown-relationship cases re-derived from §8.2.1, rc 0 (Rev 5) |
| Scenario source | `test-vectors/generator/state_transitions.py` | regenerates `state-transitions.json` byte-for-byte |
| CDDL (Appendix A) | `spec/cddl/validate.py` | Rev 5 re-run, identical to Rev 4: Ruby cddl 0.12.14: 294/296 agree; cddl-rs 0.10.7: 269/296 (27 known tool defects, 3 crashes); no grammar defect. Every disagreement is listed per instance with its verified cause in the register in `spec/cddl/README.md`; the 2 Ruby disagreements are confirmed tool behaviour (`spec/cddl/repro/ruby_numeric_literal.py`) |
| Vendored vectors | `sha256sum -c` in `test-vectors/external` and `external/derived` | OK (Rev 5) |

Published vectors exercised: RFC 9180 (CFRG JSON, suite 0x20/1/2), RFC 8032 §7.1 and `sign.input`, Wycheproof
x25519 (518) and ed25519 (210), ed25519-speccheck (12), plus the profile-specific corpus `key-validation.json`.

## Reviews

1. Spec + Kotlin core (round 1): no critical/high; KR-R1..R7 fixed (K-19..K-27); KR-R8 normative, resolved in Draft Revision 4.
2. Python (round 1): no critical/high; PYR-F1..F8 fixed (PY-F31..F41).
3. Android adapter (round 2): no critical/high; AR-01..AR-08 fixed (AND-14..AND-21).
4. Draft Revision 4 (`298b1b9..6e31ae7`), two fresh-context reviews (spec + Kotlin; Python + consistency):
   no critical/high; one medium race in each library (PR4-01 Python, PR4-08 Kotlin: an early message could be
   lost if pairing completed during classification) and low/info items, all fixed or clarified with tests
   that fail on the reviewed code; one normative question (KR4-02/PR4-07) and one test gap (PR4-09), both
   resolved in Draft Revision 5. Reports: `docs/reviews/`. Neither the Rev 4 fixes nor the Rev 5 changes
   have had a further independent review; [REVIEW_GUIDE.md](REVIEW_GUIDE.md) prepares one.

## Not validated

Physical devices, Android API levels other than 26 and 36.1, R8/minified builds, process-kill crash injection on
device, Python 3.10/3.11/3.13, a real snapshot-isolation database for the KR-R1/R2 conflict-row design, a deployed
ARQS server, and the Pumping Tracker application itself.

## Remaining Pumping Tracker acceptance gates (consumer-specific)

1. Integrate with the app's real Room database, DAOs (including suspend DAOs on the transaction thread) and sync
   outbox; handlers must never swallow nested DAO failures (AND-14).
2. Confirm the app database's `PRAGMA synchronous` gives the durability the app needs (AND-12).
3. Backup/transfer: exclude all `arqs_e2ee_*` state for cloud backup and device-to-device transfer (Android 12+
   `allowBackup=false` is insufficient, AND-07); in shared-database mode exclude the whole database including
   `-wal`/`-journal`/`-shm`; add `BackupExclusion.check` to the app's tests; ensure restore cannot roll back security state.
4. Never reset identity on a first KEY_MISSING / KEY_INVALIDATION_SUSPECTED (AND-17/18).
5. Decide an R8 keep-rules policy and test a minified build.
6. Test on physical devices (Keystore hardware level, StrongBox) and intermediate API levels.
7. ARQS carrier: uniform `received` ACK, durable quarantine/deferral custody, packet-size budget (256 KiB default
   server limit vs 1 MiB payload default), sender outbox and authenticated receipts.
8. Consume published, versioned artifacts (not local development checkpoints such as `0.2.0-dev.2`).
9. Adopt the schema migrations on upgrade: Android store schema 2 → 3 and Python store 1 → 2 run automatically when
   the store is opened; a migrated store cannot be opened by `0.2.0-dev.1` or older (downgrade unsupported).
10. Rerun device tests (API 26 and 36.1) on the Revision 5 code and corpus, including the v2 → v3 migration on device.
11. Independent review of the Revision 4 fixes and Revision 5 changes (see `docs/REVIEW_GUIDE.md`).
