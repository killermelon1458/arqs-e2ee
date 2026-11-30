# Validation record — Draft Revision 3 development preview

**Status: experimental development preview (`0.1.0-dev`). Not frozen, not audited.** Reviews below are
independent AI-assisted reviews in fresh contexts; they are not a professional security audit or a formal proof.

Recorded 2026-11-30 on `main` after merge `0d01ad6` (Android review fixes). All results below were executed;
"agent-executed" marks results run by a workstream agent and not re-run by the lead.

## Providers (pinned)

| Implementation | HPKE | Ed25519 verify | Notes |
|---|---|---|---|
| Kotlin/JVM | Tink 1.24.0 (`NO_PREFIX`) | Tink pure-Java `subtle.Ed25519Verify` + exact §5.1 prechecks | BouncyCastle 1.87 test-only (cofactored, K-02); Conscrypt 2.5.2 test-only |
| Android | `tink-android` 1.24.0 (Conscrypt XDH on API 36; pure Java on API 26) | same pinned pure-Java path | Conscrypt masks bit 255 / reduces u ≥ p (AND-01): core prevalidation required and verified |
| Python | pyca/cryptography 50.0.2 (OpenSSL 4.0.3) | PyNaCl 1.6.2 / libsodium 1.0.20 + supplementary checks | Independent of Tink |

## Results

| Check | Command (from repo root unless noted) | Result |
|---|---|---|
| Kotlin JVM build, no Android SDK | `cd kotlin && env -u ANDROID_HOME ./gradlew clean build --rerun-tasks --offline` | rc 0; 129 tests, 0 failed, 0 skipped; Java consumer ran |
| Android adapter JVM (Robolectric) | `cd kotlin && ANDROID_HOME=<sdk> ./gradlew -p android --offline :e2ee-android:testDebugUnitTest --rerun-tasks` | 65/65 |
| Android instrumented, API 26 (8.0.0) | `am instrument` on emulator | agent-executed: 24/24 adapter + consumer RoomIntegrationTest 1/1 (after review fixes) |
| Android instrumented, API 36.1 | `am instrument` on emulator | agent-executed **before** the AR fixes: 24/24 + corpus; not rerun after them |

Raw device output: `docs/validation-evidence/android/`. Reproduction: `docs/ANDROID_TEST_ENVIRONMENT.md`.
| On-device corpus (API 26 and 36.1) | instrumented corpus runner | agent-executed: key-validation 946/0, valid 98/0, negative envelopes/artifacts/text 105/233/28, 0 failed |
| Python suite | `cd python && .venv/bin/python -m pytest` | 1316 passed |
| Kotlin `verify-vectors` | spec corpus / generated/kotlin / generated/python | 972 / 95 / 89 passed, 0 failed |
| Python `verify-vectors` | spec corpus / generated/kotlin / generated/python | 1823 / 385 / 384 passed, 0 failed |
| Cross-language harness | `python3 interop/harness.py --a <kotlin cli> --b <python cli>` | 40/40 scenarios both directions, 420 CLI invocations |
| Spec corpus verifier | `test-vectors/generator/verify_fixtures.py` | 413 checks, rc 0 (Rev 3 corpus) |
| CDDL (Appendix A) | `spec/cddl/validate.py` | Ruby cddl 0.12.14: 292/294 (2 known tool leniencies); no grammar defect |
| Vendored vectors | `sha256sum -c` in `test-vectors/external` | OK |

Published vectors exercised: RFC 9180 (CFRG JSON, suite 0x20/1/2), RFC 8032 §7.1 and `sign.input`, Wycheproof
x25519 (518) and ed25519 (210), ed25519-speccheck (12), plus the profile-specific corpus `key-validation.json`.

## Reviews

1. Spec + Kotlin core (round 1): no critical/high; KR-R1..R7 fixed (K-19..K-27); KR-R8 normative, awaiting approval.
2. Python (round 1): no critical/high; PYR-F1..F8 fixed (PY-F31..F41).
3. Android adapter (round 2): no critical/high; AR-01..AR-08 fixed (AND-14..AND-21).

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
8. Consume published, versioned artifacts (not `0.1.0-dev` local builds).
9. Resolve the open specification decisions listed at the top of `docs/FINDINGS.md`.
