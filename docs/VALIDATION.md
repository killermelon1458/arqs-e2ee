# Validation record — Draft Revision 4 development preview

**Status: experimental development checkpoint (`0.2.0-dev.1`, see `docs/CHECKPOINT_0.2.0-dev.1.md`). Not frozen, not audited.** Reviews below are
independent AI-assisted reviews in fresh contexts; they are not a professional security audit or a formal proof.

Recorded 2026-11-30 on `main` for Draft Revision 4 including K-07 and the fixes from the independent Rev 4
review (results below re-run after those fixes, on the commit that records this file). All results below were executed; "agent-executed" marks results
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
| Kotlin JVM build, no Android SDK | `cd kotlin && ./gradlew clean build :e2ee-cli:installDist --rerun-tasks` | rc 0; 156 tests (core 151, cli 4, testing 1), 0 failed, 0 skipped; Java consumer ran. (477986b: 133; baseline `298b1b9`: 128 — the earlier record of 129 was off by one) |
| Android adapter JVM (Robolectric) | `cd kotlin && ANDROID_HOME=<sdk> ./gradlew -p android :e2ee-android:testDebugUnitTest --rerun-tasks` | 65/65 (Rev 4, after review fixes) |
| Android build artifacts | `… -p android :e2ee-android:assembleDebugAndroidTest :e2ee-android:lintDebug` | rc 0 (Rev 4 after review fixes; APK built, not run) |
| Android instrumented, API 26 (8.0.0) | `am instrument` on emulator | agent-executed: 24/24 adapter + consumer RoomIntegrationTest 1/1 (after review fixes; **before Rev 4**, not rerun) |
| Android instrumented, API 36.1 | `am instrument` on emulator | agent-executed **before** the AR fixes: 24/24 + corpus; not rerun after them or after Rev 4 |

Raw device output: `docs/validation-evidence/android/`. Reproduction: `docs/ANDROID_TEST_ENVIRONMENT.md`.
| On-device corpus (API 26 and 36.1) | instrumented corpus runner | agent-executed on the **Rev 3** corpus: key-validation 946/0, valid 98/0, negative envelopes/artifacts/text 105/233/28, 0 failed |
| Python suite | `cd python && .venv/bin/python -m pytest` | 1349 passed (Rev 4 after K-07 and review fixes; 1325 at 477986b) |
| Kotlin `verify-vectors` | spec corpus / generated/kotlin / generated/python | 973 / 95 / 89 passed, 0 failed (Rev 4 corpus, after review fixes) |
| Python `verify-vectors` | spec corpus / generated/kotlin / generated/python | 1824 / 385 / 384 passed, 0 failed (Rev 4 corpus, after review fixes) |
| Cross-language harness | `python3 interop/harness.py --a <kotlin cli> --b <python cli>` | 40/40 scenarios in each direction (Kotlin→Python and Python→Kotlin), 420 CLI invocations each (after review fixes) |
| Spec corpus generator | `test-vectors/generator/gen_fixtures.py` (pinned `requirements.txt`) | reproduced the committed Rev 3 corpus byte-for-byte before the Rev 4 change |
| Spec corpus verifier | `test-vectors/generator/verify_fixtures.py` | 415 checks, 17 unknown-relationship cases re-derived from §8.2.1, rc 0 (Rev 4 corpus) |
| CDDL (Appendix A) | `spec/cddl/validate.py` | Ruby cddl 0.12.14: 294/296 agree; cddl-rs 0.10.7: 269/296 (27 known tool defects, 3 crashes); no grammar defect. The 2 Ruby disagreements are confirmed tool behaviour (`spec/cddl/repro/ruby_numeric_literal.py`, `spec/cddl/README.md`) |
| Vendored vectors | `sha256sum -c` in `test-vectors/external` | OK |

Published vectors exercised: RFC 9180 (CFRG JSON, suite 0x20/1/2), RFC 8032 §7.1 and `sign.input`, Wycheproof
x25519 (518) and ed25519 (210), ed25519-speccheck (12), plus the profile-specific corpus `key-validation.json`.

## Reviews

1. Spec + Kotlin core (round 1): no critical/high; KR-R1..R7 fixed (K-19..K-27); KR-R8 normative, resolved in Draft Revision 4.
2. Python (round 1): no critical/high; PYR-F1..F8 fixed (PY-F31..F41).
3. Android adapter (round 2): no critical/high; AR-01..AR-08 fixed (AND-14..AND-21).
4. Draft Revision 4 (`298b1b9..6e31ae7`), two fresh-context reviews (spec + Kotlin; Python + consistency):
   no critical/high; one medium race in each library (PR4-01 Python, PR4-08 Kotlin: an early message could be
   lost if pairing completed during classification) and low/info items, all fixed or clarified with tests
   that fail on the reviewed code; one normative question (KR4-02/PR4-07) awaiting approval; one test gap
   (PR4-09). Reports: `docs/reviews/`. The fixes themselves have not had a further independent review.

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
8. Consume published, versioned artifacts (not local development checkpoints such as `0.2.0-dev.1`).
9. Resolve the remaining open specification decision (KR4-02/PR4-07, deadline clock for deferral entries awaiting reprocess) listed in `docs/FINDINGS.md`; K-07 is resolved.
10. Rerun device tests (API 26 and 36.1) on the Revision 4 code and corpus.
