# Experimental development checkpoint `0.2.0-dev.1` (Draft Revision 4)

**Status: experimental development checkpoint. Not frozen, not audited, not published.** Nothing has been
pushed or uploaded to any repository; the artifacts below are built locally from this repository. Suitable
for development integration by a consumer that pins these exact coordinates and checksums (for example
Pumping Tracker's debug-only secure preview), not for production.

| Item | Value |
|---|---|
| Specification | `docs/PROTOCOL_V1.md` Draft Revision 4 (wire format, identifiers, algorithms and pairing steps unchanged since Revision 3) |
| Source | local tag `checkpoint/0.2.0-dev.1` (the commit that adds this file) |
| Kotlin/JVM core | `us.voidpoint.arqs:arqs-e2ee-core:0.2.0-dev.1` |
| Android adapter | `us.voidpoint.arqs:arqs-e2ee-android:0.2.0-dev.1` (minSdk 26, compileSdk 36) |
| Python | `arqs_e2ee-0.2.0.dev1-py3-none-any.whl` |
| Previous consumer pin | `0.1.0-dev` at `3130f17` (`checkpoint/rev3-dev-preview`); the new version number cannot be resolved by a build pinned to `0.1.0-dev` |

## Artifact checksums (SHA-256)

Built twice from clean state on 2026-11-30; both builds were byte-identical.

```
71fedea0b6183f309dea19d738e562beb3f148e8f308099c7792cf949278a513  us/voidpoint/arqs/arqs-e2ee-android/0.2.0-dev.1/arqs-e2ee-android-0.2.0-dev.1.aar
6a8a9aee3ddbc9ae52cc3d8da8dc4e177f469ba69369dd5bc7cccdd648347762  us/voidpoint/arqs/arqs-e2ee-android/0.2.0-dev.1/arqs-e2ee-android-0.2.0-dev.1.module
c257fa5000255ce50dc5f6ca207ab85c6d7935a08c872ddef946d42c5a9f1f6d  us/voidpoint/arqs/arqs-e2ee-android/0.2.0-dev.1/arqs-e2ee-android-0.2.0-dev.1.pom
ca77ccb75544521c57e7b427fe37a030b2770ec87cc21b9c2e10251bb7673dde  us/voidpoint/arqs/arqs-e2ee-android/0.2.0-dev.1/arqs-e2ee-android-0.2.0-dev.1-sources.jar
fe9d29c78a6c97686d8f8dfabc4a97ae551b6ba5e61c805791c9688461b937d7  us/voidpoint/arqs/arqs-e2ee-core/0.2.0-dev.1/arqs-e2ee-core-0.2.0-dev.1.jar
0cc3bc4139b889b0a24f739e209126e5f14d4ef3c9954583cae9c5587001ab21  us/voidpoint/arqs/arqs-e2ee-core/0.2.0-dev.1/arqs-e2ee-core-0.2.0-dev.1.module
6eaadba00bc021c5e3732c78c3d9210843d6aff33063faf6d42d4243bea98533  us/voidpoint/arqs/arqs-e2ee-core/0.2.0-dev.1/arqs-e2ee-core-0.2.0-dev.1.pom
aa2ba33a4acbdcdfacc120ccdce8e9ebc32502d22ae1689f07b394cb0b027905  us/voidpoint/arqs/arqs-e2ee-core/0.2.0-dev.1/arqs-e2ee-core-0.2.0-dev.1-sources.jar
60872e2e755afef061f684239f254048fb1ea84747a0b2ca42653c411cc0fea1  arqs_e2ee-0.2.0.dev1-py3-none-any.whl
```

The checksums hold for the toolchain below. A consumer building with another JDK, AGP or SDK (for
example a compile-SDK override) must record the checksums of its own build together with the source tag.

## Reproduction

```sh
git checkout checkpoint/0.2.0-dev.1
# Kotlin core + Android adapter into a local Maven layout (no network publication):
cd kotlin && ANDROID_HOME=<sdk with platforms;android-36> \
  ./gradlew -p android clean publishAllPublicationsToArqsLocalRepository -ParqsLocalMavenRepo=<dir>
# Python wheel (offline, reproducible timestamp):
cd python && SOURCE_DATE_EPOCH=1798675200 python3 -m pip wheel . --no-deps --no-build-isolation --no-index -w <dir>
```

Toolchain used: OpenJDK 21.0.13.1, Gradle 9.3.1 (wrapper), Kotlin 2.2.10, AGP 9.1.1, Android platform 36,
Tink / tink-android 1.24.0, CPython 3.12.3 with setuptools 68.1.2. Archive tasks are configured with fixed
timestamps and file order.

## Validation at this checkpoint

See `docs/VALIDATION.md` (all non-emulator checks re-run after the Revision 4 review fixes): Kotlin JVM
156/0, Python 1349 passed, shared vectors in both implementations with 0 failures, interop harness 20/20
scenarios in each direction (40/40 scenario executions, 420 CLI invocations in total), Robolectric 65/65, androidTest APK assembly and lint rc 0, independent fixture verifier 415
checks, CDDL validation (2 confirmed Ruby tool disagreements). **Not re-run on Revision 4: Android
instrumented/device tests (API 26 and 36.1)**; they are deferred until enough disk space or another
machine is available.

## Consumer-visible changes since `0.1.0-dev` (`3130f17`)

No wire-format, identifier, algorithm or pairing-step change; no persisted-state schema change (Kotlin store
records, Android Room schema and Python SQLite schema are unchanged), so existing state opens as before.
Behaviour changes (all in `docs/PROTOCOL_V1.md` Revision 4 changelog and `docs/FINDINGS.md`):

- Key reuse (§6.4, KR-R8): an encryption key previously held only by REVOKED peers no longer blocks pairing;
  signing keys stay reserved; comparison is across key types (Kotlin previously compared like types only).
- Explicit relationship replacement (§6.4, K-07): `PairingApproval.replacing(newPeerId, oldRelationshipId)`
  (Kotlin) / `replace_relationship_id` (Python) may name a relationship with a different peer identity.
  Behaviour unchanged; now specified. Applications must obtain explicit user confirmation of the exact old
  relationship (with its fingerprint) and warn that communication may be interrupted.
- Clock failure (§6.1, PY-F06b): EXPIRED only with same-boot monotonic evidence, otherwise CANCELLED
  (clock failure). Kotlin `listInvitations()` no longer records EXPIRED from a wall clock reported unreliable.
- Deferral custody (§8.2 rules 1–6): reprocessing decides in one transaction and re-opens an entry whose
  relationship was established meanwhile (an early message is no longer lost in that race).
- Artifact text: trimming exactly SP/HT/CR/LF is mandatory (behaviour unchanged).
- Python only: terminal deferral markers no longer keep ciphertext; `acknowledge_clock_correction` retires
  invitations only after a clock failure; new `sweep_deferred()`.

## Open items at this checkpoint

- KR4-02 / PR4-07 (low, normative): which clock bounds deferral entries awaiting reprocess when the wall
  clock is wrong — awaiting a decision (`docs/FINDINGS.md`).
- PR4-09 (low, test gap): no shared cross-implementation sequence fixtures for the Rev 4 state rules.
- Device tests on Revision 4 (API 26, 36.1); physical devices; minified (R8) builds; the consumer-specific
  gates in `docs/VALIDATION.md`.
- The Rev 4 review fixes have not themselves had a further independent review.
