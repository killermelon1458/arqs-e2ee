# Experimental development checkpoint `0.2.0-dev.2` (Draft Revision 5, V1 review checkpoint)

**Status: experimental development checkpoint and fixed, feature-complete V1 review checkpoint. Not a
stable release, not audited, no packages published.** The artifacts below are built locally from the
tagged source. Suitable for development integration by a consumer that pins these
exact coordinates and checksums (for example Pumping Tracker's debug-only secure preview), not for
production.

| Item | Value |
|---|---|
| Specification | `docs/PROTOCOL_V1.md` Draft Revision 5 (wire format, identifiers, algorithms and pairing steps unchanged since Revision 2) |
| Scope | V1 feature scope frozen: `docs/SCOPE.md` |
| Source | tag `checkpoint/0.2.0-dev.2` (the commit that adds this file); library sources identical to `32ae8f9` |
| Kotlin/JVM core | `us.voidpoint.arqs:arqs-e2ee-core:0.2.0-dev.2` |
| Android adapter | `us.voidpoint.arqs:arqs-e2ee-android:0.2.0-dev.2` (minSdk 26, compileSdk 36) |
| Python | `arqs_e2ee-0.2.0.dev2-py3-none-any.whl` |
| Previous checkpoint | `0.2.0-dev.1` (`checkpoint/0.2.0-dev.1`, `63da126`); Pumping Tracker currently pins `0.1.0-dev` (`3130f17`) |

## Artifact checksums (SHA-256)

Built twice from clean `git archive` exports of `32ae8f9` on 2026-12-01; both builds were byte-identical.

```
30056e9f9819862b11e34139d6005273671e8a20f5a01d9fb071fc5b9c099750  us/voidpoint/arqs/arqs-e2ee-android/0.2.0-dev.2/arqs-e2ee-android-0.2.0-dev.2.aar
9ee2d4389b1b68887586d78e41002bab22c4c251cfb6e4d74ceaa7f0738f684d  us/voidpoint/arqs/arqs-e2ee-android/0.2.0-dev.2/arqs-e2ee-android-0.2.0-dev.2.module
28944eed2105f3061e49876a965ed07004844557d02cc7d9a99ac95fddb119bb  us/voidpoint/arqs/arqs-e2ee-android/0.2.0-dev.2/arqs-e2ee-android-0.2.0-dev.2.pom
7faa4362ec5abb99b2e5970fc236e33db6756ce9427ff65a8bdee15b16804b4a  us/voidpoint/arqs/arqs-e2ee-android/0.2.0-dev.2/arqs-e2ee-android-0.2.0-dev.2-sources.jar
9d543eab5dd20c2d6172e960a1bbf097176b976cdda5d60e76b3431f3f9e7edc  us/voidpoint/arqs/arqs-e2ee-core/0.2.0-dev.2/arqs-e2ee-core-0.2.0-dev.2.jar
05f41d76fb63d5892bdb44c35bcceb500daf90cc7b0e65a893f95a8db5f1dbb6  us/voidpoint/arqs/arqs-e2ee-core/0.2.0-dev.2/arqs-e2ee-core-0.2.0-dev.2.module
88f7990417d34e1b3d2ef8809e1b1bced9551737b1998da1e3d4334d38c6a279  us/voidpoint/arqs/arqs-e2ee-core/0.2.0-dev.2/arqs-e2ee-core-0.2.0-dev.2.pom
47541f2441f1ebc9e836bd885e863604aaa12b5bdd5bdb77e8232daa43318745  us/voidpoint/arqs/arqs-e2ee-core/0.2.0-dev.2/arqs-e2ee-core-0.2.0-dev.2-sources.jar
541ac094cad0d27294807b03e5a00ffaab507f4cb3ef329c3b85ddbd76135adf  arqs_e2ee-0.2.0.dev2-py3-none-any.whl
```

The checksums hold for the toolchain below. A consumer building with another JDK, AGP or SDK (for
example a compile-SDK override) must record the checksums of its own build together with the source tag.

## Reproduction

```sh
git checkout checkpoint/0.2.0-dev.2
# Kotlin core + Android adapter into a local Maven layout (no network publication):
cd kotlin && ANDROID_HOME=<sdk with platforms;android-36 and build-tools;36.1.0> \
  ./gradlew -p android clean publishAllPublicationsToArqsLocalRepository -ParqsLocalMavenRepo=<dir>
# Python wheel (offline, reproducible timestamp; system CPython 3.12.3 with setuptools 68.1.2):
cd python && SOURCE_DATE_EPOCH=1798675200 python3 -m pip wheel . --no-deps --no-build-isolation --no-index -w <dir>
```

Toolchain used: OpenJDK 21.0.13.1, Gradle 9.3.1 (wrapper), Kotlin 2.2.10, AGP 9.1.1, Android platform 36,
build-tools 36.1.0, Tink / tink-android 1.24.0, CPython 3.12.3 with setuptools 68.1.2. Runtime
dependencies are pinned by Gradle dependency locking (`*.lockfile`) and `python/pyproject.toml`
(`cryptography==50.0.2`, `PyNaCl==1.6.2`). Archive tasks use fixed timestamps and file order.

## Validation at this checkpoint

All non-emulator checks, executed on the Revision 5 code (details: `docs/VALIDATION.md`):

| Check | Result |
|---|---|
| Kotlin JVM clean build | 197 tests, 0 failed (core 192, cli 4, testing 1); Java consumer ran |
| Python suite | 1391 tests, 0 failed, 0 skipped |
| Shared state-transition scenarios | 26/26 in Kotlin and in Python (263 steps) |
| `verify-vectors` spec / gen-kotlin / gen-python | Kotlin 973 / 95 / 89, Python 1824 / 385 / 384, 0 failed |
| Interop harness | 20/20 scenarios in each direction (40/40 scenario executions, 420 CLI invocations in total) |
| Android Robolectric | 66/66; androidTest APK assembly and lint rc 0 |
| Fixture verifier | 416 checks, rc 0 |
| CDDL | Ruby 294/296, Rust 269/296 (all 29 disagreements explained per instance in `spec/cddl/README.md`) |
| Vendored vector checksums | OK |

**Not re-run on Revision 4 or 5: Android instrumented/device tests (API 26 and 36.1).** Deferred until a
machine with enough storage is used for emulators (`docs/ANDROID_TEST_ENVIRONMENT.md`).

## Consumer-visible changes since `0.2.0-dev.1`

No wire-format, identifier, algorithm, pairing-step or public API removal.

- **Deferral clock (§8.2 rule 7).** Deferred entries are bounded by same-domain monotonic time as well
  as the wall clock. A forward wall-clock jump reported unreliable no longer drops an early message
  awaiting reprocess; a wall clock that was ahead at first receipt and later corrected no longer keeps
  an entry (and its quota slot) beyond the holding period; after a restart with an unusable wall clock,
  entries are discarded.
- **Persisted schema changes (automatic migration on open; downgrade unsupported).** Android
  `AndroidSqliteSecurityStore` schema 2 → 3 (`arqs_e2ee_deferral` gains `mono_domain`,
  `mono_receipt_ns`; `SCHEMA_VERSION` is now 3); Python SQLite store schema 1 → 2 (`deferred` gains
  the same two columns). Existing entries get no anchor and follow the wall-clock rule. A store opened
  by this version cannot be opened by `0.2.0-dev.1` or older. In shared-database mode (for example
  `SupportSqliteStores.create` on an app's Room database) the migration runs when the store is created
  and alters only the `arqs_e2ee_*` tables.
- **Storage SPI.** `DeferralRecord` has two new properties, `monotonicDomain` and
  `monotonicReceiptNanos` (constructor parameters with defaults; `@JvmOverloads`, so existing callers
  compile). A custom `SecurityStore` implementation must persist and return them; one that drops them
  stays safe but loses monotonic evidence (entries then follow the wall-clock rule, and are discarded
  while the wall clock is unusable).
- **Test support.** `FileSecurityStore`'s test-only format is now version 2 (version 1 still readable).

## Outstanding qualification requirements

- Independent review of the Revision 4 fixes and Revision 5 changes (prepared: `docs/REVIEW_GUIDE.md`);
  no professional security audit has been performed.
- Android instrumented tests on Revision 5 (API 26 and 36.1), including the schema migration on device;
  physical devices; intermediate API levels; minified (R8) builds.
- Consumer gates in `docs/VALIDATION.md` (Room transaction integration, durability settings, backup
  exclusion, key-loss handling, ARQS carrier custody and packet budget).
- Repository license not yet chosen (all rights reserved until a license file is added).
