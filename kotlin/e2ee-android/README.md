# ARQS E2EE — Android adapter (`kotlin/e2ee-android`)

**Status: experimental development preview** of the `hpke-ed25519.v1` reference adapter. It has not
been audited. Findings: [../../docs/findings/android.md](../../docs/findings/android.md).

Artifact: `us.voidpoint.arqs:arqs-e2ee-android` (AAR, namespace `us.voidpoint.arqs.e2ee.android`,
minSdk 26, Java 17 bytecode). It depends on `arqs-e2ee-core` with the JVM `tink` artifact excluded,
plus `tink-android` 1.24.0, the same pinned version as the core.

## Opt-in build (the JVM build never needs an Android SDK)

The adapter is built by a **separate Gradle build** in `kotlin/android/`. That build reuses the
unchanged core sources and writes its core outputs to `kotlin/android/build/shared/`. The pure-JVM
build in `kotlin/` does not include it and never loads AGP. To run it:

```sh
export ANDROID_HOME=/path/to/sdk        # needs platforms;android-36 and build-tools;36.1.0
cd kotlin
./gradlew -p android :e2ee-android:testDebugUnitTest          # JVM tests (Robolectric)
./gradlew -p android :e2ee-android:assembleDebugAndroidTest   # instrumented test APK
./gradlew -p android publishAllPublicationsToArqsLocalRepository  # -> android/build/local-maven
#   (-ParqsLocalMavenRepo=/dir selects another local Maven layout)
```

The toolchain matches Pumping Tracker: AGP 9.1.1 with built-in Kotlin, Kotlin 2.2.10, the Gradle
9.3.1 wrapper from `kotlin/`, compileSdk 36 (the consumer uses 37), minSdk 26, and Java 17.
`android.builder.sdkDownload=false` stops the build from modifying the SDK.

The instrumented tests run with `adb -s <serial> install -t …androidTest.apk` and then
`am instrument -w us.voidpoint.arqs.e2ee.android.test/androidx.test.runner.AndroidJUnitRunner`.
**`KeyInvalidationDeviceTest` sets and then removes a lock-screen PIN. Run it only on a disposable
emulator.**

## Consumer declarations (e.g. Pumping Tracker)

```kotlin
// settings.gradle.kts
dependencyResolutionManagement { repositories {
    exclusiveContent { forRepository { maven { url = uri("<local-maven>") } }; filter { includeGroup("us.voidpoint.arqs") } }
    google(); mavenCentral()
} }
// app/build.gradle.kts
dependencies {
    implementation("us.voidpoint.arqs:arqs-e2ee-android:0.2.0-dev.2")
    // Required guard if anything else (including a direct declaration) pulls arqs-e2ee-core:
    modules { module("com.google.crypto.tink:tink") {
        replacedBy("com.google.crypto.tink:tink-android", "ARQS E2EE on Android uses tink-android") } }
    // Shared/Room mode only: Room already provides androidx.sqlite (compileOnly in the adapter).
}
```

`tink-android` shades protobuf-lite. If the JVM `tink` artifact and `protobuf-java` both reach the
APK, the build fails with duplicate classes, so the failure is never silent.
`examples/android-consumer` checks this in its `verifyTinkAndroidOnly` task.

## Components

| Class | Role |
|---|---|
| `AndroidKeystoreKeyProtector` | Core `KeyProtector`. Uses a non-exportable Keystore AES-256-GCM key, with a **new key under a random alias for each identity** (`arqs-e2ee.<namespace>.<hex>`). Keystore manages the IV. The GCM AAD is the domain, version, alias and the engine's identity-record binding. Blob format: `01‖aliasLen‖alias‖0c‖iv‖ct‖tag`. Unwrap never creates keys. Failures are `KeyUnavailableException(permanent, cause = KeystoreKeyException(reason))`. |
| `KeystoreKeyException.Reason` | Permanent reasons: `KEY_INVALIDATED`, `KEY_MISSING` (confirmed only, see below), `TAMPERED`, `MALFORMED`. Transient reasons: `USER_AUTHENTICATION_REQUIRED`, `KEY_INVALIDATION_SUSPECTED`, `KEYSTORE_UNAVAILABLE` (with `keyNotFound` for an unconfirmed missing key). |
| `KeystorePolicy` | Defaults to **no user authentication**. The key is used once, at identity load, never per message. Options: `userAuthenticationValiditySeconds`, `unlockedDeviceRequired` (API 28+; the factories throw `IllegalArgumentException` below 28 rather than ignore it, AND-20) and `preferStrongBox` (API 28+, falls back if unavailable). With auth, use `create(context, …)` so that a removed lock screen is classified as permanent (AND-03). |
| `AndroidSqliteSecurityStore` | Durable, transactional `SecurityStore` (schema v3, `arqs_e2ee_*` tables; v1 and v2 stores migrate automatically on open — v3 adds the deferral monotonic anchor, §8.2 rule 7; a migrated store cannot be opened by older versions). Every writing transaction is verified to have committed (commit token, AND-14). It enforces a partial unique index so a peer has at most one ACTIVE relationship. It never uses `INSERT OR REPLACE`. It **rejects nested use**; see below. **Standalone mode:** `openStandalone(context)` stores the database at `noBackupFilesDir/arqs-e2ee/security.db` with a rollback journal and `synchronous=FULL`. |
| `SupportSqliteStores.create(db, runner)` | **Shared mode:** puts the tables in the app's `SupportSQLiteDatabase` (e.g. Room). The app supplies the `TransactionRunner`. |
| `SqliteStoreTransaction.sql` | Lets an `AcceptanceHandler` write application tables in the same transaction. |
| `AndroidE2ee` | `load` throws `IdentityLoadException(category, keyFailure)` and confirms KEY_MISSING / escalates auth failures from persisted observations. `initialize`. `reset` adds a durable, append-only **reset notification** (`ResetListener`, redelivered by `deliverPendingResetNotification` after a crash) and deletes the old wrapping key. `pruneUnusedKeys` deletes only keys the store's key registry recorded as retired or abandoned. The store pins the protector namespace; a different namespace is refused (`INVALID_ARGUMENT`). |
| `AndroidE2eeClock` | Wall clock plus `elapsedRealtimeNanos`, in the domain `boot:<Settings.Global.BOOT_COUNT>`. Falls back to the kernel `boot_id`, otherwise null. |
| `BackupExclusion` | Runtime check of the app's backup rules against the store's files, covering Android 12+ cloud, Android 12+ device-to-device, and Android ≤11 or targetSdk < 31. Rule paths are read literally, as the platform reads them. The given resource IDs are cross-checked against the manifest where the hidden `ApplicationInfo` fields are readable (otherwise a `notes` entry). A custom `backupAgent` is reported as unverifiable. |
| `res/xml/arqs_e2ee_data_extraction_rules.xml`, `arqs_e2ee_full_backup_content.xml` | Exclusion rules shipped with the adapter. |

Only the AES wrapping key is in Keystore. The X25519 and Ed25519 private keys are decrypted into
process memory when the identity loads; they are **not** hardware-backed or non-exportable. On the
tested emulators the wrapping key itself was software-backed (AND-09).

## Running `acceptVerified` inside the app's Room transaction (Pumping Tracker)

```kotlin
val store = SupportSqliteStores.create(roomDb.openHelper.writableDatabase, object : TransactionRunner {
    override fun <T> runInTransaction(body: Callable<T>): T = roomDb.runInTransaction(body)
})
val protector = AndroidKeystoreKeyProtector.create(context)
val e2ee = if (E2ee.probe(store) == E2ee.IdentityStatus.ABSENT)
    AndroidE2ee.initialize(store, protector, ApplicationContext.of("<app context>"), clock = AndroidE2eeClock.create(context))
else AndroidE2ee.load(store, protector, clock = AndroidE2eeClock.create(context))   // never regenerates
// receive (background thread):
val v = e2ee.open(envelope).verifiedMessage ?: return /* classified outcome */
val r = e2ee.acceptVerified(v) { _, m -> syncDao.applyRemoteOperation(m.payload()) /* Room DAO, same transaction */ }
// ACK the transport only for ACCEPTED / DUPLICATE
```

- The store opens the transaction itself through Room's `runInTransaction`. Room DAO calls made on
  that thread inside the handler join it. If the handler throws, Room's writes and the replay record
  roll back together, and the result is TRANSIENT.
- **Do not call the engine from inside your own open transaction.** On Android, a failed nested
  transaction silently rolls back the outer one, so the store throws `StoreException(UNAVAILABLE)`
  instead (AND-08).
- **Handlers must never swallow a failed nested DAO / `runInTransaction` call.** A Room `@Insert`
  (or any DAO method, or a nested `runInTransaction`) inside the handler opens a nested
  transaction. If it fails, Android marks the whole acceptance transaction failed, even if your
  handler catches the exception, and `endTransaction` then rolls everything back *silently*. The
  store detects this with a commit token: the result is TRANSIENT (`STORAGE_FAILURE`, "transaction
  silently rolled back"), not ACCEPTED, so the carrier does not ACK (AND-14). The handler is still
  wrong: let the exception propagate, or check for "already applied" with a query *before*
  writing, rather than catching a constraint failure.
- Suspending DAOs called through `runBlocking` inside the handler must run on the transaction
  thread. Verify this with Pumping Tracker's actual DAOs (see the open gates below).
- `examples/android-consumer` runs this exact pattern with Room 2.7.2 on API 26 and API 36.1.

Room ignores tables that are not its entities, so it does not touch `arqs_e2ee_*` tables. A Room
migration may also call `AndroidSqliteSecurityStore.schemaStatements()`.

## Backup and device transfer

A library cannot set `<application>` attributes without overriding the app, so the adapter's
manifest sets none. **Merging:** the app's manifest references *its own* rules files, and the app
copies the adapter's `<exclude>` lines into them. Rules files cannot include each other, and the
manifest merger would otherwise need `tools:replace`.

- **Standalone mode:** exclude `domain="root" path="no_backup/arqs-e2ee"` in both `<cloud-backup>`
  and `<device-transfer>` (Android 12+), and in `full-backup-content` (Android ≤11).
- **Shared mode:** additionally exclude the whole app database, `domain="database" path="<db>"`,
  in all three places. This also excludes the app's own data in that file.
- On Android 12+, `allowBackup="false"` **does not** disable device-to-device transfer. A
  `<device-transfer>` exclusion is mandatory (AND-07).
- Keystore keys are never backed up. A blob restored without its key fails as `KEY_MISSING` once
  confirmed (see below); it is never regenerated.
- In shared mode, also exclude `<db>-shm`. The platform extends a `database` rule to `-journal` and
  `-wal` only (verified in `FullBackup.BackupScheme` for API 26 and 31). Rule paths are matched
  literally: spaces are not trimmed, and a path containing `..` or `//` is skipped by the platform
  (AND-21).
- Check the setup at startup or in a test with `BackupExclusion.check(context, store,
  R.xml.<dataExtractionRules>, R.xml.<fullBackupContent>).isExcluded`.

Pumping Tracker currently sets `allowBackup=false` and data-extraction rules that exclude every
domain in both sections. Its `full-backup-content` file is absent, which is fine because
`allowBackup=false` covers Android ≤11.

## Explicit reset

`AndroidE2ee.reset` performs the following steps:

1. It records a new wrapping-key alias as PENDING in the store's key registry, then generates the key.
2. Core `E2ee.reset` removes all old pairing, trust, replay, deferral and clock state in one
   transaction and installs the new identity. **In that same transaction** the new alias becomes
   ACTIVE, the old one RETIRED, and a reset notice (old identity, new identity, previously ACTIVE
   relationships) is appended to the journal.
3. It calls the `ResetListener` with the revoked relationships, so the app can schedule transport
   or route cleanup, and then deletes that notice.
4. It deletes RETIRED keys (and PENDING keys at least `PENDING_KEY_ABANDON_MILLIS` old that never committed).

If step 3 does not complete, call `deliverPendingResetNotification` at startup. It redelivers
every pending notice, oldest first; a later reset never overwrites an earlier notice (AND-15).
Initialize, reset and prune are serialized per namespace within the process. Across processes,
the key registry ensures that a key is deleted only if this store retired or abandoned it (AND-16).

## Key-loss confirmation (do not reset on the first failure)

A Keystore lookup that returns nothing is not proof that the key is gone: API 26 keystore and
keystore2 can report daemon errors as "not found". `AndroidE2ee.load` therefore reports it as
transient `KEYSTORE_UNAVAILABLE` with `keyNotFound = true`, and records the observation in the
store. It reports permanent `KEY_MISSING` only after `KEY_MISSING_OBSERVATIONS` (3) observations
spanning at least `KEY_MISSING_MIN_SPAN_MILLIS` (10 minutes). The count survives process restarts,
and a successful load clears it (AND-17). With the optional auth policy, `USER_AUTHENTICATION_REQUIRED`
observed while the device is unlocked escalates to `KEY_INVALIDATION_SUSPECTED` after
`AUTH_SUSPECT_OBSERVATIONS` (5) observations spanning 10 minutes. This reason is still transient:
stop silent retries, ask the user to authenticate, and offer a reset only if loading still fails
afterwards (AND-18).

**Apps must not reset on the first `KEY_MISSING`-like failure.** Reset only on a confirmed
permanent reason (`KEY_INVALIDATED`, confirmed `KEY_MISSING`, `TAMPERED`, `MALFORMED`) and only
with the user's consent; the adapter never resets automatically. Use the same
`AndroidE2ee.load` path: calling core `E2ee.load` directly never confirms a missing key.
