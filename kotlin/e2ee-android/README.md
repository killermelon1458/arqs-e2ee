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
    implementation("us.voidpoint.arqs:arqs-e2ee-android:0.1.0-dev")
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
| `KeystoreKeyException.Reason` | Permanent reasons: `KEY_INVALIDATED`, `KEY_MISSING`, `TAMPERED`, `MALFORMED`. Transient reasons: `USER_AUTHENTICATION_REQUIRED`, `KEYSTORE_UNAVAILABLE`. |
| `KeystorePolicy` | Defaults to **no user authentication**. The key is used once, at identity load, never per message. Options: `userAuthenticationValiditySeconds`, `unlockedDeviceRequired` (API 28+) and `preferStrongBox` (API 28+, falls back if unavailable). With auth, use `create(context, …)` so that a removed lock screen is classified as permanent (AND-03). |
| `AndroidSqliteSecurityStore` | Durable, transactional `SecurityStore` (schema v1, `arqs_e2ee_*` tables). It enforces a partial unique index so a peer has at most one ACTIVE relationship. It never uses `INSERT OR REPLACE`. It **rejects nested use**; see below. **Standalone mode:** `openStandalone(context)` stores the database at `noBackupFilesDir/arqs-e2ee/security.db` with a rollback journal and `synchronous=FULL`. |
| `SupportSqliteStores.create(db, runner)` | **Shared mode:** puts the tables in the app's `SupportSQLiteDatabase` (e.g. Room). The app supplies the `TransactionRunner`. |
| `SqliteStoreTransaction.sql` | Lets an `AcceptanceHandler` write application tables in the same transaction. |
| `AndroidE2ee` | `load` throws `IdentityLoadException(category, keyFailure)`. `initialize`. `reset` adds a durable **reset notification** (`ResetListener`, redelivered by `deliverPendingResetNotification` after a crash) and deletes the old wrapping keys. `pruneUnusedKeys`. |
| `AndroidE2eeClock` | Wall clock plus `elapsedRealtimeNanos`, in the domain `boot:<Settings.Global.BOOT_COUNT>`. Falls back to the kernel `boot_id`, otherwise null. |
| `BackupExclusion` | Runtime check of the app's backup rules against the store's files, covering Android 12+ cloud, Android 12+ device-to-device, and Android ≤11 or targetSdk < 31. |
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
- Keystore keys are never backed up. A blob restored without its key fails as `KEY_MISSING`; it is
  never regenerated.
- Check the setup at startup or in a test with `BackupExclusion.check(context, store,
  R.xml.<dataExtractionRules>, R.xml.<fullBackupContent>).isExcluded`.

Pumping Tracker currently sets `allowBackup=false` and data-extraction rules that exclude every
domain in both sections. Its `full-backup-content` file is absent, which is fine because
`allowBackup=false` covers Android ≤11.

## Explicit reset

`AndroidE2ee.reset` performs the following steps:

1. It journals the ACTIVE relationships.
2. Core `E2ee.reset` removes all old pairing, trust, replay, deferral and clock state in one
   transaction and installs a new identity under a new Keystore key.
3. It calls the `ResetListener` with the revoked relationships, so the app can schedule transport
   or route cleanup.
4. It clears the journal and deletes the old keys.

If step 3 does not complete, `deliverPendingResetNotification` redelivers the notification. Use the
same call to recover from `KEY_INVALIDATED`, `KEY_MISSING` or `TAMPERED`; the adapter never resets
automatically.
