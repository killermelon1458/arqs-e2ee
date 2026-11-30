# Android consumer sample (local Maven layout)

This minimal app shows how Pumping Tracker would consume the adapter without touching Pumping
Tracker itself. Its toolchain matches Pumping Tracker's: AGP 9.1.1 with built-in Kotlin, KSP
2.2.10-2.0.2, Room 2.7.2, compileSdk 37, buildTools 36.1.0, minSdk 26, targetSdk 36, and Java 17.
It resolves `us.voidpoint.arqs:*` only from a local Maven repository (`exclusiveContent`), as
Pumping Tracker does.

```sh
export ANDROID_HOME=/path/to/sdk   # platforms;android-37.0 (app) + android-36 (adapter), build-tools;36.1.0
(cd kotlin && ./gradlew -p android :e2ee-core:publishAllPublicationsToArqsLocalRepository :e2ee-android:publishAllPublicationsToArqsLocalRepository)
kotlin/gradlew -p examples/android-consumer -ParqsRepository=$PWD/kotlin/android/build/local-maven :app:assembleDebug :app:assembleDebugAndroidTest
```

- `verifyTinkAndroidOnly` runs before every build. It fails if the JVM `tink` artifact or
  `protobuf-java` reaches the runtime classpath. The app deliberately declares `arqs-e2ee-core`
  directly to exercise the `replacedBy` guard.
- `SecureSync` keeps the security tables in the app's Room database. Its transaction boundary is
  `RoomDatabase.runInTransaction`, and the `AcceptanceHandler` writes a Room entity through a DAO.
- `RoomIntegrationTest` (instrumented) covers the following:
  - pairing;
  - a Room write that fails inside the acceptance transaction, which rolls back the replay record
    (TRANSIENT);
  - ACCEPTED, then DUPLICATE;
  - restart and reload;
  - `BackupExclusion.check` (through `SecureSync.backupReport`) of the real `consumer.db` and its
    `-journal`, `-wal` and `-shm` siblings against the rules the manifest declares;
  - a reset whose listener fails, then `SecureSync.open` redelivering the notification
    (`deliverPendingResetNotification`).
- The manifest uses `allowBackup=false` plus the app's own rules files, which merge the adapter's
  exclusions with the Room database. `consumer.db-shm` needs its own rule, because the platform
  extends a database rule to `-journal` and `-wal` only.
- `SecureSync.open` calls `AndroidE2ee.deliverPendingResetNotification` before loading, so an
  interrupted reset still triggers transport cleanup.
