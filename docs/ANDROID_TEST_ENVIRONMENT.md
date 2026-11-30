# Reproducing the Android test environment

The pure-JVM build (`kotlin/`) needs **no** Android SDK. Only the opt-in Android build (`kotlin/android/`)
and the consumer sample (`examples/android-consumer/`) need one. Nothing in the repository hard-codes an SDK
path: the build uses `ANDROID_HOME` (or an untracked `local.properties`), and
`android.builder.sdkDownload=false`, so a missing package fails the build rather than being downloaded.

## SDK packages

| Purpose | Package (`sdkmanager` path) | Revision used | Size (approx.) |
|---|---|---|---|
| Adapter compile (`compileSdk = 36`) | `platforms;android-36` | 2 | 150 MB |
| Consumer compile (`compileSdk = 37`, like Pumping Tracker) | `platforms;android-37.0` | 2 | 160 MB |
| Both builds (`buildToolsVersion`) | `build-tools;36.1.0` | 36.1.0 | 150 MB |
| `adb` | `platform-tools` | 37.0.3 | 22 MB |
| Installing packages | `cmdline-tools;latest` | 23.0 | 170 MB |
| Emulator (device tests only) | `emulator` | 37.3.10 | 850 MB |
| minSdk device image (device tests only) | `system-images;android-26;google_apis;x86_64` | 16 | 3.2 GB |
| Current device image (device tests only) | `system-images;android-36.1;google_apis_playstore;x86_64` | 4 | 2.4 GB |

JVM/Robolectric tests need only the first four packages (~480 MB). Robolectric's `android-all` jars come from
Maven into `~/.m2/repository/org/robolectric` (~570 MB, also used by Pumping Tracker). Device tests additionally
need the emulator plus about **7.5 GB free disk per running emulator** (6 GiB userdata partition plus image),
KVM (`/dev/kvm`), and about 2 GB RAM per emulator.

## Setup on another computer

```sh
export ANDROID_HOME=$HOME/android-sdk-arqs        # any location
mkdir -p $ANDROID_HOME/cmdline-tools
# Download the Linux command-line tools zip from https://developer.android.com/studio#command-line-tools-only,
# verify its checksum against the published manifest, unzip to $ANDROID_HOME/cmdline-tools/latest
SDKM=$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager
yes | $SDKM --sdk_root=$ANDROID_HOME --licenses
$SDKM --sdk_root=$ANDROID_HOME "platforms;android-36" "platforms;android-37.0" "build-tools;36.1.0" "platform-tools"
# Device tests only:
$SDKM --sdk_root=$ANDROID_HOME "emulator" "system-images;android-26;google_apis;x86_64" \
      "system-images;android-36.1;google_apis_playstore;x86_64"
```

## JVM / Robolectric tests and artifacts

```sh
cd kotlin
./gradlew clean build --rerun-tasks                                        # pure JVM, no SDK needed
ANDROID_HOME=... ./gradlew -p android :e2ee-android:testDebugUnitTest      # 65 tests at 0d01ad6
ANDROID_HOME=... ./gradlew -p android :e2ee-android:assembleDebugAndroidTest
ANDROID_HOME=... ./gradlew -p android :e2ee-core:publishAllPublicationsToArqsLocalRepository \
                                      :e2ee-android:publishAllPublicationsToArqsLocalRepository
cd .. && ANDROID_HOME=... kotlin/gradlew -p examples/android-consumer \
    -ParqsRepository=$PWD/kotlin/android/build/local-maven :app:assembleDebug :app:assembleDebugAndroidTest
```

## Device (instrumented) tests

```sh
AVDM=$ANDROID_HOME/cmdline-tools/latest/bin/avdmanager
export ANDROID_AVD_HOME=$HOME/arqs-avd              # keep AVDs out of the shared ~/.android/avd
echo no | $AVDM create avd -n arqs_api26 -k "system-images;android-26;google_apis;x86_64" -d pixel
# Use a dedicated port so other emulators (e.g. another project's on 5560) are never targeted:
$ANDROID_HOME/emulator/emulator -avd arqs_api26 -port 5580 -no-window -no-audio -no-snapshot \
    -no-boot-anim -gpu swiftshader_indirect -memory 2048 &
ADB="$ANDROID_HOME/platform-tools/adb -s emulator-5580"
$ADB wait-for-device; until [ "$($ADB shell getprop sys.boot_completed | tr -d '\r')" = 1 ]; do sleep 2; done
$ADB install -t kotlin/e2ee-android/build/outputs/apk/androidTest/debug/*.apk   # path per AGP output
$ADB shell am instrument -w us.voidpoint.arqs.e2ee.android.test/androidx.test.runner.AndroidJUnitRunner
# Consumer sample:
$ADB install -t examples/android-consumer/app/build/outputs/apk/debug/app-debug.apk
$ADB install -t examples/android-consumer/app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
$ADB shell am instrument -w example.arqs.consumer.test/androidx.test.runner.AndroidJUnitRunner
$ADB emu kill
```

Use `adb -s <serial>` rather than `connectedAndroidTest`, which installs on every attached device. The key-
invalidation device test sets and removes a lock-screen PIN on the emulator (`locksettings`); run it only on a
dedicated test emulator. Repeat with an API 36.1 AVD (`system-images;android-36.1;google_apis_playstore;x86_64`).

On a disk-constrained machine the earlier runs placed the AVD data directory on `/dev/shm`. That needs about
6.5 GB of RAM-backed space; delete it afterwards.

## Outstanding device validation

- API 36.1 has not been rerun since the Android review fixes (AR-01..08, merged 0d01ad6).
- API levels other than 26 and 36.1, physical devices, StrongBox/hardware-backed Keystore, and R8/minified
  builds are untested. Raw results so far: `docs/validation-evidence/android/`.
