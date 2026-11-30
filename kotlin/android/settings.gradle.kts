// OPT-IN Android build for the ARQS E2EE Android adapter (kotlin/e2ee-android).
//
// This is a SEPARATE Gradle build so that the pure-JVM build in kotlin/ (settings.gradle.kts)
// never needs the Android Gradle Plugin or an Android SDK. It reuses the unchanged core sources
// (../e2ee-core, plus ../e2ee-testing only because the core test classpath references it) with a
// separate build directory, so both builds can coexist. Run it explicitly:
//
//   ANDROID_HOME=/path/to/sdk ../gradlew -p . :e2ee-android:check
//
// See kotlin/e2ee-android/README.md.
pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
    versionCatalogs {
        // Shared JVM catalog (unchanged) and an Android-only catalog.
        create("libs") { from(files("../gradle/libs.versions.toml")) }
        create("androidLibs") { from(files("gradle/android.versions.toml")) }
    }
}

rootProject.name = "arqs-e2ee-android-build"

include(":e2ee-core", ":e2ee-testing", ":e2ee-android")
project(":e2ee-core").projectDir = file("../e2ee-core")
project(":e2ee-testing").projectDir = file("../e2ee-testing")
project(":e2ee-android").projectDir = file("../e2ee-android")
