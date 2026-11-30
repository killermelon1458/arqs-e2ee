// Minimal Android consumer of the ARQS E2EE Android adapter, configured like Pumping Tracker
// (AGP 9.1.1 built-in Kotlin, KSP 2.2.10-2.0.2, Room 2.7.2, compileSdk 37, minSdk 26, targetSdk 36,
// Java 17) and resolving the adapter + core from a LOCAL MAVEN REPOSITORY LAYOUT:
//
//   (cd kotlin && ANDROID_HOME=... ./gradlew -p android publishAllPublicationsToArqsLocalRepository)
//   ANDROID_HOME=... kotlin/gradlew -p examples/android-consumer \
//       -ParqsRepository=$PWD/kotlin/android/build/local-maven :app:assembleDebug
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
        val root = providers.gradleProperty("arqsRepository").orNull
            ?: throw GradleException("Pass -ParqsRepository=<local Maven repository with us.voidpoint.arqs artifacts>")
        exclusiveContent {
            forRepository { maven { url = uri(root) } }
            filter { includeGroup("us.voidpoint.arqs") }
        }
        google()
        mavenCentral()
    }
}

rootProject.name = "ArqsE2eeAndroidConsumer"
include(":app")
