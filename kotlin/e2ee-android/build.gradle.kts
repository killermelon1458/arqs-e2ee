import org.jetbrains.kotlin.gradle.dsl.JvmTarget

// ARQS E2EE Android adapter. Built ONLY by the opt-in Android build in kotlin/android/.
plugins {
    alias(androidLibs.plugins.android.library)
    `maven-publish`
}

val localMavenRepo: File = providers.gradleProperty("arqsLocalMavenRepo").map { File(it) }
    .getOrElse(rootProject.layout.buildDirectory.dir("local-maven").get().asFile)

android {
    namespace = "us.voidpoint.arqs.e2ee.android"
    compileSdk = 36
    buildToolsVersion = "36.1.0"

    defaultConfig {
        minSdk = 26
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        consumerProguardFiles("consumer-rules.pro")
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    testOptions {
        unitTests.isIncludeAndroidResources = true
    }
    // Test kit shared by JVM (Robolectric) and instrumented tests.
    sourceSets.getByName("test").kotlin.directories += "src/sharedTest/kotlin"
    sourceSets.getByName("androidTest").kotlin.directories += "src/sharedTest/kotlin"
    // The shared language-neutral fixtures are packaged as instrumented-test assets
    // (JVM tests read them from the repository directly).
    sourceSets.getByName("androidTest").assets.directories += "../../test-vectors/v1"
    sourceSets.getByName("androidTest").assets.directories += "../../test-vectors/external/wycheproof"
    publishing {
        singleVariant("release") { withSourcesJar() }
    }
}

kotlin {
    explicitApi()
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        freeCompilerArgs.add("-Xjvm-default=all")
    }
}

dependencies {
    // Core without the JVM Tink artifact: tink-android contains the same com.google.crypto.tink
    // classes (protobuf-lite shaded) and MUST replace it on Android (duplicate classes otherwise).
    api(project(":e2ee-core")) {
        exclude(group = "com.google.crypto.tink", module = "tink")
    }
    api(androidLibs.tink.android)
    // Optional: only needed by SupportSqliteConnection (Room / androidx.sqlite users already have it).
    compileOnly(androidLibs.androidx.sqlite)

    testImplementation(androidLibs.junit4)
    testImplementation(androidLibs.robolectric)
    testImplementation(androidLibs.androidx.test.core)
    testImplementation(androidLibs.androidx.sqlite)
    testImplementation(androidLibs.androidx.sqlite.framework)
    testImplementation(androidLibs.gson)

    androidTestImplementation(androidLibs.androidx.test.core)
    androidTestImplementation(androidLibs.androidx.test.runner)
    androidTestImplementation(androidLibs.androidx.test.ext.junit)
    androidTestImplementation(androidLibs.junit4)
    androidTestImplementation(androidLibs.gson)
    androidTestImplementation(androidLibs.androidx.sqlite)
    androidTestImplementation(androidLibs.androidx.sqlite.framework)
}

publishing {
    publications {
        create<MavenPublication>("release") {
            artifactId = "arqs-e2ee-android"
            afterEvaluate { from(components["release"]) }
            pom {
                name.set("ARQS E2EE Android adapter (experimental development preview)")
                licenses { license { name.set("Apache-2.0"); url.set("https://www.apache.org/licenses/LICENSE-2.0.txt") } }
            }
        }
    }
    repositories { maven { name = "arqsLocal"; url = uri(localMavenRepo) } }
}
