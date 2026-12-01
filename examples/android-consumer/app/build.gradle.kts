plugins {
    id("com.android.application")
    id("com.google.devtools.ksp")
}

android {
    namespace = "example.arqs.consumer"
    compileSdk = 37
    buildToolsVersion = "36.1.0"
    defaultConfig {
        applicationId = "example.arqs.consumer"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "0.2.0-dev.2"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildTypes { getByName("release") { isMinifyEnabled = false } }
}

dependencies {
    // ---- What a consumer such as Pumping Tracker declares ------------------------------------
    implementation("us.voidpoint.arqs:arqs-e2ee-android:0.2.0-dev.2")
    // Guard: on Android, Tink must be tink-android. The adapter already excludes the JVM `tink`
    // artifact, but any other path to arqs-e2ee-core (declared directly, as here, or transitively)
    // would bring it back and fail with duplicate classes. This rule replaces it everywhere.
    implementation("us.voidpoint.arqs:arqs-e2ee-core:0.2.0-dev.2")
    modules {
        module("com.google.crypto.tink:tink") {
            replacedBy("com.google.crypto.tink:tink-android", "ARQS E2EE on Android uses tink-android (same classes)")
        }
    }
    // -------------------------------------------------------------------------------------------
    implementation("androidx.room:room-runtime:2.7.2")
    ksp("androidx.room:room-compiler:2.7.2")

    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("junit:junit:4.13.2")
}

// Fails the build if the JVM Tink artifact (or full protobuf-java) reaches the APK.
val verifyTinkAndroidOnly = tasks.register("verifyTinkAndroidOnly") {
    val runtime = configurations.named("debugRuntimeClasspath")
    doLast {
        val ids = runtime.get().incoming.resolutionResult.allComponents.map { it.id.displayName }
        ids.filter { it.startsWith("com.google.crypto.tink:") || it.startsWith("com.google.protobuf:") }.forEach { logger.lifecycle("runtime: $it") }
        check(ids.none { it.startsWith("com.google.crypto.tink:tink:") }) { "JVM tink on Android runtime classpath" }
        check(ids.none { it.startsWith("com.google.protobuf:protobuf-java:") }) { "protobuf-java on Android runtime classpath" }
        check(ids.any { it.startsWith("com.google.crypto.tink:tink-android:1.24.0") }) { "tink-android 1.24.0 missing" }
    }
}
tasks.named("preBuild") { dependsOn(verifyTinkAndroidOnly) }
