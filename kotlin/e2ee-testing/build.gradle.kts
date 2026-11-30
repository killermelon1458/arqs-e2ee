import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm")
    `java-library`
}

base { archivesName.set("arqs-e2ee-testing") }

java {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
}

kotlin {
    explicitApi()
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_11)
        freeCompilerArgs.add("-Xjvm-default=all")
    }
}
// Production bytecode targets Java 11 against the Java 11 API; tests may use newer JDK APIs
// (e.g. SunEC Ed25519 in the provider feasibility matrix) and run on the build JDK.
tasks.named<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>("compileKotlin") {
    compilerOptions.freeCompilerArgs.add("-Xjdk-release=11")
}
tasks.named<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>("compileTestKotlin") {
    compilerOptions.jvmTarget.set(JvmTarget.JVM_17)
}
tasks.named<JavaCompile>("compileTestJava") { options.release.set(17) }

dependencies {
    api(project(":e2ee-core"))
    // Test-only tooling: raw-key fixture generation/verification and deterministic HPKE (BC).
    implementation(libs.tink)
    implementation(libs.bcprov)
    implementation(libs.gson)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.launcher)
    testImplementation(libs.conscrypt.openjdk.uber)
}

// Regenerates the SCHEMA.md-conformant Kotlin fixtures in test-vectors/v1/generated/kotlin/.
tasks.register<JavaExec>("generateFixtures") {
    group = "verification"
    description = "Writes test-vectors/v1/generated/kotlin/*.json (TEST-ONLY public fixture values)"
    classpath = sourceSets["main"].runtimeClasspath
    mainClass.set("us.voidpoint.arqs.e2ee.testing.SchemaFixtures")
    args(rootDir.resolve("../test-vectors/v1/generated/kotlin").normalize().absolutePath)
}
