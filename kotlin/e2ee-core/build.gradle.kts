import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm")
    `java-library`
}

base { archivesName.set("arqs-e2ee-core") }

java {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
    withSourcesJar()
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

tasks.test {
    systemProperty("arqs.updateFixtures", System.getProperty("arqs.updateFixtures") ?: "false")
}

dependencies {
    implementation(libs.tink)
    // BouncyCastle is TEST-ONLY: independent HPKE cross-check and deterministic fixture sender.
    testImplementation(libs.bcprov)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.launcher)
    testImplementation(libs.gson)
    testImplementation(project(":e2ee-testing"))
}
