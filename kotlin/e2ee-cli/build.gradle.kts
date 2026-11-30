import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm")
    application
}

base { archivesName.set("arqs-e2ee-cli") }

java {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
}

kotlin { compilerOptions { jvmTarget.set(JvmTarget.JVM_11) } }

application {
    mainClass.set("us.voidpoint.arqs.e2ee.cli.MainKt")
    applicationName = "e2ee-cli"
}

dependencies {
    // TEST-ONLY tooling: uses the insecure file store and key protector from e2ee-testing.
    implementation(project(":e2ee-testing"))
    implementation(libs.gson)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.launcher)
}
