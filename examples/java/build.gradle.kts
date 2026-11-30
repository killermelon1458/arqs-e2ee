plugins {
    java
    application
}

java {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
}

application { mainClass.set("example.JavaConsumer") }

dependencies {
    implementation(project(":e2ee-core"))
    // Test-only in-memory store and insecure key protector, explicitly selected for the example.
    implementation(project(":e2ee-testing"))
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.launcher)
}

// Compile + run the Java consumer as part of `check`.
val runJavaConsumer = tasks.register<JavaExec>("runJavaConsumer") {
    classpath = sourceSets.main.get().runtimeClasspath
    mainClass.set("example.JavaConsumer")
}
tasks.named("check") { dependsOn(runJavaConsumer) }
