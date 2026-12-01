plugins {
    kotlin("jvm") version "2.2.10" apply false
}

allprojects {
    group = "us.voidpoint.arqs"
    version = "0.2.0-dev.1"
}

subprojects {
    dependencyLocking { lockAllConfigurations() }
    tasks.withType<AbstractArchiveTask>().configureEach {
        isPreserveFileTimestamps = false
        isReproducibleFileOrder = true
    }
    tasks.withType<Test>().configureEach {
        useJUnitPlatform()
        testLogging { events("failed"); exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL }
    }
    tasks.withType<JavaCompile>().configureEach { if (name == "compileJava") options.release.set(11) }
}
