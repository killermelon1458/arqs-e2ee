// Root of the opt-in Android build. Mirrors the JVM root conventions (kotlin/build.gradle.kts)
// for the reused core projects and adds local Maven publishing for core + adapter.
plugins {
    alias(androidLibs.plugins.kotlin.jvm) apply false
    alias(androidLibs.plugins.android.library) apply false
}

/** Local Maven repository layout consumed by examples/android-consumer (override with -ParqsLocalMavenRepo=DIR). */
val localMavenRepo: File = providers.gradleProperty("arqsLocalMavenRepo").map { File(it) }
    .getOrElse(layout.buildDirectory.dir("local-maven").get().asFile)

allprojects {
    group = "us.voidpoint.arqs"
    version = "0.2.0-dev.2"
}

subprojects {
    // Reused JVM projects get their own build directory here; the JVM build keeps kotlin/<module>/build.
    if (name == "e2ee-core" || name == "e2ee-testing") {
        layout.buildDirectory.set(rootProject.layout.buildDirectory.dir("shared/$name"))
    }
    tasks.withType<AbstractArchiveTask>().configureEach {
        isPreserveFileTimestamps = false
        isReproducibleFileOrder = true
    }
    tasks.withType<JavaCompile>().configureEach { if (project.name != "e2ee-android" && name == "compileJava") options.release.set(11) }
    tasks.withType<Test>().configureEach {
        if (project.name != "e2ee-android") useJUnitPlatform()
        testLogging { events("failed"); exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL }
    }
}

project(":e2ee-core") {
    apply(plugin = "maven-publish")
    afterEvaluate {
        extensions.configure<PublishingExtension> {
            publications.create<MavenPublication>("core") {
                artifactId = "arqs-e2ee-core"
                from(components["java"])
                pom {
                    name.set("ARQS E2EE core (experimental development preview)")
                    licenses { license { name.set("Apache-2.0"); url.set("https://www.apache.org/licenses/LICENSE-2.0.txt") } }
                }
            }
            repositories { maven { name = "arqsLocal"; url = uri(localMavenRepo) } }
        }
    }
}
