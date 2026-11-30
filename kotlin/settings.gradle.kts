pluginManagement {
    repositories {
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories { mavenCentral() }
}

rootProject.name = "arqs-e2ee"

include(":e2ee-core", ":e2ee-testing", ":e2ee-cli", ":example-java")
project(":example-java").projectDir = file("../examples/java")
