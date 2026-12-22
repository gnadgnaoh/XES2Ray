pluginManagement {
    // Google's copy of Maven Central, which itself often turns away the computers of GitHub.
    val centralMirror = "https://maven-central.storage-download.googleapis.com/maven2/"
    extra["centralMirror"] = centralMirror
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        maven(centralMirror)
        mavenCentral()
        gradlePluginPortal()
    }
}

val centralMirror: String by extra

dependencyResolutionManagement {
    repositoriesMode = RepositoriesMode.FAIL_ON_PROJECT_REPOS
    repositories {
        google()
        maven(centralMirror)
        mavenCentral()
    }
}

rootProject.name = "XES2Ray"

include(":core", ":app")
