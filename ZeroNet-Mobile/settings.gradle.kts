pluginManagement {
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        // Optional local artifact mirror, used only on machines that have one at
        // <gradle home>/.m2mirror; everywhere else the next repositories serve.
        val m2Mirror = File(gradle.gradleUserHomeDir, ".m2mirror")
        if (m2Mirror.isDirectory) {
            maven {
                url = uri(m2Mirror)
                metadataSources {
                    gradleMetadata()
                    mavenPom()
                    artifact()
                }
            }
        }
        google()
        mavenCentral()
    }
}

rootProject.name = "ZeroNet"
include(":app")
