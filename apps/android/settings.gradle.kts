pluginManagement { repositories { google(); mavenCentral(); gradlePluginPortal() } }
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories { google(); mavenCentral() }
}
rootProject.name = "GoreeCloudIdentity"
include(":app", ":admin")
includeBuild("../../third_party/gc-ui/android/material3-expressive") {
    dependencySubstitution {
        substitute(module("com.goreecloud.ui:android-expressive")).using(project(":gc-ui-compose"))
    }
}
