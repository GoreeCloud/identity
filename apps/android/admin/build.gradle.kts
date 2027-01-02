plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}
// The address of Identity Admin that the first page suggests. Whoever runs a GoreeCloud sets their own when
// building: -PidentityAdmin=identity-admin.example.org. Without it people type it once.
val identityAdmin = providers.gradleProperty("identityAdmin").getOrElse("")
require(Regex("[A-Za-z0-9.:-]{0,255}").matches(identityAdmin)) { "identityAdmin is a host name" }

android {
    namespace = "com.goreecloud.identity.admin"
    compileSdk { version = release(37) { minorApiLevel = 1 } }
    defaultConfig {
        applicationId = "com.goreecloud.identity.admin"
        // From Android 14 on, Android itself asks for passkeys, and the app needs no part from Google.
        minSdk = 34
        targetSdk = 36
        versionCode = 2
        versionName = "0.2.0-dev"
        buildConfigField("String", "DEFAULT_SERVER", "\"$identityAdmin\"")
    }
    sourceSets {
        getByName("main") { kotlin.directories += "../common/java"; res.directories += "../common/res" }
        // The invented office is for the tests and for looking at the screens. It is in no release.
        getByName("debug") { kotlin.directories += "src/shared" }
    }
    buildFeatures { compose = true; buildConfig = true }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}
dependencies {
    implementation("com.goreecloud.ui:android-expressive:0.0.0")
    implementation("androidx.core:core:1.19.0")
    implementation("androidx.lifecycle:lifecycle-viewmodel:2.11.0")
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.compose.ui:ui:1.13.0")
    implementation("androidx.compose.foundation:foundation:1.13.0")
    implementation("androidx.compose.material3:material3:1.5.0")
    implementation("androidx.credentials:credentials:1.6.0")
    // Keep the transitive Fragment runtime compatible with Activity Result permission requests.
    implementation("androidx.fragment:fragment:1.9.2")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20250517")
}
