plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}
// The address that the first page suggests. Whoever runs a GoreeCloud sets their own when
// building: -PidentityServer=identity.example.org. Without it people type it once.
val identityServer = providers.gradleProperty("identityServer").getOrElse("")
require(Regex("[A-Za-z0-9.:-]{0,255}").matches(identityServer)) { "identityServer is a host name" }

android {
    namespace = "com.goreecloud.identity"
    compileSdk { version = release(37) { minorApiLevel = 1 } }
    defaultConfig {
        applicationId = "com.goreecloud.identity"
        minSdk = 26
        targetSdk = 36
        versionCode = 4
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        versionName = "0.4.0-dev"
        buildConfigField("String", "DEFAULT_SERVER", "\"$identityServer\"")
    }
    // The invented server is for the tests and for looking at the screens. It is in no release.
    sourceSets {
        getByName("main") { kotlin.directories += "../common/java"; res.directories += "../common/res" }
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
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20250517")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
}
