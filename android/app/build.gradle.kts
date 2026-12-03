plugins { id("com.android.application"); id("org.jetbrains.kotlin.plugin.compose") }
android {
 namespace = "com.goreecloud.identity"
 compileSdk { version = release(37) { minorApiLevel = 1 } }
 defaultConfig { applicationId = "com.goreecloud.identity"; minSdk = 26; targetSdk = 36; versionCode = 1; versionName = "0.1.0-dev" }
 buildFeatures { compose = true }
 compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
}
dependencies {
 implementation(project(":gc-ui-compose"))
 implementation("androidx.activity:activity-compose:1.13.0")
 implementation("androidx.compose.ui:ui:1.13.0")
 implementation("androidx.compose.foundation:foundation:1.13.0")
 implementation("androidx.compose.material3:material3:1.5.0")
}
