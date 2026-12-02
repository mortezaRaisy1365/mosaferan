plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}
android {
    namespace = "ir.mosaferan.app"
    compileSdk = 35
    defaultConfig {
        applicationId = "ir.mosaferan.app"
        minSdk = 23
        targetSdk = 35
        versionCode = 2
        versionName = "1.0.1"
    }
}
