plugins {
    id("com.android.application")
}

android {
    namespace = "de.cwrau.gatekeeper"
    compileSdk = 36
    buildToolsVersion = "36.0.0"

    defaultConfig {
        applicationId = "de.cwrau.gatekeeper"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
    }

    buildTypes {
        debug {
            applicationIdSuffix = ".debug"
            buildConfigField("boolean", "ALLOW_CONNECT_OVERRIDE", "true")
        }
        release {
            isMinifyEnabled = false
            buildConfigField("boolean", "ALLOW_CONNECT_OVERRIDE", "false")
        }
    }

    buildFeatures {
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    testOptions {
        unitTests.isReturnDefaultValues = false
    }

    lint {
        abortOnError = true
        warningsAsErrors = false
    }
}

dependencies {
    implementation("androidx.browser:browser:1.10.0")
    implementation("org.unifiedpush.android:connector:3.3.6")
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
    implementation("com.google.crypto.tink:tink:1.24.0")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20261213")
}
