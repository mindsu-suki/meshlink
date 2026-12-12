plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val defaultServerUrlProp = (project.findProperty("defaultServerUrl") as String?)
    ?: System.getenv("MESHLINK_DEFAULT_SERVER_URL")
    ?: ""

fun escapeBuildConfig(v: String): String =
    v.replace("\\", "\\\\").replace("\"", "\\\"")

android {
    namespace = "com.meshlink.app"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.meshlink.app"
        minSdk = 24
        targetSdk = 34
        versionCode = 3
        versionName = "1.0.2"

        buildConfigField(
            "String",
            "DEFAULT_SERVER_URL",
            "\"${escapeBuildConfig(defaultServerUrlProp.trim().ifBlank { "https://p2p.yiruia.cn" })}\""
        )
    }

    signingConfigs {
        val ksPath = System.getenv("KEYSTORE_PATH")
        if (!ksPath.isNullOrBlank() && file(ksPath).exists()) {
            create("release") {
                storeFile = file(ksPath)
                storePassword = System.getenv("KEYSTORE_PASSWORD") ?: ""
                keyAlias = System.getenv("KEY_ALIAS") ?: "meshlink"
                keyPassword = System.getenv("KEY_PASSWORD") ?: ""
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            isShrinkResources = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            signingConfig = signingConfigs.findByName("release")
                ?: signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        buildConfig = true
    }

    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
    }
}

dependencies {
    implementation(files("libs/meshlink.aar"))
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
}
