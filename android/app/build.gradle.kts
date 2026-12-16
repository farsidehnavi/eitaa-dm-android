plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("com.chaquo.python")
}

android {
    namespace = "app.eitaadm"
    compileSdk = 35

    defaultConfig {
        applicationId = "app.eitaadm"
        minSdk = 24
        targetSdk = 34
        // every CI run gets a higher number, so a new APK installs over the old one and keeps your data
        val run = (System.getenv("GITHUB_RUN_NUMBER") ?: "1").toInt()
        versionCode = run
        versionName = "1.0.$run"
        ndk { abiFilters += listOf("arm64-v8a") }  // Python 3.13 on Android has no 32-bit ARM build
    }

    signingConfigs {
        create("release") {
            val keystore = System.getenv("KEYSTORE_FILE")
            if (keystore != null) {
                storeFile = file(keystore)
                storePassword = System.getenv("KEYSTORE_PASSWORD")
                keyAlias = "eitaadm"
                keyPassword = System.getenv("KEYSTORE_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = if (System.getenv("KEYSTORE_FILE") != null) signingConfigs.getByName("release")
                            else signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}

chaquopy {
    defaultConfig {
        version = "3.13"
        pip {
            install("fastapi==0.99.1")   // old FastAPI + Pydantic 1: pure Python, no compiled Pydantic needed
            install("pydantic<2")
            install("uvicorn")
            install("requests")
            install("beautifulsoup4")
            install("cryptography")
        }
        extractPackages("fnceitaa")
    }
}
