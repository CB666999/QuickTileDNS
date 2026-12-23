import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.aboutlibraries)
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
}

// Public project channel; distributors may override it or disable it with an empty property.
val updateRepository = providers.gradleProperty("updateRepository").orElse("CB666999/QuickTileDNS").get()
require(updateRepository.isEmpty() || (updateRepository.matches(Regex("[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}")) && updateRepository.substringAfter('/') !in setOf(".", ".."))) {
    "updateRepository must be a GitHub owner/repository"
}

android {
    namespace = "com.rbn.qtsettings"
    compileSdk {
        version = release(37) {
            minorApiLevel = 2
        }
    }

    defaultConfig {
        applicationId = "com.rbn.qtsettings.sparkledns"
        minSdk = 29
        targetSdk = 37
        versionCode = 75
        versionName = "2.7.17"
        buildConfigField("String", "UPDATE_REPOSITORY", "\"$updateRepository\"")

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // AGP drops comma-separated values, so the opt-in device lane uses its own key.
        testInstrumentationRunnerArguments += mapOf(
            "clearPackageData" to "true",
            "notClass" to "com.rbn.qtsettings.ScanThrottleDeviceInstrumentedTest"
        )
    }

    // Release signing is opt-in and exclusively supplied by the CI secret store.
    // Never commit a keystore or passwords to this public repository.
    val releaseStore = System.getenv("QT_RELEASE_KEYSTORE")
    val releaseStorePassword = System.getenv("QT_RELEASE_STORE_PASSWORD")
    val releaseAlias = System.getenv("QT_RELEASE_KEY_ALIAS")
    val releaseKeyPassword = System.getenv("QT_RELEASE_KEY_PASSWORD")
    val releaseSigningValues = listOf(releaseStore, releaseStorePassword, releaseAlias, releaseKeyPassword)
    require(releaseSigningValues.all { it.isNullOrBlank() } ||
        releaseSigningValues.all { !it.isNullOrBlank() }) {
        "Release signing requires all four QT_RELEASE_* environment variables"
    }
    if (releaseSigningValues.all { !it.isNullOrBlank() }) {
        signingConfigs.create("privateRelease") {
            storeFile = file(requireNotNull(releaseStore))
            storePassword = releaseStorePassword
            keyAlias = releaseAlias
            keyPassword = releaseKeyPassword
        }
    }
    buildTypes {
        release {
            if (signingConfigs.findByName("privateRelease") != null) {
                signingConfig = signingConfigs.getByName("privateRelease")
            }
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
        create("minifiedTest") {
            initWith(getByName("release"))
            signingConfig = signingConfigs.getByName("debug")
            matchingFallbacks += listOf("release")
            proguardFiles("minified-test-target-proguard-rules.pro")
        }
    }
    if (providers.gradleProperty("minifiedTests").isPresent) {
        sourceSets.getByName("androidTest").kotlin.directories.add("src/minifiedAndroidTest/java")
    }
    testBuildType = if (providers.gradleProperty("minifiedTests").isPresent) {
        "minifiedTest"
    } else {
        "debug"
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    buildFeatures {
        compose = true
        aidl = true
        buildConfig = true
    }
    lint {
        disable += "MissingTranslation"
    }
    testOptions {
        unitTests {
            isIncludeAndroidResources = true
            all {
                // Robolectric 4.17 uses SharedSecrets to initialize file descriptors on API 36.
                it.jvmArgs("--add-exports=java.base/jdk.internal.access=ALL-UNNAMED")
            }
        }
    }
}

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(25)
    }
}

kotlin {
    compilerOptions {
        jvmTarget = JvmTarget.JVM_11
    }
}

aboutLibraries {
    collect {
        configPath = file("license-config")
    }
}

dependencies {
    implementation(project(":sparkle"))
    implementation(libs.aboutlibraries.compose.core)
    implementation(libs.androidx.navigation3.runtime)
    implementation(libs.androidx.navigation3.ui)
    implementation(libs.androidx.lifecycle.viewmodel.navigation3)
    implementation(libs.kotlinx.serialization.core)
    implementation(libs.rikkax.shizuku.api)
    implementation(libs.rikkax.shizuku.provider)

    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.activity.compose)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.ui)
    implementation(libs.androidx.ui.graphics)
    implementation(libs.androidx.ui.tooling.preview)
    implementation(libs.androidx.material3)
    implementation(libs.gson)
    implementation(libs.androidx.material.icons.core)
    implementation(libs.androidx.material.icons.extended)
    testImplementation(libs.junit)
    testImplementation(libs.robolectric)
    androidTestImplementation(libs.androidx.junit)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.ui.test.junit4)
    debugImplementation(libs.androidx.ui.tooling)
    debugImplementation(libs.androidx.ui.test.manifest)
}
