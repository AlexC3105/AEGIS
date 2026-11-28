import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.kotlin.plugin.serialization")
}

// Debug-only build configuration, read from `apps/android-app/local.properties` or the
// repository root `local.properties` (both gitignored):
//
//   aegis.backend.url     default http://10.0.2.2:8080 (emulator to host loopback)
//   aegis.backend.pubkey  64 hex chars, the Ed25519 public key printed by `aegis-backend init-dev`
//   aegis.backend.kid     key id printed by `init-dev`
//   aegis.issuer          default aegis-local-dev
//
// The trust anchor is pinned here and never fetched from the server. Values that do not
// match the expected format are replaced by an empty string, so the app fails closed.
// Release builds get empty values on purpose.
val devLocalProps = Properties().apply {
    listOf(
        rootProject.file("local.properties"),
        rootProject.file("../../local.properties"),
    ).forEach { f ->
        if (f.exists()) f.inputStream().use { load(it) }
    }
}

fun devProp(key: String, default: String, pattern: Regex): String {
    val v = (devLocalProps.getProperty(key) ?: default).trim()
    return if (pattern.matches(v)) v else ""
}

val debugBackendUrl = devProp("aegis.backend.url", "http://10.0.2.2:8080", Regex("^https?://[A-Za-z0-9.:\\[\\]-]+(/[A-Za-z0-9._~/-]*)?$"))
val debugBackendPubkey = devProp("aegis.backend.pubkey", "", Regex("^[0-9a-fA-F]{64}$"))
val debugBackendKid = devProp("aegis.backend.kid", "", Regex("^[A-Za-z0-9._:-]{1,128}$"))
val debugIssuer = devProp("aegis.issuer", "aegis-local-dev", Regex("^[A-Za-z0-9._:-]{1,128}$"))
// Strict by default. A labelled demonstration build opts in with
// aegis.allowed.profiles=strict,portfolio-demo-v1 in local.properties.
val debugProfiles = devProp("aegis.allowed.profiles", "strict", Regex("^[a-z0-9,-]{1,64}$"))

// Optional, for JVM unit tests that load the host UniFFI library through JNA. The JNA
// artifact used by the app is the Android AAR, which carries no desktop native dispatch
// library, so a desktop `libjnidispatch` matching JNA 5.14.0 (native version 7.0.0) must be
// supplied from the local machine. When absent those tests are skipped.
val testJniDispatchDir: String? = devLocalProps.getProperty("aegis.test.jnidispatch.dir")

android {
    namespace = "com.aegis.mvp"
    compileSdk = 34
    ndkVersion = "27.1.12297006"

    defaultConfig {
        applicationId = "com.aegis.mvp"
        // API 30 is required by KeyGenParameterSpec.Builder.setUserAuthenticationParameters,
        // which gates every signature on a fresh OS authentication.
        minSdk = 30
        targetSdk = 34
        versionCode = 1
        versionName = "0.1.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        // The Rust .so for the uniffi cdylib is dropped into jniLibs by
        // scripts/build-uniffi-android.sh
        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
    }

    buildTypes {
        debug {
            isMinifyEnabled = false
            buildConfigField("String", "AEGIS_BACKEND_URL", "\"$debugBackendUrl\"")
            buildConfigField("String", "AEGIS_BACKEND_PUBKEY_HEX", "\"$debugBackendPubkey\"")
            buildConfigField("String", "AEGIS_BACKEND_KID", "\"$debugBackendKid\"")
            buildConfigField("String", "AEGIS_ISSUER", "\"$debugIssuer\"")
            buildConfigField("String", "AEGIS_ALLOWED_PROFILES", "\"$debugProfiles\"")
        }
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            // Empty on purpose: a release without an explicitly provisioned backend URL and
            // trust anchor fails closed. The app never carries a partner credential.
            buildConfigField("String", "AEGIS_BACKEND_URL", "\"\"")
            buildConfigField("String", "AEGIS_BACKEND_PUBKEY_HEX", "\"\"")
            buildConfigField("String", "AEGIS_BACKEND_KID", "\"\"")
            buildConfigField("String", "AEGIS_ISSUER", "\"\"")
            buildConfigField("String", "AEGIS_ALLOWED_PROFILES", "\"strict\"")
        }
    }

    sourceSets["main"].kotlin.srcDirs("src/main/kotlin")

    buildFeatures {
        compose = true
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    testOptions {
        unitTests.all { test ->
            val hostLibDir = rootProject.file("../../target/debug")
            test.systemProperty("jna.library.path", hostLibDir.absolutePath)
            val dispatch = testJniDispatchDir
            val hostLib = File(hostLibDir, "libaegis_uniffi.dylib").exists() ||
                File(hostLibDir, "libaegis_uniffi.so").exists()
            if (dispatch != null && File(dispatch).isDirectory && hostLib) {
                test.systemProperty("jna.boot.library.path", dispatch)
                test.systemProperty("aegis.host.uniffi", "true")
            } else {
                test.systemProperty("aegis.host.uniffi", "false")
            }
        }
    }
    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

dependencies {
    // Compose / AndroidX
    val composeBom = platform("androidx.compose:compose-bom:2024.09.00")
    implementation(composeBom)
    androidTestImplementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.activity:activity-compose:1.9.2")
    implementation("androidx.navigation:navigation-compose:2.8.0")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.6")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.6")
    debugImplementation("androidx.compose.ui:ui-tooling")
    debugImplementation("androidx.compose.ui:ui-test-manifest")

    // Hardware-backed key + biometric
    implementation("androidx.biometric:biometric:1.2.0-alpha05")

    // Ktor client
    implementation("io.ktor:ktor-client-core:2.3.13")
    implementation("io.ktor:ktor-client-cio:2.3.13")
    implementation("io.ktor:ktor-client-content-negotiation:2.3.13")
    implementation("io.ktor:ktor-serialization-kotlinx-json:2.3.13")
    implementation("io.ktor:ktor-client-logging:2.3.13")

    // Serialization
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.7.3")

    // uniffi runtime (generated bindings link against this)
    implementation("net.java.dev.jna:jna:5.14.0@aar")

    // Tests
    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.test.espresso:espresso-core:3.6.1")
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
}
