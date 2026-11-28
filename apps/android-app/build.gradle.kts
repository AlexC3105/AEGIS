// Root-level build script for the AEGIS Android app.
//
// All version coordinates live here and are referenced by `app/build.gradle.kts`.
// Bumping any major version is a deliberate decision (see docs/android.md
// in repo-level documentation).

plugins {
    id("com.android.application") version "8.5.2" apply false
    id("org.jetbrains.kotlin.android") version "2.0.20" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.0.20" apply false
    id("org.jetbrains.kotlin.plugin.serialization") version "2.0.20" apply false
}
