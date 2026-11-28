# Keep uniffi-generated classes intact — they're referenced via JNI by name.
-keep class uniffi.aegis_uniffi.** { *; }
-keep class com.aegis.mvp.crypto.** { *; }

# Keep Compose preview metadata in debug only (release strips it).
-dontwarn androidx.compose.ui.tooling.**

# ktor-client-logging references the SLF4J 1.x static binder, which no SLF4J provider
# supplies on Android. ktor falls back to its own logger, so the missing class is never
# loaded at runtime. Targeted to the one class R8 reports.
-dontwarn org.slf4j.impl.StaticLoggerBinder

# JNA resolves native callbacks, Structure fields and Native methods by name through
# reflection and JNI. The JNA Android AAR ships no consumer rules, so keep it intact,
# together with any app class that implements or extends a JNA type (UniFFI generated
# structs, callbacks and the library interface).
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keep class * extends com.sun.jna.** { *; }
# Keeping JNA whole also keeps Native$AWT, a desktop-only helper that references AWT.
# It is never called on Android.
-dontwarn java.awt.**
