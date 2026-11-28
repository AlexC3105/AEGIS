//! Thin bindgen binary so the uniffi-bindgen version is pinned to the runtime
//! `uniffi` dependency. Usage:
//!
//!   cargo run -p aegis-uniffi --bin uniffi-bindgen -- \
//!       generate --library target/debug/libaegis_uniffi.dylib \
//!       --language kotlin --out-dir apps/android-app/app/src/main/kotlin/

fn main() {
    uniffi::uniffi_bindgen_main()
}
