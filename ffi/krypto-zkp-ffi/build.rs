// Copyright 2026 McXross
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=../uniffi-exports.map");
    if matches!(
        std::env::var("CARGO_CFG_TARGET_OS").as_deref(),
        Ok("android" | "linux")
    ) {
        let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
        let map = manifest_dir
            .join("..")
            .join("uniffi-exports.map")
            .canonicalize()
            .expect("ffi/uniffi-exports.map exists");
        println!(
            "cargo:rustc-link-arg-cdylib=-Wl,--version-script={}",
            map.display()
        );
    }
}
