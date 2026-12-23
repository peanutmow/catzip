// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! Embed the application manifest.
//!
//! Two reasons, both visible: the Common Controls 6 dependency is what lets the
//! window ask for a dark menu bar on Windows 11, and the supported-OS entry stops
//! Windows from lying to `GetVersion` about which release this is. The manifest is
//! a file in this package, and the linker is told to embed it - no resource script,
//! no build dependency.

fn main() {
    println!("cargo:rerun-if-changed=cat-manager.manifest");
    println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
    println!("cargo:rustc-link-arg=/MANIFESTINPUT:{}", manifest_path());
}

fn manifest_path() -> String {
    let dir = std::env::var("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR");
    let mut path = dir;
    path.push(std::path::MAIN_SEPARATOR);
    path.push_str("cat-manager.manifest");
    path
}
