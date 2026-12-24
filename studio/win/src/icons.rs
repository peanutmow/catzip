// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! The icons: twenty-one drawings, one file per icon per size, embedded.
//!
//! The files are written by a regression test from Lucide and Papirus,
//! baked white and premultiplied so one file serves the light and the dark
//! palette - the window's paint code multiplies in the colour it wants. Each file
//! is 32-bit BGRA, premultiplied, top-down, with no header, which is exactly what
//! a 32-bit DIB section wants: loading one is a copy and never a decode.
//!
//! Seven sizes on disk, so a toolbar at 48 px picks 48 at 100 %, 40 at 125 %
//! (40 px of icon inside a 60 px cell) and 64 at 200 %: an icon is drawn for the
//! pixels it lands on instead of being stretched.

/// Every icon, in the order the files are baked.
pub const ALL: [&str; 21] = [
    "add",
    "check",
    "close",
    "down",
    "drop",
    "extract_here",
    "extract_to",
    "file",
    "find",
    "folder",
    "info",
    "logo",
    "max",
    "min",
    "open",
    "repair",
    "restore",
    "test",
    "up",
    "verify",
    "view",
];

/// The toolbar's buttons, in the order they appear, as asset names.
pub const ORDER: [&str; 10] = [
    "open",
    "add",
    "extract_to",
    "extract_here",
    "view",
    "test",
    "verify",
    "info",
    "repair",
    "find",
];

/// The pixel sizes on disk.
pub const SIZES: [u32; 7] = [16, 20, 24, 32, 40, 48, 64];

/// The nearest size at least as large as `px`, so an icon is never stretched.
pub fn size_for(px: u32) -> u32 {
    SIZES
        .iter()
        .copied()
        .find(|s| *s >= px)
        .unwrap_or(SIZES[SIZES.len() - 1])
}

/// The list's two row images, in row-image order.
pub const ROWS: [&str; 2] = ["folder", "file"];

macro_rules! icon_arms {
    ($( $name:literal ),* $(,)?) => {
        /// The bytes of one icon at one size. Panics only on a name this file
        /// does not know, which is a programming error rather than a runtime
        /// condition.
        pub fn image(name: &str, px: u32) -> &'static [u8] {
            let px = size_for(px);
            match (name, px) {
                $(
                    ($name, 16) => include_bytes!(concat!("../assets/icons/", $name, "-16.bgra")),
                    ($name, 20) => include_bytes!(concat!("../assets/icons/", $name, "-20.bgra")),
                    ($name, 24) => include_bytes!(concat!("../assets/icons/", $name, "-24.bgra")),
                    ($name, 32) => include_bytes!(concat!("../assets/icons/", $name, "-32.bgra")),
                    ($name, 40) => include_bytes!(concat!("../assets/icons/", $name, "-40.bgra")),
                    ($name, 48) => include_bytes!(concat!("../assets/icons/", $name, "-48.bgra")),
                    ($name, 64) => include_bytes!(concat!("../assets/icons/", $name, "-64.bgra")),
                )*
                (other, _) => panic!("no icon named {other}"),
            }
        }
    };
}

icon_arms!(
    "add",
    "check",
    "close",
    "down",
    "drop",
    "extract_here",
    "extract_to",
    "file",
    "find",
    "folder",
    "info",
    "logo",
    "max",
    "min",
    "open",
    "repair",
    "restore",
    "test",
    "up",
    "verify",
    "view",
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_name_has_every_size() {
        for name in ALL {
            for px in SIZES {
                let bytes = image(name, px);
                assert_eq!(
                    bytes.len(),
                    (px * px * 4) as usize,
                    "{name}-{px} is a {px} pixel BGRA image"
                );
            }
        }
    }

    #[test]
    fn a_size_between_the_files_rounds_up_and_never_down() {
        assert_eq!(size_for(1), 16);
        assert_eq!(size_for(16), 16);
        assert_eq!(size_for(17), 20);
        assert_eq!(size_for(48), 48);
        assert_eq!(size_for(49), 64);
        assert_eq!(size_for(999), 64);
    }

    #[test]
    fn the_toolbar_order_names_real_icons() {
        for name in ORDER {
            assert!(ALL.contains(&name), "{name} is a button icon");
        }
        for name in ROWS {
            assert!(ALL.contains(&name), "{name} is a row icon");
        }
    }
}
