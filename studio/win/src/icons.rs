//! The toolbar's icons: ten drawings, one file per icon per size, embedded.
//!
//! The files are written by `a regression test`, which draws each icon at eight
//! times the size and filters it down, so a 16 px icon has clean edges without a
//! hand-made bitmap; `python studio/win/a regression test` reproduces them from
//! the script in this repository. Each file is 32-bit BGRA, premultiplied,
//! top-down, with no header - exactly what a 32-bit DIB section wants - so loading
//! one is a copy and never a decode.
//!
//! The size chosen follows the window's DPI: 16 px at 100 %, 20 at 125 %, 24 at
//! 150 % and 32 at 200 %.

/// The toolbar's buttons, in the order they appear, as asset names.
pub const ORDER: [&str; 10] = ["open", "add", "extract_to", "extract_here", "view", "test", "verify", "info", "repair", "find"];

/// The pixel sizes on disk.
pub const SIZES: [u32; 4] = [16, 20, 24, 32];

/// The nearest size at least as large as `px`, so an icon is never stretched.
pub fn size_for(px: u32) -> u32 {
    SIZES
        .iter()
        .copied()
        .find(|s| *s >= px)
        .unwrap_or(SIZES[SIZES.len() - 1])
}

/// The bytes of one icon at one size. Panics only on a name this file does not
/// know, which is a programming error rather than a runtime condition.
pub fn image(name: &str, px: u32) -> &'static [u8] {
    let px = size_for(px);
    match (name, px) {
        ("open", 16) => include_bytes!("../assets/icons/open-16.bgra"),
        ("open", 20) => include_bytes!("../assets/icons/open-20.bgra"),
        ("open", 24) => include_bytes!("../assets/icons/open-24.bgra"),
        ("open", 32) => include_bytes!("../assets/icons/open-32.bgra"),
        ("add", 16) => include_bytes!("../assets/icons/add-16.bgra"),
        ("add", 20) => include_bytes!("../assets/icons/add-20.bgra"),
        ("add", 24) => include_bytes!("../assets/icons/add-24.bgra"),
        ("add", 32) => include_bytes!("../assets/icons/add-32.bgra"),
        ("extract_to", 16) => include_bytes!("../assets/icons/extract_to-16.bgra"),
        ("extract_to", 20) => include_bytes!("../assets/icons/extract_to-20.bgra"),
        ("extract_to", 24) => include_bytes!("../assets/icons/extract_to-24.bgra"),
        ("extract_to", 32) => include_bytes!("../assets/icons/extract_to-32.bgra"),
        ("extract_here", 16) => include_bytes!("../assets/icons/extract_here-16.bgra"),
        ("extract_here", 20) => include_bytes!("../assets/icons/extract_here-20.bgra"),
        ("extract_here", 24) => include_bytes!("../assets/icons/extract_here-24.bgra"),
        ("extract_here", 32) => include_bytes!("../assets/icons/extract_here-32.bgra"),
        ("view", 16) => include_bytes!("../assets/icons/view-16.bgra"),
        ("view", 20) => include_bytes!("../assets/icons/view-20.bgra"),
        ("view", 24) => include_bytes!("../assets/icons/view-24.bgra"),
        ("view", 32) => include_bytes!("../assets/icons/view-32.bgra"),
        ("test", 16) => include_bytes!("../assets/icons/test-16.bgra"),
        ("test", 20) => include_bytes!("../assets/icons/test-20.bgra"),
        ("test", 24) => include_bytes!("../assets/icons/test-24.bgra"),
        ("test", 32) => include_bytes!("../assets/icons/test-32.bgra"),
        ("verify", 16) => include_bytes!("../assets/icons/verify-16.bgra"),
        ("verify", 20) => include_bytes!("../assets/icons/verify-20.bgra"),
        ("verify", 24) => include_bytes!("../assets/icons/verify-24.bgra"),
        ("verify", 32) => include_bytes!("../assets/icons/verify-32.bgra"),
        ("info", 16) => include_bytes!("../assets/icons/info-16.bgra"),
        ("info", 20) => include_bytes!("../assets/icons/info-20.bgra"),
        ("info", 24) => include_bytes!("../assets/icons/info-24.bgra"),
        ("info", 32) => include_bytes!("../assets/icons/info-32.bgra"),
        ("repair", 16) => include_bytes!("../assets/icons/repair-16.bgra"),
        ("repair", 20) => include_bytes!("../assets/icons/repair-20.bgra"),
        ("repair", 24) => include_bytes!("../assets/icons/repair-24.bgra"),
        ("repair", 32) => include_bytes!("../assets/icons/repair-32.bgra"),
        ("find", 16) => include_bytes!("../assets/icons/find-16.bgra"),
        ("find", 20) => include_bytes!("../assets/icons/find-20.bgra"),
        ("find", 24) => include_bytes!("../assets/icons/find-24.bgra"),
        ("find", 32) => include_bytes!("../assets/icons/find-32.bgra"),
        (other, _) => panic!("no icon named {other}"),
    }
}
