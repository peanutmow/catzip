//! The toolbar's icons and the list's row images: twelve drawings, one file per
//! icon per size, embedded.
//!
//! The files are written by `a regression test`, which draws each icon at eight
//! times the size and filters it down, so a 16 px icon has clean edges without a
//! hand-made bitmap; `python studio/win/a regression test` reproduces them from
//! the script in this repository. Each file is 32-bit BGRA, premultiplied,
//! top-down, with no header - exactly what a 32-bit DIB section wants - so loading
//! one is a copy and never a decode.
//!
//! Seven sizes on disk, so a toolbar at 32 px picks 32 at 100 %, 40 at 125 %, 48 at
//! 150 % and 64 at 200 %: an icon is drawn for the pixels it lands on instead of
//! being stretched.

/// The toolbar's buttons, in the order they appear, as asset names. The last two
/// (`folder`, `file`) are the list's row images, not toolbar buttons.
pub const ORDER: [&str; 10] = ["open", "add", "extract_to", "extract_here", "view", "test", "verify", "info", "repair", "find"];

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

/// The list's two row images, in ImageList order.
pub const ROWS: [&str; 2] = ["folder", "file"];

/// The bytes of one icon at one size. Panics only on a name this file does not
/// know, which is a programming error rather than a runtime condition.
pub fn image(name: &str, px: u32) -> &'static [u8] {
    let px = size_for(px);
    match (name, px) {
        ("open", 16) => include_bytes!("../assets/icons/open-16.bgra"),
        ("open", 20) => include_bytes!("../assets/icons/open-20.bgra"),
        ("open", 24) => include_bytes!("../assets/icons/open-24.bgra"),
        ("open", 32) => include_bytes!("../assets/icons/open-32.bgra"),
        ("open", 40) => include_bytes!("../assets/icons/open-40.bgra"),
        ("open", 48) => include_bytes!("../assets/icons/open-48.bgra"),
        ("open", 64) => include_bytes!("../assets/icons/open-64.bgra"),
        ("add", 16) => include_bytes!("../assets/icons/add-16.bgra"),
        ("add", 20) => include_bytes!("../assets/icons/add-20.bgra"),
        ("add", 24) => include_bytes!("../assets/icons/add-24.bgra"),
        ("add", 32) => include_bytes!("../assets/icons/add-32.bgra"),
        ("add", 40) => include_bytes!("../assets/icons/add-40.bgra"),
        ("add", 48) => include_bytes!("../assets/icons/add-48.bgra"),
        ("add", 64) => include_bytes!("../assets/icons/add-64.bgra"),
        ("extract_to", 16) => include_bytes!("../assets/icons/extract_to-16.bgra"),
        ("extract_to", 20) => include_bytes!("../assets/icons/extract_to-20.bgra"),
        ("extract_to", 24) => include_bytes!("../assets/icons/extract_to-24.bgra"),
        ("extract_to", 32) => include_bytes!("../assets/icons/extract_to-32.bgra"),
        ("extract_to", 40) => include_bytes!("../assets/icons/extract_to-40.bgra"),
        ("extract_to", 48) => include_bytes!("../assets/icons/extract_to-48.bgra"),
        ("extract_to", 64) => include_bytes!("../assets/icons/extract_to-64.bgra"),
        ("extract_here", 16) => include_bytes!("../assets/icons/extract_here-16.bgra"),
        ("extract_here", 20) => include_bytes!("../assets/icons/extract_here-20.bgra"),
        ("extract_here", 24) => include_bytes!("../assets/icons/extract_here-24.bgra"),
        ("extract_here", 32) => include_bytes!("../assets/icons/extract_here-32.bgra"),
        ("extract_here", 40) => include_bytes!("../assets/icons/extract_here-40.bgra"),
        ("extract_here", 48) => include_bytes!("../assets/icons/extract_here-48.bgra"),
        ("extract_here", 64) => include_bytes!("../assets/icons/extract_here-64.bgra"),
        ("view", 16) => include_bytes!("../assets/icons/view-16.bgra"),
        ("view", 20) => include_bytes!("../assets/icons/view-20.bgra"),
        ("view", 24) => include_bytes!("../assets/icons/view-24.bgra"),
        ("view", 32) => include_bytes!("../assets/icons/view-32.bgra"),
        ("view", 40) => include_bytes!("../assets/icons/view-40.bgra"),
        ("view", 48) => include_bytes!("../assets/icons/view-48.bgra"),
        ("view", 64) => include_bytes!("../assets/icons/view-64.bgra"),
        ("test", 16) => include_bytes!("../assets/icons/test-16.bgra"),
        ("test", 20) => include_bytes!("../assets/icons/test-20.bgra"),
        ("test", 24) => include_bytes!("../assets/icons/test-24.bgra"),
        ("test", 32) => include_bytes!("../assets/icons/test-32.bgra"),
        ("test", 40) => include_bytes!("../assets/icons/test-40.bgra"),
        ("test", 48) => include_bytes!("../assets/icons/test-48.bgra"),
        ("test", 64) => include_bytes!("../assets/icons/test-64.bgra"),
        ("verify", 16) => include_bytes!("../assets/icons/verify-16.bgra"),
        ("verify", 20) => include_bytes!("../assets/icons/verify-20.bgra"),
        ("verify", 24) => include_bytes!("../assets/icons/verify-24.bgra"),
        ("verify", 32) => include_bytes!("../assets/icons/verify-32.bgra"),
        ("verify", 40) => include_bytes!("../assets/icons/verify-40.bgra"),
        ("verify", 48) => include_bytes!("../assets/icons/verify-48.bgra"),
        ("verify", 64) => include_bytes!("../assets/icons/verify-64.bgra"),
        ("info", 16) => include_bytes!("../assets/icons/info-16.bgra"),
        ("info", 20) => include_bytes!("../assets/icons/info-20.bgra"),
        ("info", 24) => include_bytes!("../assets/icons/info-24.bgra"),
        ("info", 32) => include_bytes!("../assets/icons/info-32.bgra"),
        ("info", 40) => include_bytes!("../assets/icons/info-40.bgra"),
        ("info", 48) => include_bytes!("../assets/icons/info-48.bgra"),
        ("info", 64) => include_bytes!("../assets/icons/info-64.bgra"),
        ("repair", 16) => include_bytes!("../assets/icons/repair-16.bgra"),
        ("repair", 20) => include_bytes!("../assets/icons/repair-20.bgra"),
        ("repair", 24) => include_bytes!("../assets/icons/repair-24.bgra"),
        ("repair", 32) => include_bytes!("../assets/icons/repair-32.bgra"),
        ("repair", 40) => include_bytes!("../assets/icons/repair-40.bgra"),
        ("repair", 48) => include_bytes!("../assets/icons/repair-48.bgra"),
        ("repair", 64) => include_bytes!("../assets/icons/repair-64.bgra"),
        ("find", 16) => include_bytes!("../assets/icons/find-16.bgra"),
        ("find", 20) => include_bytes!("../assets/icons/find-20.bgra"),
        ("find", 24) => include_bytes!("../assets/icons/find-24.bgra"),
        ("find", 32) => include_bytes!("../assets/icons/find-32.bgra"),
        ("find", 40) => include_bytes!("../assets/icons/find-40.bgra"),
        ("find", 48) => include_bytes!("../assets/icons/find-48.bgra"),
        ("find", 64) => include_bytes!("../assets/icons/find-64.bgra"),
        ("folder", 16) => include_bytes!("../assets/icons/folder-16.bgra"),
        ("folder", 20) => include_bytes!("../assets/icons/folder-20.bgra"),
        ("folder", 24) => include_bytes!("../assets/icons/folder-24.bgra"),
        ("folder", 32) => include_bytes!("../assets/icons/folder-32.bgra"),
        ("folder", 40) => include_bytes!("../assets/icons/folder-40.bgra"),
        ("folder", 48) => include_bytes!("../assets/icons/folder-48.bgra"),
        ("folder", 64) => include_bytes!("../assets/icons/folder-64.bgra"),
        ("file", 16) => include_bytes!("../assets/icons/file-16.bgra"),
        ("file", 20) => include_bytes!("../assets/icons/file-20.bgra"),
        ("file", 24) => include_bytes!("../assets/icons/file-24.bgra"),
        ("file", 32) => include_bytes!("../assets/icons/file-32.bgra"),
        ("file", 40) => include_bytes!("../assets/icons/file-40.bgra"),
        ("file", 48) => include_bytes!("../assets/icons/file-48.bgra"),
        ("file", 64) => include_bytes!("../assets/icons/file-64.bgra"),
        (other, _) => panic!("no icon named {other}"),
    }
}
