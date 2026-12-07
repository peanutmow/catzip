//! Path validation: an archive is untrusted input, and a member path is an
//! instruction to write a file.
//!
//! The rules are the union of what the earlier format, CAT and the original engine reject: absolute paths,
//! drive letters, `..`, backslashes, NUL, Windows device names, trailing dots or
//! spaces, and anything longer than [`MAX_PATH_BYTES`]. Extraction additionally
//! refuses to walk through a symlink, so a member cannot escape the destination.

use crate::archive::format::MAX_PATH_BYTES;
use crate::error::{Error, Result};
use std::path::{Component, Path, PathBuf};

const DEVICE_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Normalize a path as it should be stored: forward slashes, no `.` component,
/// no leading `./`, no trailing slash.
pub fn normalize_stored(raw: &str) -> Result<String> {
    if raw.is_empty() {
        return Err(Error::Corrupt("empty member path"));
    }
    if raw.len() > MAX_PATH_BYTES {
        return Err(Error::Corrupt("member path too long"));
    }
    if raw.starts_with('/') {
        return Err(Error::Corrupt("absolute member path"));
    }
    if raw.contains(':') {
        return Err(Error::Corrupt("member path contains a colon"));
    }
    if raw.contains('\\') {
        return Err(Error::Corrupt("member path contains a backslash"));
    }
    if raw.contains('\0') {
        return Err(Error::Corrupt("member path contains NUL"));
    }
    let mut out = String::with_capacity(raw.len());
    for part in raw.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(Error::Corrupt("member path escapes the archive root"));
        }
        if !out.is_empty() {
            out.push('/');
        }
        out.push_str(part);
    }
    if out.is_empty() {
        return Err(Error::Corrupt("member path normalizes to nothing"));
    }
    // Every component, not only the last: extraction validates all of them, so a
    // writer that checked one could produce an archive its own reader refuses.
    for part in out.split('/') {
        validate_component(part)?;
    }
    Ok(out)
}

fn validate_component(part: &str) -> Result<()> {
    if part.is_empty() {
        return Err(Error::Corrupt("empty path component"));
    }
    if part.ends_with('.') || part.ends_with(' ') {
        return Err(Error::Corrupt("path component ends with a dot or space"));
    }
    let stem = part.split('.').next().unwrap_or(part).to_ascii_lowercase();
    if DEVICE_NAMES.contains(&stem.as_str()) {
        return Err(Error::Corrupt("reserved device name in member path"));
    }
    if part.chars().any(|c| (c as u32) < 0x20) {
        return Err(Error::Corrupt("control character in member path"));
    }
    Ok(())
}

/// Validate a stored member path (already normalized) for extraction.
pub fn validate_for_extract(stored: &str) -> Result<()> {
    if stored.starts_with('/') || stored.starts_with('\\') {
        return Err(Error::Corrupt("absolute member path"));
    }
    if stored.len() > MAX_PATH_BYTES {
        return Err(Error::Corrupt("member path too long"));
    }
    if stored.contains(':') {
        return Err(Error::Corrupt("drive or stream separator in member path"));
    }
    // A backslash is a separator on Windows, so `a\..\..\evil` is three
    // components with two parent steps there while it reads as one innocent
    // component here. The writer refuses backslashes; a reader is handed archives
    // it did not write, so it must refuse them itself.
    if stored.contains('\\') {
        return Err(Error::Corrupt("member path contains a backslash"));
    }
    for part in stored.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(Error::Corrupt("member path has an empty or relative component"));
        }
        validate_component(part)?;
    }
    Ok(())
}

/// Join a validated member path under `root` and refuse to traverse a symlink on
/// the way. Returns the destination path; the caller must still open it without
/// following links (we check each existing parent).
pub fn destination(root: &Path, stored: &str) -> Result<PathBuf> {
    validate_for_extract(stored)?;
    let mut out = root.to_path_buf();
    let parts: Vec<&str> = stored.split('/').collect();
    for (i, part) in parts.iter().enumerate() {
        out.push(part);
        if i + 1 == parts.len() {
            break;
        }
        // Refuse to walk through a symlinked directory: a malicious archive could
        // otherwise place a link and then write through it.
        if let Ok(md) = std::fs::symlink_metadata(&out) {
            if md.file_type().is_symlink() {
                return Err(Error::Corrupt("member path traverses a symlink"));
            }
        }
    }
    // Also refuse a final component that is a directory symlink.
    if let Ok(md) = std::fs::symlink_metadata(&out) {
        if md.file_type().is_symlink() {
            return Err(Error::Corrupt("member path is a symlink"));
        }
    }
    Ok(out)
}

/// True when `p` contains no `..` and is relative.
pub fn is_simple_relative(p: &Path) -> bool {
    p.components()
        .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_normal_paths() {
        assert_eq!(normalize_stored("a/b/c.txt").unwrap(), "a/b/c.txt");
        assert_eq!(normalize_stored("./a//b").unwrap(), "a/b");
        assert!(normalize_stored("dir/").unwrap() == "dir");
    }

    #[test]
    fn rejects_escapes() {
        for bad in [
            "../etc/passwd",
            "a/../../b",
            "/etc/passwd",
            "C:/win.ini",
            "a\\b",
            "con.txt",
            "aux",
            "a/b.",
            "a/b ",
            "",
            "//",
            "a/\u{0}b",
        ] {
            assert!(normalize_stored(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn extract_validation_rejects_colons_and_dots() {
        assert!(validate_for_extract("a/b").is_ok());
        assert!(validate_for_extract("a//b").is_err());
        assert!(validate_for_extract("a/b:stream").is_err());
        assert!(validate_for_extract("../x").is_err());
    }

    /// A backslash is a separator on Windows, where `Path::join` resolves
    /// `a\..\..\evil` two levels above the destination. The writer refuses these
    /// paths, but a reader must refuse them on its own: an archive is untrusted
    /// input, and this one was accepted before the fix.
    #[test]
    fn extract_validation_rejects_backslash_escapes() {
        for bad in [
            r"a\..\..\evil.txt",
            r"a\b",
            r"ok\file.txt",
            r"..\x",
            r"a/..\..\x",
        ] {
            assert!(
                validate_for_extract(bad).is_err(),
                "accepted a backslash path: {bad:?}"
            );
            assert!(
                destination(Path::new("root"), bad).is_err(),
                "resolved a backslash path: {bad:?}"
            );
        }
        // The positive case must keep working, or every ordinary archive breaks.
        assert!(validate_for_extract("a/b/c.txt").is_ok());
    }

    /// The writer and the reader must agree on what a storable path is.
    #[test]
    fn write_side_validates_every_component() {
        assert!(normalize_stored("con/a.txt").is_err());
        assert!(normalize_stored("a/con.txt").is_err());
        assert!(normalize_stored("a/bok.txt").is_ok());
    }
}
