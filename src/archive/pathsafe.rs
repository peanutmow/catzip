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
    normalize_stored_with(raw, false)
}

/// As [`normalize_stored`], with the Windows-device-name rule optional.
///
/// The writer allows the names and records that it did (`features::EXOTIC_PATHS`);
/// every other rule - no `..`, no drive letter, no backslash, no control character,
/// no trailing dot or space, length - stays mandatory, because those are the ones
/// that make a path dangerous or unmappable on *every* platform.
pub fn normalize_stored_with(raw: &str, allow_device_names: bool) -> Result<String> {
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
        if !allow_device_names && is_device_component(part) {
            return Err(Error::Corrupt("reserved device name in member path"));
        }
    }
    Ok(out)
}

/// The static reason behind a path-validation error, so a caller that knows the
/// offending path can re-report it with the path attached.
///
/// [`normalize_stored_with`] is shared by the writer and the reader, so it
/// returns the reader's `Corrupt` class; a writer that passed it straight
/// through reported a *decode* failure for a tree it had not yet archived, and
/// without the filename.
pub fn reason(e: &Error) -> &'static str {
    match e {
        Error::Corrupt(why) => why,
        _ => "invalid member path",
    }
}

/// True when this component names a Windows device, with or without an extension.
///
/// `NUL`, `CON`, `AUX`, `PRN`, `COM1-9` and `LPT1-9` are files on a Unix filesystem
/// and devices on Windows: creating one there opens the device and silently discards
/// what is written. That makes the name un-extractable on Windows, but it does not
/// make it un-*storable*: refusing it at compression time, which is what this crate
/// used to do, means a tree that any Linux user may legitimately have cannot be
/// archived at all. The writer records such names and declares
/// `features::EXOTIC_PATHS`; the extractor refuses them on Windows only.
pub fn is_device_component(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or(part).to_ascii_lowercase();
    DEVICE_NAMES.contains(&stem.as_str())
}

/// Would this component pass every rule except the device-name one?
fn valid_structure(part: &str) -> bool {
    !part.is_empty() && part != "." && part != ".." && validate_component(part).is_ok()
}

fn validate_component(part: &str) -> Result<()> {
    if part.is_empty() {
        return Err(Error::Corrupt("empty path component"));
    }
    if part.ends_with('.') || part.ends_with(' ') {
        return Err(Error::Corrupt("path component ends with a dot or space"));
    }
    if part.chars().any(|c| (c as u32) < 0x20) {
        return Err(Error::Corrupt("control character in member path"));
    }
    Ok(())
}

/// Validate a stored member path (already normalized) for extraction.
pub fn validate_for_extract(stored: &str) -> Result<()> {
    validate_for_extract_with(stored, false)
}

/// As [`validate_for_extract`], with the Windows-device-name rule optional.
///
/// `allow_device_names` comes from the archive's `EXOTIC_PATHS` feature bit; a
/// Windows extractor must pass `false` whatever the archive says, because creating
/// such a name there opens a device instead of a file.
pub fn validate_for_extract_with(stored: &str, allow_device_names: bool) -> Result<()> {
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
        if !allow_device_names && is_device_component(part) {
            return Err(Error::Corrupt("reserved device name in member path"));
        }
    }
    Ok(())
}

/// Join a validated member path under `root` and refuse to traverse a symlink on
/// the way. Returns the destination path; the caller must still open it without
/// following links (we check each existing parent).
pub fn destination(root: &Path, stored: &str) -> Result<PathBuf> {
    // On Windows a device name is not a file: `CreateFile` opens the device and every
    // byte written to it is discarded without an error, so a member called `NUL` (or
    // `CON.txt`, ...) would "extract successfully" and lose its content. Refusing it
    // here is the platform half of the `EXOTIC_PATHS` rule; every other platform
    // creates it like any other name.
    //
    // It is reported as `Unsupported` rather than as corruption: the archive is sound
    // and `cat test` proves it, the *platform* cannot represent the name.
    if cfg!(windows)
        && stored
            .split('/')
            .any(|part| valid_structure(part) && is_device_component(part))
    {
        return Err(Error::Unsupported(
            "a member names a Windows device (NUL, CON, COM1, ...): it can be listed and verified here but not created - extract it on a Unix filesystem",
        ));
    }
    validate_for_extract_with(stored, true)?;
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

/// True when this platform's usual filesystem cannot tell two paths apart that
/// differ only in case.
///
/// Windows and macOS both answer `true` by default, and on both a member `a.txt`
/// and a member `A.TXT` are one file: extraction creates it twice and the second
/// `File::create` truncates what the first wrote. The per-entry digest still
/// verifies - it hashes the bytes on their way out, not the file that survives -
/// so the loss is silent, which is why it is refused instead.
pub fn default_case_insensitive() -> bool {
    cfg!(windows) || cfg!(target_os = "macos")
}

/// Refuse two member paths that a case-insensitive filesystem would collapse into
/// one.
///
/// the format specification §4 invariant I5 forbids two entries with the same `path`; this is the
/// platform half of it, next to the Windows device-name rule, and it is decided at
/// extraction for the same reason: the archive is sound, this *filesystem* cannot
/// hold both members. `list`, `test` and `info` are unaffected.
pub fn refuse_case_collisions<'a>(paths: impl Iterator<Item = &'a str>) -> Result<()> {
    let mut folded: std::collections::HashMap<String, &'a str> = std::collections::HashMap::new();
    for path in paths {
        match folded.insert(path.to_lowercase(), path) {
            Some(first) if first != path => {
                return Err(Error::Corrupt(
                    "two members differ only in case: a case-insensitive filesystem would make them one file",
                ))
            }
            _ => {}
        }
    }
    Ok(())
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
