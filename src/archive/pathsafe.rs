// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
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

/// Refuse a member name this platform cannot create, then check it as an extract path.
///
/// On Windows a device name is not a file: `CreateFile` opens the device and every
/// byte written to it is discarded without an error, so a member called `NUL` (or
/// `CON.txt`, ...) would "extract successfully" and lose its content. Refusing it
/// here is the platform half of the `EXOTIC_PATHS` rule; every other platform
/// creates it like any other name.
///
/// It is reported as `Unsupported` rather than as corruption: the archive is sound
/// and `catzip test` proves it, the *platform* cannot represent the name.
fn check_member_name(stored: &str) -> Result<()> {
    if cfg!(windows)
        && stored
            .split('/')
            .any(|part| valid_structure(part) && is_device_component(part))
    {
        return Err(Error::Unsupported(
            "a member names a Windows device (NUL, CON, COM1, ...): it can be listed and verified here but not created - extract it on a Unix filesystem",
        ));
    }
    validate_for_extract_with(stored, true)
}

/// Join a checked member path under `root`, touching nothing on the filesystem.
///
/// For a member that is *meant* to be a link: [`Parents::destination`] refuses a final
/// component that is already a symlink, which is exactly what the symlink pass is about
/// to replace, so that pass needs the path without that question asked.
pub fn join(root: &Path, stored: &str) -> Result<PathBuf> {
    check_member_name(stored)?;
    let mut out = root.to_path_buf();
    for part in stored.split('/') {
        out.push(part);
    }
    Ok(out)
}

/// Join a validated member path under `root` and refuse to traverse a symlink on
/// the way. Returns the destination path; the caller must still open it without
/// following links (we check each existing parent).
///
/// One path, no memory: the form for a caller that resolves a single destination. An
/// extraction resolves thousands against one root and wants [`Parents`], which asks the
/// filesystem about each directory once instead of once per member.
pub fn destination(root: &Path, stored: &str) -> Result<PathBuf> {
    Parents::new(root).destination(stored)
}

/// What one extraction has already proved about the directories it writes into.
///
/// [`destination`] stats every component of a member path, and a tree pays that per
/// member: on the 2,927-file `tree` corpus (4.15 components deep) it was 16,582
/// `symlink_metadata` calls, 1.29 s of a 3.56 s single-threaded extraction and 6.76 s of
/// thread time against a 1.83 s 24-thread wall - the largest single item in either run
/// (the earlier notes). The directories a run needs are known from its
/// entries before the first byte is decoded, so they are proved and created once, up
/// front ([`Parents::parent_dir`], [`Parents::make_dir`]), and each worker starts from
/// that answer: `Clone` gives a worker its own copy of the set, so the write path takes
/// no lock.
///
/// What is *not* cached is the member's own name. That stat stays on the worker that
/// creates the file, one per member, because it answers "is something already sitting at
/// this exact path" - a symlink there would otherwise be followed by the create and have
/// its target truncated. A symlink this run creates invalidates the answer for its own
/// path and everything under it ([`Parents::forget`]), so an archive cannot place a link
/// and then write through it with a cached answer in the way.
///
/// A directory can be swapped for a symlink by another process between the moment it is
/// proved here and a later member being written through it. The previous code re-checked
/// every component per member, which narrowed that window to one member; this widens it
/// to the run. The window is not the defence - a process that can replace a directory in
/// the destination while an extraction runs can write the destination directly - and the
/// in-archive case, a symlink entry that a later member walks through, is still refused.
/// That is the attack this rule exists for, and the tests below pin both ends of it.
#[derive(Clone)]
pub struct Parents {
    root: PathBuf,
    /// Paths proved to exist and not to be symlinks. A path is only inserted after every
    /// component down to it has been checked, so an entry means the whole chain is clean.
    verified: std::collections::HashSet<PathBuf>,
    /// Directories this run has created (or found), so `create_dir_all` runs once each.
    made: std::collections::HashSet<PathBuf>,
    /// Reparse points **this run** placed, i.e. symlink members of the archive.
    ///
    /// The distinction is the exit status and not the safety rule. A link this run put
    /// there came from the archive, so a member that walks through it is an archive that
    /// contradicts itself (§6, §9): `Corrupt`, exit 2. A link that was already in the
    /// destination is a filesystem obstruction the archive knows nothing about:
    /// `Error::Path`, exit 1. Reporting both as corruption told a caller to distrust a
    /// sound archive - `catzip test` on the same file exits 0 - and the message said
    /// "corrupt compressed stream" about a directory somebody else created.
    linked: std::collections::HashSet<PathBuf>,
}

impl Parents {
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            verified: std::collections::HashSet::new(),
            made: std::collections::HashSet::new(),
            linked: std::collections::HashSet::new(),
        }
    }

    /// Prove that every directory component down to `parts` is a real directory, asking
    /// the filesystem only about the ones this run has not asked about yet.
    fn prove(&mut self, parts: &[&str]) -> Result<PathBuf> {
        let mut out = self.root.clone();
        for part in parts {
            out.push(part);
            if self.verified.contains(&out) {
                continue;
            }
            // Refuse to walk through a symlinked directory: a malicious archive could
            // otherwise place a link and then write through it.
            if let Ok(md) = std::fs::symlink_metadata(&out) {
                if md.file_type().is_symlink() {
                    return Err(self.reparse_refusal(parts, &out));
                }
            }
            self.verified.insert(out.clone());
        }
        Ok(out)
    }

    /// The error for a reparse point on a member's path, classified by who put it there.
    ///
    /// Nothing is written either way and the safety rule of §9 is unchanged - this only
    /// answers *whose fault is it*, which is what the exit status tells a caller.
    fn reparse_refusal(&self, parts: &[&str], out: &Path) -> Error {
        if self.linked.contains(out) {
            return Error::Corrupt(
                "a member path traverses the symlink this archive placed",
            );
        }
        Error::Path(format!(
            "{}: the destination holds a symlink or junction at {}; refusing to write through it",
            parts.join("/"),
            out.display()
        ))
    }

    /// The directory a member's destination lives in, proved and created.
    ///
    /// This is the pass that replaces "a member's first write creates its parent", which
    /// cost one `create_dir_all` per member per worker: 2,012 calls for the 286
    /// directories of the `tree` corpus at `-T 24`, because each of the 24 shards asked
    /// for every directory it happened to touch.
    pub fn parent_dir(&mut self, stored: &str) -> Result<PathBuf> {
        check_member_name(stored)?;
        let parts: Vec<&str> = stored.split('/').collect();
        let dir = self.prove(&parts[..parts.len() - 1])?;
        self.create(&dir)?;
        Ok(dir)
    }

    /// A directory the archive stores as its own entry: prove it, create it, and remember
    /// that it is a directory this run put there.
    pub fn make_dir(&mut self, stored: &str) -> Result<PathBuf> {
        check_member_name(stored)?;
        let parts: Vec<&str> = stored.split('/').collect();
        let dir = self.prove(&parts)?;
        self.create(&dir)?;
        self.verified.insert(dir.clone());
        Ok(dir)
    }

    fn create(&mut self, dir: &Path) -> Result<()> {
        if !self.made.insert(dir.to_path_buf()) {
            return Ok(());
        }
        std::fs::create_dir_all(dir).map_err(|e| Error::io(format!("mkdir: {e}"), &e))
    }

    /// The destination of a member: every parent directory proved at most once for this
    /// run, and nothing asked about the member's own name.
    ///
    /// This used to end with a `symlink_metadata` on the member's own name and refuse a
    /// link there. The refusal moved to the create - [`crate::archive::create_member`],
    /// which opens with `FILE_FLAG_OPEN_REPARSE_POINT` / `O_NOFOLLOW` so that one syscall
    /// both creates the file and refuses to write through a link - because the stat was
    /// the *second* metadata call about a name the very next call created, and on a box
    /// with an on-access scanner in that path it cost 115 us against the create's 370.
    /// The rule is unchanged and the window between the question and the create is gone;
    /// `a regression test` and `pathsafe::tests` pin both ends.
    pub fn destination(&mut self, stored: &str) -> Result<PathBuf> {
        check_member_name(stored)?;
        let parts: Vec<&str> = stored.split('/').collect();
        let parent = self.prove(&parts[..parts.len() - 1])?;
        let mut out = parent;
        out.push(parts[parts.len() - 1]);
        Ok(out)
    }

    /// How many directories this run has proved, once each.
    ///
    /// Test-only, because it is the property the cache exists for and the one a
    /// regression would take away without changing a single output byte: a per-member
    /// stat storm is exactly what `every_directory_is_proved_once` counts.
    #[cfg(test)]
    pub fn proved(&self) -> usize {
        self.verified.len()
    }

    /// Forget everything at or under `path`: this run has just put a symlink there, so no
    /// earlier answer about it stands.
    pub fn forget(&mut self, path: &Path) {
        self.verified.remove(path);
        self.verified.retain(|p| !p.starts_with(path));
        self.made.retain(|p| !p.starts_with(path));
    }

    /// This run has just created a symlink member at `path`: forget what was proved about
    /// it *and* record that the link is the archive's own, which is what decides whether a
    /// later member that walks through it is corruption (exit 2) or a destination fault
    /// (exit 1) - see [`Parents::reparse_refusal`].
    pub fn mark_link(&mut self, path: &Path) {
        self.linked.insert(path.to_path_buf());
        self.forget(path);
    }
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

    /// Make `link` a directory link to `target`, and say whether it worked.
    ///
    /// Windows needs `SeCreateSymbolicLinkPrivilege` for a symlink and this host refuses
    /// it with 1314 (`a regression test` documents the same), so the link is a
    /// junction there. A junction is a reparse point, which is what the check is about
    /// and what `is_symlink` reports on this platform, so the branch under test is the
    /// same one.
    fn dir_link(target: &Path, link: &Path) -> bool {
        #[cfg(windows)]
        {
            let native = |p: &Path| p.display().to_string().replace('/', "\\");
            let line = format!("mklink /J {} {}", native(link), native(target));
            std::process::Command::new("cmd")
                .args(["/C", &line])
                .output()
                .map(|o| o.status.success() && link.exists())
                .unwrap_or(false)
        }
        #[cfg(not(windows))]
        {
            std::os::unix::fs::symlink(target, link).is_ok()
        }
    }

    fn scratch(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "cat-pathsafe-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&p);
        if std::fs::create_dir_all(&p).is_err() {
            // A sandbox can deny directory creation under the temp directory while still
            // allowing files (measured here: `C:\tmp` rejects a `mkdir`), and the suite has to
            // run there too. Fall back to a scratch directory beside the build output.
            let p = std::env::current_dir()
                .unwrap()
                .join("target")
                .join(format!("pathsafe-scratch-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            return p;
        }
        p
    }

    /// One answer per directory, not one per member.
    ///
    /// The profile that motivated `Parents` found 16,582 `symlink_metadata` calls for
    /// 2,879 members - 5.8 per member, of which 2,879 were the members themselves and
    /// 13,703 were the same 286 directories asked over and over. This is that number as
    /// an assertion: forty members in two directories cost two questions.
    #[test]
    fn every_directory_is_proved_once() {
        let root = scratch("prove-once");
        let mut parents = Parents::new(&root);
        for i in 0..39 {
            let stored = format!("a/b/c{i}.txt");
            parents.parent_dir(&stored).unwrap();
            parents.destination(&stored).unwrap();
        }
        assert_eq!(
            parents.proved(),
            2,
            "a directory was proved more than once for 39 members"
        );
        assert!(
            root.join("a/b").is_dir(),
            "the members' directory was not created"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A directory this run made is a fine place to write, until the archive puts a link
    /// there. Then nothing under it may be written, and the cached answer must not be
    /// what stands between the archive and the refusal.
    #[test]
    fn a_link_placed_where_a_parent_was_is_refused_after_forget() {
        let root = scratch("link-parent");
        let outside = scratch("link-outside");
        let mut parents = Parents::new(&root);
        // The ordinary case first: the directory is ours and its members resolve.
        parents.parent_dir("sub/file.txt").unwrap();
        assert!(parents.destination("sub/file.txt").is_ok());

        // What the symlink pass does: the archive carried a link at `sub`.
        std::fs::remove_dir_all(root.join("sub")).unwrap();
        if !dir_link(&outside, &root.join("sub")) {
            eprintln!("skipping: no directory link could be created here");
            let _ = std::fs::remove_dir_all(&root);
            let _ = std::fs::remove_dir_all(&outside);
            return;
        }
        parents.forget(&root.join("sub"));
        let err = parents.destination("sub/file.txt").unwrap_err();
        let text = format!("{err}");
        assert!(
            text.contains("symlink"),
            "a member under a link must be refused for being under a link: {text}"
        );

        // And the uncached form agrees, so the cache is not what makes the difference.
        assert!(destination(&root, "sub/file.txt").is_err());
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    /// A link sitting exactly where the member's own name goes is refused, and what is
    /// behind it keeps its bytes.
    ///
    /// The refusal used to be a `symlink_metadata` here, in `destination`; it is now the
    /// create itself - `archive::create_member` opens with `FILE_FLAG_OPEN_REPARSE_POINT`
    /// (`O_NOFOLLOW`), so one syscall both creates the member and refuses to write through
    /// a link at its name. The property is unchanged and it is pinned in the same place it
    /// happens: the path resolves, the *create* refuses, and the link's target is still
    /// empty afterwards. What is gone with the stat is the window between the question and
    /// the create.
    #[test]
    fn a_link_at_the_member_name_is_refused() {
        let root = scratch("link-name");
        let outside = scratch("link-name-out");
        let mut parents = Parents::new(&root);
        parents.parent_dir("d/f.txt").unwrap();
        let dest = parents
            .destination("d/f.txt")
            .expect("the path walk resolves; the name's own question is the create's");
        if !dir_link(&outside, &root.join("d/f.txt")) {
            eprintln!("skipping: no directory link could be created here");
            let _ = std::fs::remove_dir_all(&root);
            let _ = std::fs::remove_dir_all(&outside);
            return;
        }
        let err = crate::archive::create_member(&dest)
            .expect_err("a create must refuse to write through a link at the member name");
        assert!(format!("{err}").contains("symlink"), "{err}");
        assert_eq!(
            std::fs::read_dir(&outside).map(|d| d.count()).unwrap_or(1),
            0,
            "the member was written through the link"
        );
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    /// The ordinary case the create still has to do: a member name that is an ordinary
    /// file, already there, is replaced - an extraction overwrites its destinations
    /// (the format specification §9) - and one that is not there yet is created.
    #[test]
    fn a_member_name_is_created_and_an_existing_one_is_replaced() {
        let root = scratch("create-member");
        std::fs::create_dir_all(&root).unwrap();
        let p = root.join("m.bin");
        {
            let mut f = crate::archive::create_member(&p).expect("a fresh name is created");
            std::io::Write::write_all(&mut f, b"first").unwrap();
        }
        assert_eq!(std::fs::read(&p).unwrap(), b"first");
        {
            let mut f = crate::archive::create_member(&p).expect("an existing file is replaced");
            std::io::Write::write_all(&mut f, b"2").unwrap();
        }
        assert_eq!(
            std::fs::read(&p).unwrap(),
            b"2",
            "the create did not truncate the file that was already there"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A member name that is a *directory* keeps the error it had before the change: the
    /// create fails and the message names the path, because that is a destination problem
    /// and not a path rule. Only the reparse-point case is classified.
    #[test]
    fn a_directory_at_the_member_name_is_a_create_error() {
        let root = scratch("member-dir");
        std::fs::create_dir_all(root.join("m.bin")).unwrap();
        let err = crate::archive::create_member(&root.join("m.bin")).unwrap_err();
        let text = format!("{err}");
        assert!(text.contains("create"), "{text}");
        assert!(!text.contains("symlink"), "{text}");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The writer and the reader must agree on what a storable path is.
    #[test]
    fn write_side_validates_every_component() {
        assert!(normalize_stored("con/a.txt").is_err());
        assert!(normalize_stored("a/con.txt").is_err());
        assert!(normalize_stored("a/bok.txt").is_ok());
    }
}
