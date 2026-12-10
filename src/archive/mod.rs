//! The CAT container: metadata, blocks, index, footer.
//!
//! Public surface:
//! - [`Writer`]/[`create`] to build an archive,
//! - [`Archive`] to list, test, extract one member or everything.
//!
//! The format itself is specified in `the format specification`.

pub mod entry;
pub mod format;
pub mod index;
pub mod pathsafe;
pub mod reader;
pub mod writer;

pub use entry::{Entry, EntryKind};
pub use index::{BlockDesc, Index};
pub use reader::{Archive, ExtractReport, RecoveryGroup, RepairReport};
pub use writer::{create, create_stream, default_threads, plan_threads, Options, Summary, PLAN_WIDTH};

/// Library-level convenience: compress `inputs` into `archive`.
pub fn compress(archive: &std::path::Path, inputs: &[std::path::PathBuf], opts: &Options) -> crate::Result<Summary> {
    writer::create(archive, inputs, opts)
}

pub use crate::codec::Profile;

/// `FILE_SHARE_READ`, the value `winnt.h` gives it. Spelled out because this crate takes
/// no dependencies, and used by [`take_staging`].
#[cfg(windows)]
const FILE_SHARE_READ: u32 = 0x0000_0001;

/// Take a staging *name* for this run, and return the handle it writes through.
///
/// Both halves of the container stage through a name they own - the writer's
/// `<archive>.part` (and one `.geom<KiB>` candidate per `ultra` geometry), the reader's
/// `<dest>.cat-partial` per member - and on both, `File::create` was the wrong primitive:
/// it *follows* whatever is already at the name and truncates it.
///
/// Measured consequences, silent and with exit status 0 every time:
///
/// * writer: a leftover `.part` that was a hard link to a member emptied that member
///   before the walk read it, so a 24-byte member was archived as 0 bytes and the member
///   itself ended up holding the 220 bytes of the archive; and two `cat compress` runs
///   into one destination truncated each other's staging file, interleaved their writes
///   in it, and whichever renamed last left an archive neither had produced;
/// * reader: a `<dest>.cat-partial` that was a hard link to a user file emptied that file
///   and left the member's bytes in it - a 53-byte `keep.bin` came out as the member's own
///   35 bytes, as a second name for the extracted `a.txt` (`a regression test`).
///
/// So a staging name is *taken*, never opened: whatever is there is unlinked first, and
/// the new file is created with `create_new`, which cannot adopt a name that appears in
/// between. `remove_file` is a link operation, so the other name a hard link carries keeps
/// its bytes, and a symlink at the staging name is removed rather than followed into a
/// user file.
///
/// A *destination* name is deliberately not this function's business: a 1.9 extraction
/// writes the member itself with `File::create`, and replacing a destination that is
/// somebody's second name is what an extraction says it does (the format specification §9; tar does the
/// same). The staging name is the one name a run promises to own.
///
/// On Windows the new file is also opened with `FILE_SHARE_READ` alone, which is what
/// makes "the file at this name is not ours" answerable instead of guessed: a staging file
/// another run is still writing cannot be unlinked or opened here, so this run refuses
/// with the file named. Before, it silently took the other run's name away and that run
/// died at its rename with "no such file" - or worse, landed in the shared file. Read
/// sharing is all the walk or any reader ever needs of a staging file.
///
/// There is no retry, on purpose: one `create_new` either takes the name or reports it.
/// A retry loop would turn "someone else owns this destination" into a wait, and a wait is
/// the one failure mode this function must never have.
pub(crate) fn take_staging(path: &std::path::Path) -> crate::Result<std::fs::File> {
    use crate::error::Error;
    use std::fs;
    // Both failures below are the same answer - the name is not this run's - and both
    // name the path, because the caller's next move (find it, remove it) needs it.
    let refused = |e: &std::io::Error| {
        Error::io(
            format!(
                "cannot take the staging file {}: {e}; \
                 a killed run leaves one behind and another `cat` run may be \
                 writing this destination - remove it and run again",
                path.display()
            ),
            e,
        )
    };
    match fs::symlink_metadata(path) {
        // A reparse point (symlink or junction) is removed as a link; its target is
        // never touched, let alone truncated.
        Ok(_) => fs::remove_file(path).map_err(|e| refused(&e))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(Error::io(format!("stat {}: {e}", path.display()), &e)),
    }
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        o.share_mode(FILE_SHARE_READ);
    }
    o.open(path).map_err(|e| refused(&e))
}
