// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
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
pub mod progress;
pub mod reader;
pub mod writer;

pub use entry::{Entry, EntryKind};
pub use index::{BlockDesc, Index};
pub use progress::{Progress, ProgressCallback};
pub use reader::{Archive, ExtractReport, RecoveryGroup, RepairReport};
pub use writer::{create, create_stream, default_threads, plan_threads, Options, Summary, PLAN_WIDTH};

/// Library-level convenience: compress `inputs` into `archive`.
pub fn compress(archive: &std::path::Path, inputs: &[std::path::PathBuf], opts: &Options) -> crate::Result<Summary> {
    writer::create(archive, inputs, opts)
}

pub use crate::codec::Profile;

/// `CAT_SPAWN_TRACE=1`: how many OS threads a pack or an extract started, named at the
/// site that started it.
///
/// A thread is not free and its price is not visible in wall time when there is work to
/// hide it behind, so the count is measured rather than reasoned about: the question
/// "does a `-T 1` run still pay for the pipeline" is answered by how many threads it
/// spawns, and each one can then be priced against the in-process spawn floor
/// (`a measurement probe floor`). Diagnostic only; the answer is one relaxed atomic load at
/// a site that is about to create a thread.
pub(crate) mod spawn_trace {
    use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

    static COUNT: AtomicUsize = AtomicUsize::new(0);
    static ON: AtomicU8 = AtomicU8::new(0);

    /// Whether `CAT_SPAWN_TRACE` asked for the count, read once.
    pub(crate) fn on() -> bool {
        match ON.load(Ordering::Relaxed) {
            1 => false,
            2 => true,
            _ => {
                let v = std::env::var_os("CAT_SPAWN_TRACE").is_some();
                ON.store(if v { 2 } else { 1 }, Ordering::Relaxed);
                v
            }
        }
    }

    /// Record one thread about to be spawned.
    pub(crate) fn note(what: &str) {
        if on() {
            let n = COUNT.fetch_add(1, Ordering::Relaxed) + 1;
            eprintln!("spawn: {what} #{n}");
        }
    }

    /// The threads counted so far in this process, across every pack and extract.
    pub(crate) fn total() -> usize {
        COUNT.load(Ordering::Relaxed)
    }
}

/// `CAT_EXTRACT_PROF=1`: where an extraction's wall clock went, split by the phase that
/// spent it, with the per-member filesystem calls counted separately.
///
/// `CAT_PHASE_TRACE` does this for a pack. Extraction had no equivalent, and the question
/// it answers is not answerable from outside the process: `-T 1` is two threads doing work
/// that used to be one thread's, so a process wall clock cannot say whether a second of
/// difference was paid in the decode, in the write, or in waiting for either. The counters
/// are nanoseconds summed across the threads that spend them, so `decode` and `write` can
/// overlap and their sum can exceed the wall clock - which is exactly what makes the
/// overlap visible.
///
/// Diagnostic only, and off by default: every site is one relaxed load of `on()` in front
/// of a pair of `Instant::now` calls. Nothing here is read by the decoder, so no archive
/// byte and no member byte depends on it.
pub(crate) mod extract_prof {
    use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};

    pub(crate) static DECODE_NS: AtomicU64 = AtomicU64::new(0);
    /// The part of `decode` that is the archive read rather than the codec.
    ///
    /// `DECODE_NS` spans `read_blocks_parallel`, which is two different resources on two
    /// different parts of the machine: pulling `stored_len` bytes off the archive (a
    /// `read` from the page cache, or from a disk) and running the codec over them. A
    /// decode change and a read change look identical from `decode` alone, so the read is
    /// clocked where the bytes actually arrive - `decode_payload_into`'s fill - and printed
    /// beside it. A **subset** of `DECODE_NS`, not a sibling: both are nanoseconds summed
    /// across the threads that spend them. At `-T 1` the two are nested on one thread, so
    /// the codec is the difference; at `-T > 1` the workers' summed fills can exceed the
    /// caller's wall span, so the read is reported as "of which" and `decode` whole. It is
    /// never right to subtract them at a width.
    pub(crate) static READ_NS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static WRITE_NS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static JOIN_NS: AtomicU64 = AtomicU64::new(0);
    /// The part of `join` that the decode had already finished for.
    ///
    /// `JOIN_NS` says how long the write's thread waited for the next chunk's decode, and
    /// it cannot say whether that wait was the decode or the *handoff*: a thread that has
    /// finished its work still has to be joined, and on a contended box that is where the
    /// scheduler's latency is paid. So the worker clocks itself the instant its decode
    /// returns and that instant comes back with the result; `LATE_NS` is the part of the
    /// span after it. `late` near `join` means the wait was the handoff and not the work -
    /// the measurement that separates "the producer is starving the consumer" from "the
    /// handoff is a barrier where it should be a queue".
    pub(crate) static LATE_NS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static OPEN_NS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static OPEN_N: AtomicU64 = AtomicU64::new(0);
    pub(crate) static CREATE_NS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static CREATE_N: AtomicU64 = AtomicU64::new(0);
    pub(crate) static IO_NS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static IO_N: AtomicU64 = AtomicU64::new(0);
    pub(crate) static SEEK_NS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static SEEK_N: AtomicU64 = AtomicU64::new(0);
    pub(crate) static STAMP_NS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static STAMP_N: AtomicU64 = AtomicU64::new(0);
    pub(crate) static BYTES: AtomicU64 = AtomicU64::new(0);
    static ON: AtomicU8 = AtomicU8::new(0);

    /// Whether `CAT_EXTRACT_PROF` asked for the split, read once.
    pub(crate) fn on() -> bool {
        match ON.load(Ordering::Relaxed) {
            1 => false,
            2 => true,
            _ => {
                let v = std::env::var_os("CAT_EXTRACT_PROF").is_some();
                ON.store(if v { 2 } else { 1 }, Ordering::Relaxed);
                v
            }
        }
    }

    /// Add one elapsed span to a counter, and one to its call count.
    pub(crate) fn add(ns: &AtomicU64, n: &AtomicU64, d: std::time::Duration) {
        ns.fetch_add(d.as_nanos() as u64, Ordering::Relaxed);
        n.fetch_add(1, Ordering::Relaxed);
    }

    /// Add one elapsed span to a counter with no call count.
    pub(crate) fn span(ns: &AtomicU64, d: std::time::Duration) {
        ns.fetch_add(d.as_nanos() as u64, Ordering::Relaxed);
    }

    /// Milliseconds in a counter, for the line below.
    fn ms(x: &AtomicU64) -> f64 {
        x.load(Ordering::Relaxed) as f64 / 1e6
    }

    /// The whole split as one line, and the per-member price of the filesystem calls.
    pub(crate) fn line(wall_s: f64, threads: usize, members: usize) -> String {
        let n = members.max(1) as f64;
        format!(
            "extract prof: wall={:.1}ms threads={} members={} | decode={:.1} (read={:.1}) \
write={:.1} join={:.1} late={:.1} | open={:.1}/{:.0} create={:.1}/{:.0} io={:.1}/{:.0} \
seek={:.1}/{:.0} stamp={:.1}/{:.0} | bytes={} | per member: open={:.3}ms create={:.3}ms \
io={:.3}ms",
            wall_s * 1e3,
            threads,
            members,
            ms(&DECODE_NS),
            ms(&READ_NS),
            ms(&WRITE_NS),
            ms(&JOIN_NS),
            ms(&LATE_NS),
            ms(&OPEN_NS),
            OPEN_N.load(Ordering::Relaxed) as f64,
            ms(&CREATE_NS),
            CREATE_N.load(Ordering::Relaxed) as f64,
            ms(&IO_NS),
            IO_N.load(Ordering::Relaxed) as f64,
            ms(&SEEK_NS),
            SEEK_N.load(Ordering::Relaxed) as f64,
            ms(&STAMP_NS),
            STAMP_N.load(Ordering::Relaxed) as f64,
            BYTES.load(Ordering::Relaxed),
            ms(&OPEN_NS) / n,
            ms(&CREATE_NS) / n,
            ms(&IO_NS) / n,
        )
    }
}

/// `CAT_DEC_PROFILE=1`: where a decode's nanoseconds went, split by the stage that spent
/// them, so a decode change can be aimed before it is written.
///
/// `CAT_EXTRACT_PROF` says how much of an extraction was decode; this says what the decode
/// itself was made of, which is the question that decides whether a decode speedup is even
/// available. It is the decode-side counterpart of `CAT_PHASE_TRACE`, and its buckets are
/// the stages of `codec::decode_with_dict`, the one function every block's payload goes
/// through (see that function for why the split lands there and not in the reader).
///
/// The counters are nanoseconds **summed across the threads that spend them**, so at
/// `-T > 1` they exceed the wall clock and at `-T 1` they are that thread's time. The
/// shares below are therefore ratios of summed thread time to summed thread time - which
/// is what makes them independent of the width and of the box's load.
///
/// `TOTAL_NS` spans the whole of `decode_payload_into` (fill excluded - the read has its
/// own counter in `extract_prof`) plus the inverse filters, so `rest` is the part no
/// bucket claims: the header walk, `declared_transform_len`, the output buffer's
/// allocation, and the block digests. Diagnostic only and off by default: every site is
/// one relaxed load of `on()` in front of a pair of `Instant::now` calls, and it is
/// compiled into every build rather than behind a feature, the way `extract_prof` is.
/// Nothing here is read by the decoder, so no archive byte and no member byte depends
/// on it.
pub(crate) mod dec_prof {
    use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};

    /// `CM` decode: `cm::decode_block*` including its model priming.
    pub(crate) static CM_NS: AtomicU64 = AtomicU64::new(0);
    /// `LZ` decode: the match copy.
    pub(crate) static LZ_NS: AtomicU64 = AtomicU64::new(0);
    /// `fast` (method 15) decode.
    pub(crate) static FAST_NS: AtomicU64 = AtomicU64::new(0);
    /// PQ decode.
    pub(crate) static PQ_NS: AtomicU64 = AtomicU64::new(0);
    /// Every codec the three above do not name (store and the entropy lanes).
    pub(crate) static OTHER_NS: AtomicU64 = AtomicU64::new(0);
    /// The inverse filter, measured where it runs: inside `decode_with_dict`, after the
    /// codec, over the block it just produced.
    pub(crate) static FILTER_NS: AtomicU64 = AtomicU64::new(0);
    /// The stored-payload digest (`xxh64` over `stored_len`), the one full pass over a
    /// block's *compressed* bytes that every decode pays before any codec runs.
    pub(crate) static DIGEST_NS: AtomicU64 = AtomicU64::new(0);
    /// The whole of `decode_payload_into` after the fill: the denominator of every share
    /// below.
    pub(crate) static TOTAL_NS: AtomicU64 = AtomicU64::new(0);
    /// Blocks decoded, and the bytes they produced, so a per-stage ns/byte is available.
    pub(crate) static BLOCKS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static OUT_BYTES: AtomicU64 = AtomicU64::new(0);
    static ON: AtomicU8 = AtomicU8::new(0);

    /// Whether `CAT_DEC_PROFILE` asked for the split, read once.
    #[inline]
    pub(crate) fn on() -> bool {
        match ON.load(Ordering::Relaxed) {
            1 => false,
            2 => true,
            _ => {
                let v = std::env::var_os("CAT_DEC_PROFILE").is_some();
                ON.store(if v { 2 } else { 1 }, Ordering::Relaxed);
                v
            }
        }
    }

    /// Add one elapsed span to a counter.
    #[inline]
    pub(crate) fn span(ns: &AtomicU64, d: std::time::Duration) {
        ns.fetch_add(d.as_nanos() as u64, Ordering::Relaxed);
    }

    /// The whole split as one line per stage, `rest` last so the column adds to 100 %.
    pub(crate) fn table() -> String {
        let total = TOTAL_NS.load(Ordering::Relaxed);
        let cm = CM_NS.load(Ordering::Relaxed);
        let lz = LZ_NS.load(Ordering::Relaxed);
        let fast = FAST_NS.load(Ordering::Relaxed);
        let pq = PQ_NS.load(Ordering::Relaxed);
        let other = OTHER_NS.load(Ordering::Relaxed);
        let filter = FILTER_NS.load(Ordering::Relaxed);
        let digest = DIGEST_NS.load(Ordering::Relaxed);
        let claimed = cm + lz + fast + pq + other + filter + digest;
        let rest = total.saturating_sub(claimed);
        let blocks = BLOCKS.load(Ordering::Relaxed);
        let bytes = OUT_BYTES.load(Ordering::Relaxed);
        let mut s = format!(
            "decode prof: total={:.1}ms blocks={} out={}B ({:.3} MB/s of summed thread time)\n",
            total as f64 / 1e6,
            blocks,
            bytes,
            if total == 0 {
                0.0
            } else {
                bytes as f64 / 1e6 / (total as f64 / 1e9)
            }
        );
        for (name, v) in [
            ("cm", cm),
            ("  lz", lz),
            ("  fast", fast),
            ("  pq", pq),
            ("  other", other),
            ("filter", filter),
            ("digest", digest),
            ("rest", rest),
        ] {
            let p = if total == 0 {
                0.0
            } else {
                100.0 * v as f64 / total as f64
            };
            s.push_str(&format!(
                "  {:<8} {:>10.1}ms {:>6.1}%\n",
                name,
                v as f64 / 1e6,
                p
            ));
        }
        s
    }
}

/// `FILE_SHARE_READ`, the value `winnt.h` gives it. Spelled out because this crate takes
/// no dependencies, and used by [`take_staging`].
#[cfg(windows)]
const FILE_SHARE_READ: u32 = 0x0000_0001;

/// `FILE_FLAG_OPEN_REPARSE_POINT`: open the object the path names, not what a reparse
/// point at it points at. Used by [`create_member`].
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// `O_NOFOLLOW`, where this crate can vouch for the number. `0` means "no such flag
/// here", and [`NO_FOLLOW_CREATE`] then keeps the separate stat.
#[cfg(all(unix, any(target_os = "linux", target_os = "android")))]
const O_NOFOLLOW: i32 = 0o400_000;
#[cfg(all(
    unix,
    any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )
))]
const O_NOFOLLOW: i32 = 0x100;
#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))
))]
const O_NOFOLLOW: i32 = 0;

/// Whether one create call can be told to refuse a reparse point at the final component.
///
/// Where it can, [`create_member`] needs no separate question about the member's own name
/// and the extraction resolves a member path without touching the filesystem for the name
/// at all. Where it cannot, the question is asked before the create, exactly as before.
#[cfg(windows)]
const NO_FOLLOW_CREATE: bool = true;
#[cfg(unix)]
const NO_FOLLOW_CREATE: bool = O_NOFOLLOW != 0;
#[cfg(not(any(windows, unix)))]
const NO_FOLLOW_CREATE: bool = false;

/// Create a member's own file at its destination: **one** open, and the open is the check.
///
/// Extraction used to ask the filesystem two questions per member about the same name -
/// `symlink_metadata(dest)` and then `File::create(dest)` - and the first one bought only
/// the right to refuse before the second. An on-access scanner sits in front of that path
/// on the box this was written on: one `symlink_metadata` on a file that exists costs
/// 115-310 us there, and the create it guarded 239 us on the `tree` corpus, so the stat was
/// 18 % of a serial extraction and 30 % of the thread time at `-T 24` - all of it spent on
/// a question the create can answer itself. Per member the extraction made five
/// filesystem calls and now makes four: create, write, stamp, close.
///
/// So the create is opened with [`FILE_FLAG_OPEN_REPARSE_POINT`] (`O_NOFOLLOW` on unix):
/// whatever is at the member's name, the create may not follow it. That is the same rule
/// the format specification §6 states - "MUST NOT write through a symlink while creating a member" - and it
/// is strictly stronger than the stat it replaces, because there is no longer a window
/// between the question and the create for a link to appear in.
///
/// What it is *not*: a test for anything else. A destination that is somebody's second name
/// is still replaced (the format specification §9: an extraction overwrites its destinations, and tar does
/// the same), and a member name that is a directory still fails with the same `create
/// <path>: ...` error it did before. Only the reparse-point case changes behaviour, and it
/// keeps its exact message: the classification costs one `symlink_metadata`, and only on
/// the path where the open already failed.
/// The refusal for a reparse point at a member's own destination.
///
/// A destination that is somebody's second name is a filesystem obstruction, not damage in
/// the archive: `the format specification` §9 forbids writing through it, and `Error::Path` is the class that
/// says so - exit 1, the path named, and no claim that the archive is corrupt. A valid
/// archive cannot name a file where it stored a symlink (§4 I5), so a reparse point here is
/// always the destination's.
fn destination_link(path: &std::path::Path) -> crate::error::Error {
    crate::error::Error::Path(format!(
        "{}: the destination is a symlink or junction; refusing to write through it",
        path.display()
    ))
}

pub(crate) fn create_member(path: &std::path::Path) -> crate::Result<std::fs::File> {
    use crate::error::Error;
    // No no-follow flag on this platform: the question has to be asked separately, which is
    // what every platform used to do.
    if !NO_FOLLOW_CREATE {
        if let Ok(md) = std::fs::symlink_metadata(path) {
            if md.file_type().is_symlink() {
                return Err(destination_link(path));
            }
        }
    }
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        o.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(O_NOFOLLOW);
    }
    match o.open(path) {
        Ok(f) => Ok(f),
        Err(e) => {
            // The open failed, so this is the cold path: one stat to say *why*, which keeps
            // the message a symlinked member has always produced. `symlink_metadata` and
            // not `metadata` because the question is about the link itself.
            if NO_FOLLOW_CREATE {
                if let Ok(md) = std::fs::symlink_metadata(path) {
                    if md.file_type().is_symlink() {
                        return Err(destination_link(path));
                    }
                }
            }
            Err(Error::io(format!("create {}: {e}", path.display()), &e))
        }
    }
}

/// Take a staging *name* for this run, and return the handle it writes through.
///
/// Both halves of the container stage through a name they own - the writer's
/// `<archive>.part` (and one `.geom<KiB>` candidate per `ultra` geometry), the reader's
/// `<dest>.catzip-partial` per member - and on both, `File::create` was the wrong primitive:
/// it *follows* whatever is already at the name and truncates it.
///
/// Measured consequences, silent and with exit status 0 every time:
///
/// * writer: a leftover `.part` that was a hard link to a member emptied that member
///   before the walk read it, so a 24-byte member was archived as 0 bytes and the member
///   itself ended up holding the 220 bytes of the archive; and two `catzip compress` runs
///   into one destination truncated each other's staging file, interleaved their writes
///   in it, and whichever renamed last left an archive neither had produced;
/// * reader: a `<dest>.catzip-partial` that was a hard link to a user file emptied that file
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
    // One answer for "the name is not this run's", and it names the path, because the
    // caller's next move (find it, remove it) needs it.
    let refused = |e: &std::io::Error| {
        Error::io(
            format!(
                "cannot take the staging file {}: {e}; \
                a killed run leaves one behind and another `catzip` run may be \
                 writing this destination - remove it and run again",
                path.display()
            ),
            e,
        )
    };
    match fs::symlink_metadata(path) {
        // A reparse point (symlink or junction) is removed as a link; its target is
        // never touched, let alone truncated.
        Ok(_) => match fs::remove_file(path) {
            Ok(()) => {}
            // It went away between the stat and the unlink: another run took it back, and
            // the name is free again. The `create_new` below is what decides, so this is
            // not a refusal - refusing here would report a name nobody holds.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(refused(&e)),
        },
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
    o.open(path).map_err(|e| {
        // `refused`'s advice is "remove it and run again", which is the right next move for
        // a name another run holds (a sharing violation) or for one that appeared between
        // the unlink and the create (`AlreadyExists`). It is the wrong move - and a
        // confusing one - for a *directory* that is not there: nothing has ever existed at
        // the name, and the fix is the output path. Both surface here as one `create_new`,
        // so the error kind is what has to tell them apart.
        if e.kind() == std::io::ErrorKind::NotFound {
            Error::io(
                format!(
                    "cannot create the staging file {}: {e}; the directory it belongs in \
                     does not exist",
                    path.display()
                ),
                &e,
            )
        } else {
            refused(&e)
        }
    })
}

/// Re-open a staging file this run already took, for another slice of the same member.
///
/// [`take_staging`] makes the *name* this run's; this is the second handle an extraction
/// takes on the same name when a worker's handle cache is full (4,096 open files is the
/// cache's whole budget, so a 4,097-member tree re-opens every member once). A second
/// handle is not a second claim, so it has to carry the same authority as the first: on
/// Windows the file is opened with `FILE_SHARE_READ` alone, exactly as `take_staging` opens
/// it, or the name stops being uncontrollable in the one window it is most exposed -
/// between the create pass and the rename that makes the member visible.
pub(crate) fn open_staging_for_write(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        o.share_mode(FILE_SHARE_READ);
    }
    o.open(path)
}

/// The staging name is a claim, and the claim is what a *handle* enforces.
///
/// `a regression test` proves the end-to-end half (a hard link at the name keeps its
/// bytes, a directory refuses the run, two runs into one destination produce one archive).
/// These two are the half underneath it, which nothing pinned before: the share mode the
/// staging file is opened with is the only thing on Windows that makes "the file at this
/// name is another run's" answerable instead of guessed, and it is a one-line property of
/// this module. A change here that nobody notices is a change that silently re-opens the
/// two-run interleaving an earlier sweep closed.
#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::fs;
    use std::path::{Path, PathBuf};

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            // Under the crate's own `target/`, not the system temp directory: this suite
            // runs on hosts where `%TEMP%` is not writable for the test process, and a
            // scratch directory has to be somewhere the test can fail for its own reason.
            let p = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("target")
                .join("staging-scratch")
                .join(format!("{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).expect("a scratch directory under target/");
            Scratch(p)
        }
        fn at(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A *name* another handle holds cannot be taken: not by unlinking it, not by
    /// `create_new`, which is the whole of what `take_staging` promises the writer.
    #[test]
    fn a_taken_staging_name_cannot_be_taken_again() {
        let s = Scratch::new("taken");
        let p = s.at("out.catzip.part");
        let held = take_staging(&p).expect("the name is free");
        assert!(p.exists());

        // What a second run does, in the order it does it.
        let unlink = fs::remove_file(&p);
        assert!(
            unlink.is_err(),
            "a staging name this run took was unlinked out from under it: {unlink:?}"
        );
        let create = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&p);
        assert!(
            create.is_err(),
            "a second run created the name a first run still holds"
        );
        drop(held);
        // And once this run lets go, the name is only a name again.
        fs::remove_file(&p).expect("the name is free once the handle is closed");
        assert!(!p.exists());
    }

    /// The same, for the *second* handle an extraction takes on a staging file it already
    /// owns - the re-open a worker does when its handle cache is full, which is the
    /// ordinary path for any tree with more than 4,096 members.
    ///
    /// Before this, that re-open used the default share mode (`read | write | delete`), so
    /// while a worker was writing a member a concurrent extract into the same destination
    /// could unlink the staging file and create its own - and this run's `commit` then
    /// renamed *that* file into place, with exit status 0. The create-pass handle denies
    /// exactly that; a handle that replaces it has to deny it too.
    #[test]
    fn a_staging_file_reopened_for_writing_keeps_the_name() {
        let s = Scratch::new("reopen");
        let p = s.at("member.bin.catzip-partial");
        let first = take_staging(&p).expect("the name is free");
        drop(first);
        let writing = open_staging_for_write(&p).expect("our own staging file re-opens");
        assert_eq!(
            writing.metadata().map(|m| m.len()).unwrap_or(1),
            0,
            "the re-open is on the file we created"
        );
        let unlink = fs::remove_file(&p);
        assert!(
            unlink.is_err(),
            "a staging file this run re-opened for writing was unlinked out from under it: \
             {unlink:?} - the re-open has to deny delete sharing, as `take_staging` does"
        );
        drop(writing);
        fs::remove_file(&p).expect("the name is free once the handle is closed");
        assert!(!p.exists());
    }

    /// The control for both: an ordinary file nobody holds is removable, so the two tests
    /// above fail on the share mode and not on the directory or the filesystem.
    #[test]
    fn an_unheld_file_in_the_same_directory_is_removable() {
        let s = Scratch::new("control");
        let p = s.at("free.tmp");
        fs::write(&p, b"x").unwrap();
        fs::remove_file(&p).expect("an unheld file must be removable");
        let _ = Path::new(&p);
    }
}
