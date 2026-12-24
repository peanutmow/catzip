// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! Archive writer: plan, metadata, blocks, index, footer.
//!
//! The writer walks the input once to plan block boundaries (so metadata can be
//! written before any payload, which is what makes listing and random access
//! cheap), then reads the files a second time to compress. It writes in windows
//! of blocks so memory is bounded by `threads × block`, never by the archive.

use crate::archive::entry::{Entry, EntryKind};
use crate::archive::format::{self, features, kinds};
use crate::archive::index::{BlockDesc, Index};
use crate::archive::pathsafe;
use crate::archive::progress::{self, Progress, ProgressCallback, WriterProgress};
use crate::archive::take_staging;
use crate::codec::{self, Profile};
use crate::error::{Error, Result};
use crate::varint::write_varint;
use crate::xxh64::Xxh64;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
/// Workers a run uses when the caller does not say: one per core.
///
/// This used to stop at 16. The cap was a memory guard from before the pool charged what a
/// block allocates, and it had two costs: a 24-core machine ran 16 workers by default, and
/// - because the block plan was sized from `threads` - the default run planned a different
/// archive than the `-T 24` rows every table in this repository was measured on.
pub fn default_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

/// The width the block *plan* assumes, in lanes. **A constant, deliberately not a probe.**
///
/// The plan divides the input into about one block per lane so that the worker pool stays
/// full (`thread_sized_block`), which makes the geometry - and therefore the archive - a
/// function of this number. Reading `available_parallelism()` made it a function of the
/// *machine*: the same command on a 16-core and a 24-core box planned different blocks
/// wherever `ceil(total/cap) < target`, which is every corpus between 24 MiB and 96 MiB at
/// `mid` (`json` 3,027,850 B at 16 against 3,040,572 B at 24, per
/// the earlier notes). A ratio table measured on one host was then a table about
/// that host, which is the same defect `-T` independence already fixed one level down.
///
/// 24 is the width every published row in this repository was measured at, so pinning it
/// keeps the numbers and drops the dependence. It costs nothing here: the machine this is
/// built on reports 24, so the geometry - and every archive byte - is unchanged, and the
/// pool still runs `default_threads()` workers, so nothing about parallelism changed.
/// What it does *not* do is make a 4-core box plan like a 4-core box; that is the price of
/// a machine-independent archive, and it is measured in the earlier notes.
pub const PLAN_WIDTH: usize = 24;

/// The thread count that decides block geometry, which is **not** `opts.threads`.
///
/// `-T` is a scheduling knob: it must buy speed and nothing else, or two runs of the same
/// command on the same input produce two different archives and no benchmark row can be
/// compared across the flag. Measured before that rule: 23 of the 51 (corpus, lane) pairs
/// in an earlier benchmark had a different ratio at `-T 1` and `-T 24`,
/// `enwik8 max` by 3.5 % - 32 MiB blocks at one thread against 8.3 MiB at twenty-four.
///
/// Testing hook: `CAT_PLAN_THREADS` pins the width the plan assumes, the same way
/// `CAT_CM_BITS` pins the CM table size, so one build can measure two geometries
/// interleaved - that is how the 16-vs-24 table in the earlier notes was taken.
/// It moves geometry and nothing else; an archive written with it set decodes without it.
pub fn plan_threads() -> usize {
    if let Some(v) = std::env::var("CAT_PLAN_THREADS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
    {
        if v > 0 {
            return v;
        }
    }
    PLAN_WIDTH
}

/// The block size the automatic plan picks to keep the pool full, or the profile's own
/// geometry when that already does it.
///
/// `target` blocks is what fills the pool. The size that yields `target` blocks is
/// `total / target`, and taking it blindly *floors the block below the profile cap* whenever
/// `total` sits just under `cap × target`. The floor is not a rounding detail: it also adds a
/// block, because `ceil(total / floor(total/target))` is `target + 1` for every `total` in
/// `(cap×(target-1), cap×target)`, and the extra one is a sliver. enwik8 is exactly there at
/// `mid` on a 24-core machine - 100,000,000 B, cap 8 MiB (`Profile::block_size`), target
/// 12 - so the plan asked for `floor(100e6/12) = 8,333,333 B` blocks: 13 of them, twelve full
/// and a **4-byte** thirteenth (`12 x 8,333,333 = 99,999,996`). Measured with the rest of the
/// build held constant, that geometry costs 21,988,132 B against 21,982,746 B for the same
/// 12-block corpus at the cap: +5,386 B, +0.025 %. Small, but it buys nothing - the cap
/// already gives `ceil(95.4 MiB / 8 MiB) = 12` blocks, which is `target` - and the 4-byte
/// block costs a full model warm-up to store 4 bytes.
///
/// So the cap wins as soon as it yields `target` blocks: the plan then leaves the geometry
/// alone and the pool still gets one block per lane (`target = width / lanes`, and each
/// `mid`/`max` block runs `lanes` candidate passes concurrently). The floor fallback is
/// unchanged where the cap really is too big to fill the pool - `json` at 35.5 MB still plans
/// `35.5/12 = 2.96 MiB` blocks at `mid`, and `balanced` still clamps to its 2 MiB floor.
fn thread_sized_block(
    total_bytes: u64,
    profile: Profile,
    plan_width: usize,
    speed_floor: usize,
) -> usize {
    // Blocks wanted: one per *lane*, not one per thread, because a `mid`/`max` block
    // runs its own two candidate passes concurrently.
    let lanes: u64 = match profile {
        Profile::Mid | Profile::MidFast | Profile::Max => 2,
        _ => 1,
    };
    let target = ((plan_width.max(1) as u64) / lanes).max(1);
    let cap = profile.block_size();
    debug_assert!(
        cap >= speed_floor,
        "the profile cap is below the plan's floor"
    );
    if total_bytes.div_ceil(cap as u64) >= target {
        return cap;
    }
    ((total_bytes / target) as usize).max(speed_floor)
}

/// How many blocks per worker the speed lanes' window holds.
///
/// The window is the pool's unit of work: `flush_window` spawns `workers` threads, they
/// encode the window's blocks, the scope joins, and the pass starts again. It was sized at
/// `2 x threads` blocks, so every worker got exactly two blocks and the pool paid its
/// thread start-up and its straggler tail once per two blocks.
///
/// One 200 MiB member at `-p fastest -T 8` is 200 blocks, so that was 13 scopes and 104
/// worker spawns (`CAT_SPAWN_TRACE`'s `total=107`). `CAT_POOL_TRACE` reports what it cost:
/// `util`, which is worker-busy over worker-available - a fraction, and therefore the one
/// number in this file a machine carrying other work cannot fake by being slow - read
/// **56.9 %** median over 6 interleaved reps. At 4 blocks per worker it is 61.8 %, at 8 it
/// is **72.8 %** (4 scopes, 32 spawns), and at 12 it is 75.4 % for no further wall-clock
/// gain: past 8 the pass has to read most of a window before the first block is encoded, so
/// the prologue grows as fast as the barrier count falls. 8 is where the two curves cross.
const WINDOW_BLOCKS_PER_WORKER: usize = 8;

/// The window for a lane that does not come through `codec::plan_pool`.
///
/// Three bounds, in this order: work (enough blocks per worker to amortise a spawn),
/// memory (`window x per_block <= pool_memory`, the charge `seal_block` reserves), and the
/// archive itself (a window bigger than the block count is the same window). Never zero.
fn speed_window(threads: usize, mult: usize, by_memory: usize, blocks: usize) -> usize {
    threads
        .saturating_mul(mult.max(1))
        .min(by_memory.max(1))
        .min(blocks.max(1))
        .max(1)
}

#[derive(Debug, Clone)]
pub struct Options {
    pub profile: Profile,
    pub block_size: Option<usize>,
    /// Split the input into (about) this many blocks instead of using the
    /// profile geometry. Explicit geometry, like `block_size`: it turns off the
    /// automatic block plan. Useful for a single huge file on a many-core
    /// machine, where the profile's block leaves every core but one idle.
    pub blocks: Option<usize>,
    pub threads: usize,
    /// The encoder's budget, and a *decision gate*: `input_bytes <= opts.memory / 4`
    /// decides whether the CDC stage runs at all (`:4238`, `:4248`) and the chunker's
    /// capacity is `cdc::Builder::with_cap(..., opts.memory)` (`:4279`). Raising it can
    /// therefore change which stages run, and on some inputs the archive with them. Leave
    /// its default alone; `pool_memory` is the knob that cannot move a byte.
    pub memory: u64,
    /// The block pool's budget: how many bytes of encoder state may be held in flight.
    ///
    /// `None` means [`pool_budget`]'s adaptive figure (a quarter of physical memory,
    /// clamped to 4..16 GiB). Deliberately **not** `memory`, for the reason above: three
    /// scheduling decisions read this one and nothing else does - `codec::plan_pool`, the
    /// window's block count, and the backpressure gate in [`seal_block`] - and none of
    /// them can change a payload. A block is a pure function of its own bytes, its
    /// predecessor's and the knobs; the candidate set is compared by length whatever the
    /// batch width (the earlier notes section 5).
    ///
    /// It exists because the pool was sized by a hardcoded 4 GiB while the box may have
    /// much more: at `max`'s 967 MiB/block that is 4 blocks of 24 threads
    /// (the earlier notes section 2c). An earlier sweep measured the same class of
    /// change - a charge that priced a candidate the profile never runs - as
    /// byte-identical on all nine corpora and 1.36x faster (the earlier notes section
    /// 8b), which is why the fix belongs in the pool and not in `--memory`.
    pub pool_memory: Option<u64>,
    pub dedupe: bool,
    /// A level pins the block geometry (`-l 1..3` is 1 MiB, `0` is 4 MiB, `8..9` is
    /// 8 MiB); the profile is chosen by the CLI, and no level forces `store`.
    pub level: Option<u32>,
    /// Blocks per recovery group. `Some(n)` writes one XOR parity record per n
    /// blocks, so any single 16 KiB shard of that group can be rebuilt by
    /// `Archive::repair`. The record is a skippable one, so an archive carrying
    /// parity is still an ordinary v1.0 archive to every other reader.
    pub recovery: Option<u32>,
    /// Deduplicate at content-defined chunk granularity (`--dedupe-chunks`).
    ///
    /// Whole-file dedupe only collapses files that are byte-identical. A version
    /// series, a rotated log directory or a source tree with vendored copies shares
    /// most of its *chunks* while differing in a few hundred bytes, and a chunk map
    /// recovers that: measured on this project's corpora it is worth 40-49 % of the
    /// archive at `balanced` and at `ultra` on anything larger than one block. Asks for
    /// it at every profile; `balanced` already turns it on by itself (see
    /// [`Options::no_dedupe_chunks`]), and the writer declines an archive whose map
    /// would cost more than it saves, so this cannot make one larger.
    pub dedupe_chunks: bool,
    /// Put the fast lane's token stream through the Huffman stage (CLI `--huff`).
    pub huff: bool,
    /// Let the fast lane name distances past 64 KiB (CLI `--wide`).
    pub wide: bool,
    /// Hash buckets for the fast chain as a power of two (CLI `--hash-bits`).
    pub hash_bits: Option<u32>,
    /// Chain steps per position in the fast lane's parser (CLI `--depth`).
    pub depth: Option<u32>,
    /// Put the fast lane's token stream through the order-1 rANS stage (CLI
    /// `--rans`), for measuring the ratio the tree can reach at all.
    pub rans: bool,
    /// Keep the version-series block alignment even though `block_size` is set.
    ///
    /// Only the profile's own geometry decision settles on "one block per version" through
    /// `block_size.is_none()`, and `ultra`'s dual-geometry pass has to name its candidate
    /// sizes - which silently turned the alignment off and left `ultra` *behind* `max` on a
    /// version series (78.026 against 92.803). This carries the intent through instead.
    pub series_align: bool,
    /// Turn the balanced-profile default off (`--no-dedupe-chunks`). The default is on
    /// because that is the profile people pack backups with and the stage costs nothing
    /// measurable there; `fast` keeps it off because the extra read doubles the pack, and
    /// `mid`/`max`/`ultra` keep it off because their coders already reach the duplication
    /// better (see `DEDUPE_PROFILE_NOTE`).
    pub no_dedupe_chunks: bool,
    /// Write a second, unpacked copy of the directory (`--meta-copy`).
    ///
    /// The primary region is front-coded, so one damaged byte loses every entry after
    /// it. The copy costs the region once more (about 8 bytes per file before
    /// packing) and lets [`Archive::open`] recover the listing. Off by default: it
    /// makes an archive larger, and the default is never to trade size for anything
    /// the caller did not ask for.
    pub meta_copy: bool,
    /// Lay the payload out grouped by member type (`--group-by-type`): every `.rs`
    /// together, every `.png` together, and so on, instead of in path order.
    ///
    /// Measured, and therefore off by default. The gains shrank as the LZ parse was
    /// re-tuned (the measurement log §2.47 re-measured all of this): at `balanced` it is -1.0 %
    /// on Canterbury, -0.3 % on the 1,554-file corpus, +0.4 % on the 494-file source
    /// tree and -0.05 % on a 32 MB binaries corpus; at `mid` it is +0.0 to +0.2 %
    /// everywhere; at `max` it is +2.2 % on binaries, +0.1 % on Canterbury and -0.3 % on
    /// the source tree. At `ultra` it has measured as bad as +5.2 % (the previous-block
    /// filter wanted those two files adjacent). Nothing here can tell which it is
    /// without coding the payload twice, so the caller decides.
    pub group_by_type: bool,
    /// Try the word transform in front of the `fast` and `balanced` lanes
    /// (`--words`).
    ///
    /// Replacing each repeated word with a short code before the token/LZ lanes
    /// measured -3.6 % on enwik8, -3.5 % on the source tree, -4.6 % on the many-file
    /// corpus, -7.6 % on json, -10.8 % on csv and -12.0 % on logs at `fast`, and -1.5 to
    /// -13.5 % at `balanced`, end to end on whole corpora (the measurement log section 2.54).
    /// The two token alphabets are tried and the shorter stream coded, so it cannot lose
    /// ratio. It costs a second pass over a block whose transform shrinks - +86 to +114 %
    /// pack at `fast` on the text corpora, +107 to +154 % at `balanced` - and nothing
    /// measurable when it does not, because the one-byte stream is counted first and a
    /// transform that grows is rejected before either lane runs a second time.
    ///
    /// An earlier sweep turned it on *automatically* on those two profiles for the blocks it
    /// actually wins, which is decided by how far the transform collapses the block: json
    /// keeps 59.1 % of the bytes and goes -8.28 % at `balanced` / -7.59 % at `fast`, csv
    /// 57.7 % and -8.44 %, while prose sits at 87-88 % and is left alone. This field
    /// forces it on every block; [`Options::no_words`] turns the automatic candidate off.
    pub words: bool,
    /// Turn the *automatic* word candidate off (`--no-words`). `words` still forces it.
    pub no_words: bool,
    /// Optional live-progress handler. Called once per finished block with the number
    /// of input bytes and blocks written so far; the library itself never prints.
    /// Leave unset for a quiet run; it changes no archive byte.
    pub progress: ProgressCallback,
}

impl Options {
    /// The encoder knobs this option set asks for, in one value.
    pub fn knobs(&self) -> codec::Knobs {
        codec::Knobs {
            huff: self.huff,
            wide: self.wide,
            rans: self.rans,
            hash_bits: self.hash_bits,
            depth: self.depth,
            level: self.level,
            // All candidates at once; `flush_window` overwrites it with the plan's
            // allowance, which is the same value whenever the budget can hold the wave.
            cm_tables: 0,
            // Set by `encode_window` from the pool and the block count, not by an option.
            parallel: false,
        }
    }
}

impl Default for Options {
    fn default() -> Self {
        Options {
            profile: Profile::Balanced,
            block_size: None,
            blocks: None,
            threads: default_threads(),
            memory: 4 << 30,
            pool_memory: None,
            dedupe: true,
            level: None,
            recovery: None,
            meta_copy: false,
            dedupe_chunks: false,
            huff: false,
            wide: false,
            hash_bits: None,
            depth: None,
            rans: false,
            no_dedupe_chunks: false,
            series_align: false,
            group_by_type: false,
            words: false,
            no_words: false,
            progress: ProgressCallback::default(),
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct Summary {
    pub entries: usize,
    pub files: usize,
    pub dirs: usize,
    pub symlinks: usize,
    pub blocks: usize,
    pub input_bytes: u64,
    pub archive_bytes: u64,
    pub dedup_saved_bytes: u64,
    pub pack_seconds: f64,
    /// Blocks written per codec id (store, fast, lz, cm).
    pub per_codec: [usize; 5],
    /// Raw bytes per block in this archive, after any geometry choice.
    pub block_size: usize,
    /// Stages the writer declined, and why: `(stage, reason)`, one line each.
    ///
    /// The writer declines a stage whenever running it would cost more than it saves,
    /// and one of those declines is a *memory* decision: chunk dedupe holds the unique
    /// stream in memory and only runs when the input fits a quarter of the budget. A
    /// caller that shows only what ran tells the user nothing about a documented
    /// default that did not fire, so every decline lands here and `cat` prints one
    /// line per entry.
    pub declined: Vec<(&'static str, String)>,
}

#[derive(Clone)]
struct Scanned {
    disk: PathBuf,
    stored: String,
    kind: EntryKind,
    size: u64,
    mode: u32,
    mtime: i64,
    link: String,
}

/// Order the members so that alike content lands in the same block.
///
/// A block is the unit the coders see: its dictionary, its history chain and, on the
/// ratio profiles, its context model. The walk hands members over in path order, which
/// is the right order for the metadata (front-coding codes a path against its
/// predecessor) and the wrong order for the payload - a source tree interleaves `.rs`
/// with `.png`, `.woff` and `.json` inside every block, so the model spends its context
/// on bytes that have nothing to do with each other.
///
/// Sorting by extension groups the payload by content class, which is what other
/// archivers do with their solid blocks (7-Zip sorts by extension for solid archives;
/// `tar | xz` users do it by hand). It is free: no extra IO, no extra CPU worth
/// measuring, and the archive is a permutation of the same members. The cost is the
/// metadata, which can no longer code a path against its directory neighbour - on the
/// 494-file tree that is 0.3 KB against 88 KB of payload saved.
///
/// Measured on the 494-file mixed tree: `balanced` 1,280,582 -> 1,192,043 B (-6.91 %).
/// Homogeneous corpora are a no-op by construction (one extension sorts by path, which
/// is the order the walk already produced), so single-file and single-type inputs are
/// byte-identical.
fn order_members(scanned: &mut [Scanned]) {
    if scanned.len() < 2 {
        return;
    }
    // `sort_by_cached_key` computes the key once per member instead of once per
    // comparison, and the path breaks ties so the order is a function of the input.
    scanned.sort_by_cached_key(|s| {
        let ext = Path::new(&s.stored)
            .extension()
            .map(|e| e.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        let rank = match s.kind {
            EntryKind::Dir => 0u8,
            EntryKind::Symlink => 1,
            EntryKind::File => 2,
        };
        (rank, ext, s.stored.clone())
    });
}

fn mtime_of(md: &fs::Metadata) -> i64 {
    md.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(unix)]
fn mode_of(md: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    md.permissions().mode()
}

#[cfg(not(unix))]
fn mode_of(_md: &fs::Metadata) -> u32 {
    0
}

/// One member's metadata plus, for a directory, its children in name order.
/// `stored` is filled in by `emit` once the parent's path is known, because the
/// enumeration below runs out of DFS order.
struct WalkNode {
    member: Scanned,
    children: Vec<(String, PathBuf)>,
}

/// The process's working directory, resolved once.
///
/// Every member the walk compares goes through [`own_output_key`], so a
/// `current_dir()` per member would be a syscall per file on the one path this codebase
/// measures in microseconds. Nothing in this crate changes the working directory.
fn walk_cwd() -> &'static Path {
    static CWD: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    CWD.get_or_init(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
}

/// What one path looks like to the own-output comparison: absolute, `.`-free,
/// `..`-resolved, and - on Windows, whose filesystem is case-insensitive and whose
/// `read_dir` reports the *on-disk* case - folded to lower case.
///
/// The key exists because the comparison used to be `Path` equality, which is
/// component-wise and therefore spelling-sensitive: the walk hands back `./d/out.catzip.part`
/// for the root the caller typed as `./d`, while `own_outputs` was built from `d/out.catzip`,
/// and `CurDir` is a component like any other. Two different spellings of one file then
/// compared unequal and the run archived its own output. `fs::canonicalize` is not the fix:
/// it fails for the staging file before it exists, and on Windows it answers with a verbatim
/// (`\\?\C:\...`) path that no `read_dir` entry ever equals, so as a fallback it matched
/// nothing at all.
fn own_output_key(p: &Path) -> PathBuf {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        walk_cwd().join(p)
    };
    let mut out = PathBuf::with_capacity(abs.as_os_str().len());
    for c in abs.components() {
        match c {
            // A `.` in the middle is already dropped by `components`; only a leading one
            // survives, and it is the whole reason for this function.
            std::path::Component::CurDir => {}
            // Best effort: `pop` at the root leaves the root, which is the right answer
            // for `/..` and has no meaning for the walk that produces candidates anyway.
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    // Folded only when the path is valid UTF-8, so two distinct non-UTF-8 names cannot
    // collide through `to_string_lossy`.
    match (cfg!(windows), out.to_str()) {
        (true, Some(s)) => PathBuf::from(s.to_lowercase()),
        _ => out,
    }
}

/// Every path this run may write for the destination `dest`, as
/// [`own_output_key`]s.
///
/// `create` stages through `<archive>.part` and renames it, and `ultra` with an
/// automatic geometry packs `<archive>.geom<KiB>` candidates beside it, so the
/// member walk has to skip the whole family - not just the one name the current pass
/// happens to hold. Skipping only the final name let the running archive walk into its
/// own output and store it (a second run then embedded the first run's archive, which
/// grew without bound); skipping only the staging name let an existing archive be
/// archived; and skipping only *this* pass's staging name let the other `ultra`
/// candidate - a file the sibling thread is still growing - be read as an input.
fn own_outputs(dest: &Path) -> Vec<PathBuf> {
    let mut names: Vec<PathBuf> = Vec::with_capacity(2 + OWN_OUTPUT_GEOMETRIES.len());
    names.push(dest.to_path_buf());
    let mut part = dest.as_os_str().to_owned();
    part.push(".part");
    names.push(PathBuf::from(part));
    for size in OWN_OUTPUT_GEOMETRIES {
        let mut geom = dest.as_os_str().to_owned();
        geom.push(format!(".geom{}", size >> 10));
        names.push(PathBuf::from(geom));
    }
    let mut out: Vec<PathBuf> = names.iter().map(|n| own_output_key(n)).collect();
    // The real path too, when the file already exists: on Unix that resolves a symlinked
    // parent, which the lexical key cannot. (On Windows `canonicalize` answers with a
    // verbatim path, so this only ever adds a key that cannot match - never a wrong skip.)
    for n in &names {
        if let Ok(c) = fs::canonicalize(n) {
            out.push(own_output_key(&c));
        }
    }
    out
}

/// Is `path` one of the files this run produces? See [`own_outputs`].
fn is_own_output(path: &Path, outputs: &[PathBuf]) -> bool {
    // A stream writes no file beside the destination, so the walk has nothing to skip and
    // is not made to build a key per member for it.
    if outputs.is_empty() {
        return false;
    }
    // Two mechanisms, in this order, because they answer different halves of "the same
    // file".
    //
    // The key is *spelling*: absolute, `.`-free, `..`-resolved, case-folded on Windows.
    // It needs nothing from the filesystem, so it holds for the staging file before it
    // exists and on the first run of an archive (`./d/out.catzip` against the walk's
    // `d/out.catzip.part`), and it costs one comparison per output.
    //
    // Identity is what the key cannot see: a symlinked or junctioned parent, and the case
    // of a name that already exists on disk. It costs a `canonicalize` of the parent, so
    // it runs only for the handful of names that pass `same_file_name`.
    let key = own_output_key(path);
    if outputs.iter().any(|o| *o == key) {
        return true;
    }
    if !outputs.iter().any(|o| same_file_name(o, path)) {
        return false;
    }
    match resolve_identity(path) {
        Some(identity) => outputs
            .iter()
            .any(|o| resolve_identity(o).as_deref() == Some(identity.as_path())),
        None => false,
    }
}

/// Would these two paths name the same file, judging by the name alone?
///
/// A case-insensitive filesystem makes `OUT.catzip.part` and `out.catzip.part` one file, and
/// `read_dir` reports the name it was created with while the caller typed another.
fn same_file_name(a: &Path, b: &Path) -> bool {
    let (Some(a), Some(b)) = (a.file_name(), b.file_name()) else {
        return false;
    };
    if a == b {
        return true;
    }
    if !cfg!(windows) {
        return false;
    }
    a.to_str()
        .zip(b.to_str())
        .is_some_and(|(x, y)| x.eq_ignore_ascii_case(y))
}

/// Refuse an input this run *writes*.
///
/// A directory that happens to hold the archive is the ordinary case and its children
/// are skipped by the walk (see [`own_outputs`]); a file the caller names explicitly is
/// a mistake, and the old behaviour was to archive its previous bytes, so
/// `catzip compress a.catzip a.catzip` succeeded and grew the archive on every run.
fn refuse_self_input(inputs: &[PathBuf], outputs: &[PathBuf]) -> Result<()> {
    for input in inputs {
        let is_file = fs::symlink_metadata(input)
            .map(|m| m.file_type().is_file())
            .unwrap_or(false);
        if is_file && is_own_output(input, outputs) {
            return Err(Error::InvalidInput(
                "the archive cannot be one of its own inputs: it would contain its own bytes",
            ));
        }
    }
    Ok(())
}

/// A path that may not exist yet, expressed absolutely: its parent resolved, its own
/// name kept as given.
///
/// `fs::canonicalize` fails on a file that does not exist, which the archive and its
/// staging file usually do not at the time of the walk.
fn resolve_identity(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    Some(fs::canonicalize(parent).ok()?.join(name))
}
fn walk_one(root: &Path, outputs: &[PathBuf]) -> Result<WalkNode> {
    let md = fs::symlink_metadata(root)
        .map_err(|e| Error::io(format!("stat {}: {e}", root.display()), &e))?;
    let ft = md.file_type();
    let mut member = Scanned {
        disk: root.to_path_buf(),
        stored: String::new(),
        kind: EntryKind::File,
        size: 0,
        mode: mode_of(&md),
        mtime: mtime_of(&md),
        link: String::new(),
    };
    let mut children: Vec<(String, PathBuf)> = Vec::new();
    if ft.is_symlink() {
        let target = fs::read_link(root)
            .map_err(|e| Error::io(format!("readlink {}: {e}", root.display()), &e))?;
        member.kind = EntryKind::Symlink;
        member.link = target
            .to_str()
            .ok_or(Error::InvalidInput("symlink target is not UTF-8"))?
            .to_string();
        return Ok(WalkNode { member, children });
    }
    if ft.is_dir() {
        member.kind = EntryKind::Dir;
        for item in fs::read_dir(root)
            .map_err(|e| Error::io(format!("read_dir {}: {e}", root.display()), &e))?
        {
            let item = item.map_err(|e| Error::io(format!("read_dir: {e}"), &e))?;
            let name = item
                .file_name()
                .into_string()
                .map_err(|_| Error::InvalidInput("file name is not UTF-8"))?;
            let path = item.path();
            if is_own_output(&path, outputs) {
                continue;
            }
            children.push((name, path));
        }
        children.sort_by(|a, b| a.0.cmp(&b.0));
        return Ok(WalkNode { member, children });
    }
    if !ft.is_file() {
        return Err(Error::InvalidInput(
            "unsupported file type (device or socket)",
        ));
    }
    member.size = md.len();
    Ok(WalkNode { member, children })
}

/// Depth-first, name-sorted member order - the order every archive written before
/// this function existed has, rebuildable without touching the filesystem again.
fn emit(path: &Path, stored: &str, nodes: &HashMap<PathBuf, WalkNode>, out: &mut Vec<Scanned>) {
    let Some(node) = nodes.get(path) else { return };
    let mut member = node.member.clone();
    member.stored = stored.to_string();
    out.push(member);
    for (name, child) in &node.children {
        emit(child, &format!("{stored}/{name}"), nodes, out);
    }
}

/// The member name an input roots at.
///
/// `file_name()` is `None` when the path ends in a component that names no directory of
/// its own: `.`, `..`, `dir/sub/..`, or a filesystem root. `.` is the commonest way to
/// say "archive the tree I am standing in" (`tar cf x.tar .`), and it used to be refused
/// with "input path has no file name component", as did any input written with a `..`
/// tail. Ask the filesystem which directory such a path denotes and use that directory's
/// own name. Only the name is derived this way: the walk still runs on the path exactly
/// as typed, so the members are the ones the kernel resolves for it, and nothing about
/// the archived content, the exclusion of the output, or the bytes of an ordinary
/// `catzip compress a.catzip dir` changes.
fn root_name(input: &Path) -> Result<String> {
    if let Some(name) = input.file_name().and_then(|s| s.to_str()) {
        return Ok(name.to_string());
    }
    let resolved = std::fs::canonicalize(input)
        .map_err(|e| Error::io(format!("resolve input {}", input.display()), &e))?;
    resolved
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::to_string)
        .ok_or(Error::InvalidInput("input path has no file name component"))
}

/// Whether the walk keeps the old "one thread per chunk, whatever the chunk is" policy.
///
/// `CAT_WALK=0` restores it; unset runs the shipped rule, which leaves a one-chunk level
/// and a one-path chunk on the calling thread. The seam exists so the two policies can be
/// measured against each other **in one binary in one window**: this box cannot resolve a
/// 30 ms difference between two binaries (an earlier sweep measured the same 10 % encoder change as
/// -38 % to +34 % of pack wall), and the whole claim here is that the threads cost more
/// than the work. A seam also makes the control control exact - `CAT_WALK=0` on both arms is the
/// same code path twice.
fn walk_always_spawn() -> bool {
    static ON: AtomicU8 = AtomicU8::new(0);
    match ON.load(Ordering::Relaxed) {
        1 => false,
        2 => true,
        _ => {
            let on = std::env::var("CAT_WALK").ok().as_deref() == Some("0");
            ON.store(if on { 2 } else { 1 }, Ordering::Relaxed);
            on
        }
    }
}

/// Walk every input, spreading the `symlink_metadata` calls over `threads`
/// workers.
///
/// The walk is one stat per member, which costs 45 us on Windows and made it 36 %
/// of a `fast` pack of a 3090-file tree (139 ms of 390 ms; the measurement log §2.24).
/// Order is preserved exactly - levels are enumerated in parallel but children
/// are sorted by name, and `emit` flattens depth-first - so the archive is
/// byte-identical to the serial walk's.
fn walk_parallel(inputs: &[PathBuf], outputs: &[PathBuf], threads: usize) -> Result<Vec<Scanned>> {
    let mut roots: Vec<(PathBuf, String)> = Vec::with_capacity(inputs.len());
    for input in inputs {
        roots.push((input.clone(), root_name(input)?));
    }
    let workers = threads.max(1);
    let mut nodes: HashMap<PathBuf, WalkNode> = HashMap::new();
    let mut level: Vec<PathBuf> = roots.iter().map(|(p, _)| p.clone()).collect();
    while !level.is_empty() {
        let chunk = level.len().div_ceil(workers).max(1);
        let err: Mutex<Option<Error>> = Mutex::new(None);
        let got: Mutex<Vec<(PathBuf, WalkNode)>> = Mutex::new(Vec::new());
        // A thread is created only where it buys parallelism, and one `stat` is not work
        // to share out. Two shapes therefore stay on the calling thread:
        //
        //   * a level that is **one chunk**, because there is nothing to run beside it.
        //     This is every level at `-T 1`, which used to spawn one thread per level to
        //     do all of that level's stats while the caller waited on it;
        //   * a chunk that is **one path**, because one `stat` costs 45 us and a scoped
        //     spawn costs the machine's contention - measured at 26.4 / 48.3 / 84.6 ms of
        //     `walk` on `binaries` at `-T` 1 / 8 / 24 for **four members**, i.e. 180 us of
        //     stat and 26-85 ms of thread.
        //
        // The work itself and the names it produces are unchanged: `got` is a set of
        // `(path, node)` merged into a `HashMap` keyed by path, and the member order is
        // `emit`'s name-sorted depth-first walk, so which thread did a `stat` was never
        // observable in an archive. `walk_chunk` below is the body both arms run.
        let walk_chunk = |part: &[PathBuf],
                          err: &Mutex<Option<Error>>,
                          got: &Mutex<Vec<(PathBuf, WalkNode)>>| {
            let mut mine = Vec::with_capacity(part.len());
            for path in part {
                match walk_one(path, outputs) {
                    Ok(node) => mine.push((path.clone(), node)),
                    Err(e) => {
                        *err.lock().unwrap() = Some(e);
                        return;
                    }
                }
            }
            got.lock().unwrap().extend(mine);
        };
        let parts: Vec<&[PathBuf]> = level.chunks(chunk).collect();
        // One chunk means no second pair of hands; a one-path chunk means no work.
        let share_out =
            |part: &&[PathBuf]| walk_always_spawn() || (parts.len() > 1 && part.len() > 1);
        std::thread::scope(|s| {
            // Spawn first, so the chunks left on this thread run beside the threads
            // rather than in front of them.
            for part in &parts {
                if !share_out(part) {
                    continue;
                }
                let err = &err;
                let got = &got;
                let walk_chunk = &walk_chunk;
                crate::archive::spawn_trace::note("walk");
                s.spawn(move || walk_chunk(part, err, got));
            }
            for part in &parts {
                if !share_out(part) {
                    walk_chunk(part, &err, &got);
                }
            }
        });
        if let Some(e) = err.into_inner().unwrap() {
            return Err(e);
        }
        let mut next: Vec<PathBuf> = Vec::new();
        for (path, node) in got.into_inner().unwrap() {
            for (_, child) in &node.children {
                next.push(child.clone());
            }
            nodes.insert(path, node);
        }
        level = next;
    }
    let mut out: Vec<Scanned> = Vec::new();
    for (path, name) in &roots {
        emit(path, name, &nodes, &mut out);
    }
    Ok(out)
}

/// Members at or below this size are kept in memory after the digest pass, so the
/// payload pass does not have to open them again. Measured on a 3090-member tree:
/// the second open plus read was 109 ms of a 324 ms `fast` pack (the measurement log §2.25).
const KEEP_MAX_FILE: u64 = 256 << 10;
/// Never hold more than this in the cache, whatever the member count. Above it the
/// pass falls back to re-reading, which is what it used to do for everything.
const KEEP_MAX_TOTAL: u64 = 64 << 20;

/// The smallest share of the logical stream a chunk map has to remove before the
/// writer keeps it. Below this the map is declined and the archive is byte-identical
/// to one packed without `--dedupe-chunks`.
///
/// The threshold is measured, not assumed. The rows it was chosen from (the measurement log
/// §2.32: 0.52 % removed costs 0.83 % of archive size, 12.6 % buys 3.01 % on `media`,
/// 39.2 % buys 38.87 % on a version series) were taken on a corpus generation that is no
/// longer on this box, and an earlier sweep re-measured every one of them:
///
/// * at the shipping 8 KiB geometry the stage removes **0.00 %** on `versioned` (322
///   chunks, all 322 unique), `media` (1,014 / 1,014) and `random` (415 / 415), 0.02 % on
///   `binaries`, 0.71 % on `tree`, 1.10 % on `smallfiles` and 0.00 % on the other ten
///   corpora - so the floor declines the map on all seventeen, and every archive is
///   byte-identical with and without the stage;
/// * where the floor *is* cleared it still loses: a 2 KiB target removes 5.49 % on `tree`
///   and 7.23 % on `smallfiles` and grows those archives **+1.257 %** and **+0.878 %** at
///   `balanced`, because LZ was coding the repeats for less than the map's per-chunk
///   bytes;
/// * and on a genuine eight-version text series the stage removes 34.4 % and still grows
///   the `balanced` archive by **+165 B** (295,087 -> 295,252).
///
/// What is left is the case the floor was never protecting against: a version series whose
/// bytes the coder *cannot* compress, where the same stage is worth -50.96 % at `balanced`
/// and -50.97 % at `ultra`. Five percent sits above the losing measurements and below that
/// winning one, which is still the right place for it; the rows above are why.
const DEDUPE_MIN_REMOVED_PCT: u64 = 5;

/// The widest the read+digest pre-pass may run, whatever `-T` says.
///
/// The pre-pass is not compression work: it opens every member, reads it into a buffer and,
/// for a member with a content key, hashes it. On this host an `open` costs ~188 us and a
/// hash reads at 15 GB/s, so the pass is syscall-bound and its width is an I/O question, not
/// a CPU one. `CAT_PHASE_TRACE`'s own `digest:` split says so: on a 269-member tree the pass
/// spends 44.8 ms of 45.5 in `read` and 0.0 ms in `hash`; on a 4 MiB corpus of four 1 MiB
/// members, where every member has a content key, it spends 1.5 and 0.4.
///
/// Measured (an earlier benchmark, paired, `-T 1`, min of nine): the phase saturates at eight
/// workers - `tree` 45.5 -> 9.1 ms between `-T 1` and `-T 8`, `smallfiles` 51.3 -> 9.8 -
/// and does not improve past that, because the filter driver serialises metadata work. Eight
/// is therefore the cap: below `-T` it never narrows the pass, above it never oversubscribes
/// a small box, and no archive byte can depend on it (`file_digests[i]` and `kept[i]` are
/// written per index, and a digest is a pure function of its member's bytes).
const PREP_MAX_WORKERS: usize = 8;

/// The width of the read+digest pre-pass, in workers.
///
/// `-T` sizes the *encoder pool*, and the pre-pass is the one pass in the writer that is not
/// part of it. Rounding it down to one worker at `-T 1` made the pre-pass **nearly four times
/// the encoder** on a tree of small files (`tree`, `-T 1`, min of nine: `digest` 45.5 ms
/// against `enc` 12.0), because a single thread had to do all 269 `open`s while twenty-three
/// cores sat idle. So
/// the pass runs at least [`PREP_MAX_WORKERS`] wide (never more than the machine's cores),
/// and at least as wide as `-T` asked for.
///
/// `CAT_PREP` is the measurement seam, in the style of `CAT_INBLOCK` and `CAT_PIPE`: `0`
/// restores the old policy (as wide as `-T` and no wider), `n >= 1` forces exactly `n`
/// workers, and an unset or unparseable value is the shipped rule.
/// Test-only shorthand for the shipped policy; the writer calls [`prep_workers_with`]
/// through [`prep_chunks`] so the seam is read once per pack.
#[cfg(test)]
fn prep_workers(threads: usize) -> usize {
    prep_workers_with(threads, prep_seam())
}

/// The `CAT_PREP` seam, parsed once per call: `None` is the shipped policy.
fn prep_seam() -> Option<usize> {
    std::env::var("CAT_PREP")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
}

fn prep_workers_with(threads: usize, seam: Option<usize>) -> usize {
    let threads = threads.max(1);
    match seam {
        Some(0) => threads,
        Some(n) => n,
        None => {
            let cores = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(threads);
            threads.max(PREP_MAX_WORKERS.min(cores))
        }
    }
}

/// How many chunks the pre-pass splits its work into, or `0` for "there is nothing to do".
///
/// A chunk is a thread, and a thread that finds nothing costs a spawn and its join for no
/// work at all - which is what a corpus of three large members saw when the width policy was
/// widened without this bound: at `-T 1` the shipped policy spawned **eight** threads to read
/// nothing, and on a box carrying other contributors' runs the `digest` phase of that pack read
/// 25.8 ms where the same build on a quiet box reads 0.1 ms. (`open` costs ~191 us per member
/// here, so this box charges for every thread it makes.)
///
/// So the pass is also bounded by `touched`: the members it will actually act on (a member at
/// or below `KEEP_MAX_FILE`, or one the plan needs a content key for). Zero such members means
/// no pass at all, which is most corpora with large members: `json`, `csv`, `binaries`,
/// `media`, `logs`, `versioned`, `enwik8`, `silesia`, `bigrand` and `big9` all hash nothing
/// and keep nothing.
///
/// The seam bypasses the work bound: `CAT_PREP` pins a width so that two policies can be
/// measured on one corpus, and `CAT_PREP=0` therefore reproduces the old policy exactly.
fn prep_chunks(threads: usize, members: usize, touched: usize) -> usize {
    let seam = prep_seam();
    let width = prep_workers_with(threads, seam).max(1);
    if seam.is_some() {
        return width.min(members.max(1));
    }
    width.min(touched)
}

/// Whether the digest pass should also keep every small member in memory.
///
/// The cache exists so the payload pass does not reopen a member it has already read. It is
/// a scheduling trade, not a byte: `kept[i]` is read by `BlockFeed::open_member` as an
/// alternative to `File::open`, so an archive is identical either way.
///
/// `CAT_KEEP=0` turns it off for a measurement.
fn keep_cache_on() -> bool {
    std::env::var("CAT_KEEP")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        != Some(0)
}

/// Read a whole small file, keeping the bytes for the payload pass, and hash them when
/// the plan needs a content key.
///
/// `hash` is false for a member that cannot dedupe against anything (see `key_needed`
/// below): the read is still worth its wall clock because it is what the payload pass
/// would otherwise do, but the XXH64 over it answers no question anybody asks.
fn read_file_keep(path: &Path, hash: bool) -> Result<(u64, Vec<u8>)> {
    let on = digest_trace();
    if on {
        DG_MEMBERS.fetch_add(1, Ordering::Relaxed);
    }
    let t_read = dg_now(on);
    let bytes =
        fs::read(path).map_err(|e| Error::io(format!("read {}: {e}", path.display()), &e))?;
    dg_add(&DG_READ_NS, t_read);
    if on {
        DG_BYTES.fetch_add(bytes.len(), Ordering::Relaxed);
        DG_KEPT.fetch_add(bytes.len(), Ordering::Relaxed);
    }
    if !hash {
        return Ok((0, bytes));
    }
    let t_hash = dg_now(on);
    let mut h = Xxh64::new();
    h.update(&bytes);
    dg_add(&DG_HASH_NS, t_hash);
    if on {
        DG_HASHED.fetch_add(bytes.len(), Ordering::Relaxed);
    }
    Ok((h.digest(), bytes))
}

/// Per mille of `b`'s sampled windows that also occur in `a`.
///
/// This is the series guard's second opinion, and its job is narrower than `DupProbe`'s:
/// it only has to answer "are these two same-sized members mostly the same bytes", with
/// windows long enough (32 B) and dense enough (every 4 KiB over 8 MiB, i.e. 2048 probes)
/// that ordinary text cannot collide its way over the 200 pm line, and it looks each of
/// `b`'s windows up *anywhere* in `a` rather than at the same offset, so a moved block
/// still counts. It is alignment-based: an edit that inserts bytes shifts every later
/// window off the grid, so a series whose versions differ by insertions is not detected -
/// the rule then simply does not fire, and the profile keeps its pinned geometry.
fn similar_slices(a: &[u8], b: &[u8]) -> u32 {
    const STEP: usize = 4 << 10;
    const WIN: usize = 32;
    fn windows(x: &[u8]) -> std::collections::HashSet<u64> {
        let mut set = std::collections::HashSet::with_capacity(x.len() / STEP + 1);
        let mut at = 0;
        while at + WIN <= x.len() {
            set.insert(crate::xxh64::xxh64(&x[at..at + WIN]));
            at += STEP;
        }
        set
    }
    let a_set = windows(a);
    let b_set = windows(b);
    if a_set.is_empty() || b_set.is_empty() {
        return 0;
    }
    let hit = b_set.iter().filter(|h| a_set.contains(h)).count() as u64;
    (hit * 1000 / b_set.len() as u64) as u32
}

/// The same measure for two files, on a bounded prefix: two unrelated 400 MB members
/// must not cost 800 MB of reads for a decision that is already settled in 8.
fn similar_files(a: &Path, b: &Path) -> Result<u32> {
    const PREFIX: u64 = 8 << 20;
    fn head(path: &Path) -> Result<Vec<u8>> {
        let f =
            File::open(path).map_err(|e| Error::io(format!("open {}: {e}", path.display()), &e))?;
        let mut buf = Vec::with_capacity(1 << 20);
        f.take(PREFIX)
            .read_to_end(&mut buf)
            .map_err(|e| Error::io(format!("read {}: {e}", path.display()), &e))?;
        Ok(buf)
    }
    Ok(similar_slices(&head(a)?, &head(b)?))
}

fn hash_file(path: &Path) -> Result<u64> {
    hash_file_probed(path, None)
}

/// Hash a file, optionally feeding at most `take` bytes of it into the shape
/// probe. The digest always covers the whole file.
fn hash_file_probed(path: &Path, probe: Option<(&mut DupProbe, u64)>) -> Result<u64> {
    let on = digest_trace();
    if on {
        DG_MEMBERS.fetch_add(1, Ordering::Relaxed);
    }
    let t_open = dg_now(on);
    let mut f =
        File::open(path).map_err(|e| Error::io(format!("open {}: {e}", path.display()), &e))?;
    let mut h = Xxh64::new();
    // Sized to the file, capped at the old figure: a tree of small files was paying a
    // 1 MiB allocation, and a 1 MiB first touch of it, to read a few kilobytes - 1723
    // files in `smallfiles` meant 1.7 GiB of allocator traffic for 18 MB of input. The
    // digest covers exactly the same bytes either way.
    let cap = match f.metadata() {
        Ok(m) => (m.len() as usize).clamp(4096, 1 << 20),
        Err(_) => 1 << 20,
    };
    let mut buf = vec![0u8; cap];
    dg_add(&DG_OPEN_NS, t_open);
    let mut probe = probe;
    loop {
        let t_read = dg_now(on);
        let n = f
            .read(&mut buf)
            .map_err(|e| Error::io(format!("read {}: {e}", path.display()), &e))?;
        dg_add(&DG_READ_NS, t_read);
        if n == 0 {
            break;
        }
        let t_hash = dg_now(on);
        h.update(&buf[..n]);
        dg_add(&DG_HASH_NS, t_hash);
        if on {
            DG_BYTES.fetch_add(n, Ordering::Relaxed);
            DG_HASHED.fetch_add(n, Ordering::Relaxed);
        }
        if let Some((p, left)) = probe.as_mut() {
            let take = (*left as usize).min(n);
            if take > 0 {
                p.feed(&buf[..take]);
                *left -= take as u64;
            }
        }
    }
    Ok(h.digest())
}

/// How much of the input repeats itself at a distance of at least 8 MiB.
///
/// This is the shape test that decides the `max` block geometry. Data with
/// distant repeats is snapshot/version data: one block holding several versions
/// forces a single codec on an expensive reference copy and its almost free
/// duplicates, which is exactly the case the 8 MiB geometry wins (versioned
/// 48.814 -> 61.059 measured). Data without distant repeats keeps the largest
/// block, where CM gets the most context. The probe is fed from the pass that
/// already hashes every file, so it costs a hash of 24 bytes every 1024.
pub struct DupProbe {
    /// hash -> (position first seen, file index first seen)
    first: HashMap<u64, (u64, u32)>,
    pos: u64,
    next_sample: u64,
    file: u32,
    samples: u64,
    hits: u64,
    cross_hits: u64,
    /// Samples taken in the current file, and how many of them copy an earlier
    /// file from at least 4 MiB back.
    file_samples: u64,
    file_cross: u64,
    /// Printable bytes in the current file. This is how the block plan learns
    /// whether a corpus mixes text-like and binary files, which is what makes
    /// per-file blocks pay (canterbury +9.4 %) or lose (smallfiles -37 %).
    file_bytes: u64,
    file_printable: u64,
}

impl Default for DupProbe {
    fn default() -> Self {
        Self::new()
    }
}

impl DupProbe {
    pub fn new() -> Self {
        DupProbe {
            first: HashMap::new(),
            pos: 0,
            next_sample: 0,
            file: 0,
            samples: 0,
            hits: 0,
            cross_hits: 0,
            file_samples: 0,
            file_cross: 0,
            file_bytes: 0,
            file_printable: 0,
        }
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        const STEP: u64 = 1024;
        const K: usize = 24;
        const FAR: u64 = 4 << 20;
        self.file_bytes += bytes.len() as u64;
        self.file_printable += bytes
            .iter()
            .filter(|&&b| (0x20..0x7f).contains(&b) || b == 10 || b == 9 || b == 13)
            .count() as u64;
        while self.next_sample < self.pos + bytes.len() as u64 {
            let at = (self.next_sample - self.pos) as usize;
            if at + K > bytes.len() {
                self.next_sample = self.pos + bytes.len() as u64 + STEP;
                break;
            }
            let h = crate::xxh64::xxh64(&bytes[at..at + K]);
            match self.first.get(&h) {
                Some(&(first_pos, first_file)) => {
                    if self.next_sample >= first_pos + FAR {
                        self.hits += 1;
                        if first_file != self.file {
                            self.cross_hits += 1;
                            self.file_cross += 1;
                        }
                    }
                }
                None => {
                    self.first.insert(h, (self.next_sample, self.file));
                }
            }
            self.samples += 1;
            self.file_samples += 1;
            self.next_sample += STEP;
        }
        self.pos += bytes.len() as u64;
    }

    /// Samples taken so far, and how many of them repeated a *different* file at
    /// least 4 MiB away. Copying earlier files is the signal for snapshot data;
    /// a file repeating its own structure is not.
    pub fn counters(&self) -> (u64, u64) {
        (self.cross_hits, self.samples)
    }

    /// Move to the next file. The totals keep running; the per-file counters
    /// restart, because the decision that picks the block geometry asks how much
    /// of a *single* file is a copy of earlier data.
    pub fn next_file(&mut self) {
        self.file += 1;
        self.file_samples = 0;
        self.file_cross = 0;
        self.file_bytes = 0;
        self.file_printable = 0;
    }

    /// Per mille of the current file's bytes that are printable ASCII.
    pub fn file_printable_pm(&self) -> u32 {
        if self.file_bytes == 0 {
            0
        } else {
            (self.file_printable * 1000 / self.file_bytes) as u32
        }
    }

    /// Per mille of this file's samples that copy an earlier file from at least
    /// 4 MiB back. Near 1000 means the file is a snapshot of data the archive
    /// already holds.
    pub fn file_coverage_pm(&self) -> u32 {
        if self.file_samples == 0 {
            0
        } else {
            (self.file_cross * 1000 / self.file_samples) as u32
        }
    }

    /// Per mille of all samples that copy a different file from at least 4 MiB
    /// earlier.
    pub fn cross_share_pm(&self) -> u32 {
        if self.samples == 0 {
            0
        } else {
            (self.cross_hits * 1000 / self.samples) as u32
        }
    }

    /// Per mille of the samples that also occur at least 4 MiB earlier.
    pub fn far_repeat_pm(&self) -> u32 {
        if self.samples == 0 {
            0
        } else {
            (self.hits * 1000 / self.samples) as u32
        }
    }
}

/// Bytes of physical memory, or `None` where the machine will not say.
///
/// Standard library only, so no dependency is added for one number: a Windows FFI to
/// `GlobalMemoryStatusEx` in `kernel32`, and `/proc/meminfo`'s `MemTotal` elsewhere. A
/// `None` is not an error - [`pool_budget`] then keeps the caller's figure, which is
/// exactly the previous behaviour on a target that cannot report memory.
///
/// **The one `unsafe` in this crate, and it is per-item.** `src/lib.rs:11` is
/// `#![deny(unsafe_code)]` and the library rules say "no `unsafe`"; the only way to ask
/// Windows how much RAM it has without a dependency is a foreign call, so the exception is
/// scoped to this function with `#[allow(unsafe_code)]` instead of being argued crate-wide.
/// The safety argument is one struct and one call: `MEMORYSTATUSEX`'s layout is fixed by
/// `#[repr(C)]`, its `length` field is set to its own size as the API requires, the call
/// writes only into the stack value this function owns, and a zero return becomes `None`.
#[cfg(windows)]
#[allow(unsafe_code)]
fn physical_memory() -> Option<u64> {
    /// `MEMORYSTATUSEX` (`winbase.h`, 64 bytes). `#[repr(C)]` is load-bearing: the API
    /// writes 64 bytes through the pointer, so a reordered struct would scatter the
    /// figures into the wrong fields and `total_phys` would be a page-file size.
    #[repr(C)]
    struct MemoryStatusEx {
        length: u32,
        memory_load: u32,
        total_phys: u64,
        avail_phys: u64,
        total_page_file: u64,
        avail_page_file: u64,
        total_virtual: u64,
        avail_virtual: u64,
        avail_extended_virtual: u64,
    }
    // Edition 2021 (`Cargo.toml`) accepts the bare `extern "system" { .. }` form; the
    // `unsafe` marker on it is what edition 2024 requires and what 1.82 (this crate's
    // `rust-version`) accepts in either edition, so writing it now keeps the block
    // edition-agnostic. Declared inside the function: the symbol is nobody else's.
    unsafe extern "system" {
        fn GlobalMemoryStatusEx(buffer: *mut MemoryStatusEx) -> i32;
    }
    let mut status = MemoryStatusEx {
        length: core::mem::size_of::<MemoryStatusEx>() as u32,
        memory_load: 0,
        total_phys: 0,
        avail_phys: 0,
        total_page_file: 0,
        avail_page_file: 0,
        total_virtual: 0,
        avail_virtual: 0,
        avail_extended_virtual: 0,
    };
    // SAFETY: `status` is a live, aligned, `repr(C)` MEMORYSTATUSEX whose `length` field
    // the API requires to be its own size (it is); the call writes into `status` only and
    // reads nothing else this function owns.
    let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
    (ok != 0 && status.total_phys > 0).then_some(status.total_phys)
}

#[cfg(not(windows))]
fn physical_memory() -> Option<u64> {
    // `/proc/meminfo`'s first line is `MemTotal:       16384 kB`. A BSD or a macOS has no
    // such file, which is the `None` arm the caller already handles.
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    let line = text.lines().find(|l| l.starts_with("MemTotal:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb.saturating_mul(1024))
}

/// Floor of the adaptive pool budget: the figure the pool shipped with before an earlier sweep. Going
/// below it would narrow a ratio lane's window past what already ran, on a box too small
/// to hold even that.
const POOL_BUDGET_MIN: u64 = 4 << 30;

/// Ceiling of the adaptive pool budget.
///
/// 16 GiB is where every preset's *real* concurrency - `window x candidates the block
/// actually runs` - reaches the 24-thread pool on this crate's geometry, so more budget
/// buys nothing: `max` at 967 MiB/block and 27 MiB blocks fits 16 blocks = 32 passes,
/// capped at 24; `mid` at 292 MiB/block needs 24 threads' worth of one-pass blocks, which
/// is 7 GiB; `midfast` less still (the earlier notes section 2).
const POOL_BUDGET_MAX: u64 = 16 << 30;

/// The budget the block pool is allowed to hold in flight.
///
/// `--pool-memory` when set, else a quarter of physical memory clamped to
/// [`POOL_BUDGET_MIN`]..[`POOL_BUDGET_MAX`], else - on a machine that cannot report its
/// memory - the `memory` figure the caller passed, which is the previous behaviour.
///
/// `memory` is **not** a ceiling on this figure and the floor is why: the pool shipped at
/// exactly 4 GiB whatever the machine had, so a quarter of a small box still rounds up to
/// the same 4 GiB and no machine gets a narrower window than it ran before. A caller that
/// wants a smaller footprint than that sets `--pool-memory` explicitly, which is the only
/// thing this function reads when it is present.
///
/// **This cannot change an archive byte, and `memory` can.** The pool's budget reaches the
/// encoder as three scheduling decisions only: `codec::plan_pool`'s window, the window's
/// block count (hence how often the scope joins), and the backpressure gate in
/// [`seal_block`]. The *decision* gates all keep reading `memory`: the CDC admission test
/// (`:4238`, `:4248`) and the chunker cap (`:4279`). See the field docs on
/// [`Options::pool_memory`] and the earlier notes section 5 for why a
/// window cannot move a payload (a block's bytes depend on the block, its predecessor and
/// the knobs; candidates are compared by length in a fixed order, and `cm_tables` only
/// bounds `run_wave`'s batch width).
pub fn pool_budget(memory: u64, pool: Option<u64>) -> u64 {
    if let Some(bytes) = pool {
        return bytes.max(1);
    }
    match physical_memory() {
        Some(total) => (total / 4).clamp(POOL_BUDGET_MIN, POOL_BUDGET_MAX),
        None => memory,
    }
}

/// Read up to `cap` bytes of the files that will be encoded and report how much
/// of it repeats at a distance of at least 4 MiB.

/// Bytes of encoder state the writer charges per block in flight.
///
/// The pool is `--memory / per_block` blocks, so an estimate that is too high runs
/// fewer blocks than the machine has cores and one that is too low overcommits the
/// budget. This is a policy constant, not a measurement of the call; each arm carries
/// the arithmetic behind its number.
fn per_block_bytes(profile: Profile, block_size: usize) -> usize {
    match profile {
        // The token lane at depth 1 holds the block, its token buffer, the 2^15-slot hash
        // head and the 64 KiB chain ring - and no parse tables, no model and no
        // candidate copies. Three bytes per input byte is the block, its payload and the
        // slack a `-b` override can spend on the ring.
        Profile::Fastest => block_size * 3 + (1 << 20),
        Profile::Fast => block_size * 4 + (1 << 20),
        // `balanced` runs one `fast` pass and one LZ pass per block on the block's own
        // thread, so its footprint is the finder's: `prev` + `prev_long` at one u32 per
        // input byte each, plus a `head`/`head_long` pair that stops growing at 2^22 and
        // 2^21 entries (`src/lz/finder.rs:65-80`). That is 8 B per input byte and 24.25 MiB
        // fixed, and the paths that hold two buffers at once (`filtered`, `tokenised`,
        // the greedy payload) add at most 5 B per byte, so 13 B/byte plus 32 MiB covers
        // an 8 MiB block at 136 MiB and a 32 MiB block at 448 MiB.
        //
        // The old figure was 36 B/input byte + 1 MiB, taken from the engine's
        // level-8 tables; it charged an 8 MiB block 289 MiB for ~112 MiB of allocation.
        // The pool is `4 GiB / per_block` blocks in flight, so that held `balanced` to
        // 14 of a 24-thread pool on any corpus above 192 MB - and to 3 blocks, 2 in
        // flight, on a version series, which is the one shape `balanced` gives a 32 MiB
        // block (measured with `CAT_POOL_TRACE=1`: versioned, -T 24, 2 workers of 24).
        Profile::Balanced | Profile::FastPlus => (32 << 20) + block_size * 13,
        // `Ultra` also pays the PAQ lane's charge per block, only for the blocks that will
        // actually run it (`codec::pq_block_memory`, below). Charging 1 GiB to every block
        // of the profile instead would size this window at one and run silesia - where the
        // lane loses - 37 % slower for an identical archive.
        //
        // It holds *three* CM counter tables per block: the four candidate passes are
        // trialled concurrently (3 x 256 MiB at 2^27 - the two counter schemes, the V24
        // pair lane and the selector lane), which is byte-identical and faster, and the
        // charge has to say so or the pool admits more footprint than it was given.
        // Measured before the fix: 4,518 MiB peak on canterbury against a 4 GiB budget.
        // ... and the indirect line lane (method 70) makes it a fourth 2^27 table.
        Profile::Ultra => (136 << 20) + (1024 << 20) + block_size * 2,
        // `max` and `mid` also hold two: the block's first candidate and the second one
        // (line model or selector lane) are trialled concurrently, which is byte-identical
        // and faster (the measurement log §2.74). 2 x 2^26 counters is 2 x 128 MiB.
        Profile::Max | Profile::Mid => (136 << 20) + (128 << 20) + block_size * 2,
        // `midfast` runs one CM pass, and that pass is the **plain** V11 lane, never a
        // pair: `primary()` takes the pair branch only under `dense && big_match`, and
        // `dense_text` requires `max`/`ultra` (`src/codec/mod.rs:3068`). At
        // `MIDFAST_MEM_BITS = 24` that is a 32 MiB two-byte slot plus the 2^22-slot match
        // tables and the 4 MiB mixer ceiling - 44 MiB, not the 76 a pair slot would take
        // (`cm::candidate_bytes(24, false, false)`; the earlier notes
        // section 2b). This figure is dead for planning - `plan_pool` charges the ratio
        // lanes (`:4635`) - and is kept true only so a reader cannot copy a wrong number.
        Profile::MidFast => (136 << 20) + (44 << 20) + block_size * 2,
    }
}

/// Wall-clock split of a pack, printed by `write_archive` when `CAT_PHASE_TRACE` is set.
///
/// The four phases are the ones the writer has always had, so the numbers say which of
/// them a change has to move: `walk` (the directory tree), `digest` (every input byte hashed
/// before the plan, which is also where the series probe runs), `plan` (block geometry and
/// the entry table) and `data` (read, encode, write). A speed lane's ceiling is the sum of
/// the serial ones, so this is the first thing to read before optimising a scheduler.
struct PhaseTrace {
    at: Instant,
    on: bool,
    marks: Vec<(&'static str, f64)>,
}

impl PhaseTrace {
    fn new() -> Self {
        PhaseTrace {
            at: Instant::now(),
            on: std::env::var_os("CAT_PHASE_TRACE").is_some(),
            marks: Vec::new(),
        }
    }

    fn mark(&mut self, what: &'static str) {
        if !self.on {
            return;
        }
        let now = Instant::now();
        self.marks
            .push((what, now.duration_since(self.at).as_secs_f64() * 1e3));
        self.at = now;
    }

    fn report(&self) {
        if !self.on {
            return;
        }
        let body: Vec<String> = self
            .marks
            .iter()
            .map(|(n, ms)| format!("{n}={ms:.1}ms"))
            .collect();
        eprintln!("phases: {}", body.join(" "));
    }
}

/// Digest-phase instrumentation, printed by `write_archive` when `CAT_PHASE_TRACE` is set.
///
/// `CAT_PHASE_TRACE`'s `digest` mark is the whole pre-pass, which is three different things
/// on three different resources: an **open** (a syscall, and on this host the expensive
/// one), a **read** (a copy out of the page cache) and a **hash** (15 GB/s of pure CPU). A
/// pre-pass that is 90 % open cannot be helped by a wider pool or a cheaper hash, and one
/// that is 90 % hash cannot be helped by a warmer cache - so the split is printed, not
/// inferred, exactly like `stages:` splits the data phase.
///
/// The read clock stops before the hash starts on the same buffer, so `hash` is the cost of
/// `Xxh64` over bytes already in memory and `read` is the I/O alone. `bytes` is what the
/// pass pulled in, `hashed` is how much of that it hashed (a member without a content key is
/// read for the small-file cache and not hashed), and `kept` is what the cache retained.
///
/// Per process and accumulated across archives, like `POOL_*` and `STAGE_*`.
static DG_OPEN_NS: AtomicUsize = AtomicUsize::new(0);
static DG_READ_NS: AtomicUsize = AtomicUsize::new(0);
static DG_HASH_NS: AtomicUsize = AtomicUsize::new(0);
static DG_BYTES: AtomicUsize = AtomicUsize::new(0);
static DG_HASHED: AtomicUsize = AtomicUsize::new(0);
static DG_KEPT: AtomicUsize = AtomicUsize::new(0);
static DG_MEMBERS: AtomicUsize = AtomicUsize::new(0);

/// Whether the digest detail line is wanted, read once.
///
/// It rides on `CAT_PHASE_TRACE` because it is a sub-split of a mark that only exists when
/// that is set: one diagnostic switch for one pack, not two that have to be remembered
/// together.
fn digest_trace() -> bool {
    static ON: AtomicUsize = AtomicUsize::new(0);
    match ON.load(Ordering::Relaxed) {
        1 => false,
        2 => true,
        _ => {
            let on = std::env::var_os("CAT_PHASE_TRACE").is_some();
            ON.store(if on { 2 } else { 1 }, Ordering::Relaxed);
            on
        }
    }
}

#[inline]
fn dg_now(on: bool) -> Option<Instant> {
    if on {
        Some(Instant::now())
    } else {
        None
    }
}

#[inline]
fn dg_add(counter: &AtomicUsize, t: Option<Instant>) {
    if let Some(t) = t {
        counter.fetch_add(t.elapsed().as_nanos() as usize, Ordering::Relaxed);
    }
}

/// Print the digest sub-split, and reset it, once per archive.
///
/// `files` is how many file members the walk found, so the line also says how many the pass
/// did *not* touch: a member whose size is unique has no content key to compute and no cache
/// to fill, and the pass skipping it is why a corpus of large files shows a `digest` mark of
/// 0.2 ms rather than one proportional to its size.
fn digest_report(files: usize) {
    if !digest_trace() {
        return;
    }
    let ms = |a: &AtomicUsize| a.swap(0, Ordering::Relaxed) as f64 / 1e6;
    let mib = |a: &AtomicUsize| a.swap(0, Ordering::Relaxed) as f64 / (1024.0 * 1024.0);
    let members = DG_MEMBERS.swap(0, Ordering::Relaxed);
    eprintln!(
        "digest: touched={members} untouched={} open={:.1}ms read={:.1}ms hash={:.1}ms \
         bytes={:.2}MiB hashed={:.2}MiB kept={:.2}MiB",
        files.saturating_sub(members),
        ms(&DG_OPEN_NS),
        ms(&DG_READ_NS),
        ms(&DG_HASH_NS),
        mib(&DG_BYTES),
        mib(&DG_HASHED),
        mib(&DG_KEPT),
    );
}

/// Pool instrumentation, printed by `write_archive` when `CAT_POOL_TRACE` is set.
///
/// A starved pool is invisible in wall time - it looks like a slow codec - so the
/// scheduler is measured directly: workers spawned per window, blocks per window,
/// windows, and the largest number of blocks encoded at the same instant.
static POOL_MAX_INFLIGHT: AtomicUsize = AtomicUsize::new(0);
static POOL_WORKERS: AtomicUsize = AtomicUsize::new(0);
static POOL_WINDOW: AtomicUsize = AtomicUsize::new(0);
static POOL_WINDOWS: AtomicUsize = AtomicUsize::new(0);
/// Blocks encoded, and the pool's busy and available time in nanoseconds, for the
/// utilisation column. `busy / (workers x window wall)` is what fraction of the workers a
/// window actually used, which is the number a block size has to be judged by: two
/// geometries can take the same wall time with the pool at 90 % and at 40 %.
static POOL_BLOCKS: AtomicUsize = AtomicUsize::new(0);
static POOL_BUSY_NS: AtomicUsize = AtomicUsize::new(0);
static POOL_AVAIL_NS: AtomicUsize = AtomicUsize::new(0);

/// Stage instrumentation, printed by `write_archive` when `CAT_STAGE_TRACE` is set.
///
/// `CAT_PHASE_TRACE` splits a pack into walk/digest/plan/data, and `data` is the whole
/// pipeline: read, encode and write. A pipeline that stops scaling cannot be diagnosed
/// from `data` alone, because the three stages fail differently - a read that is not
/// overlapped and a write that is not overlapped both show up as the same flat number,
/// and so does a pool with nothing to do.
///
/// Four clocks, all per process (they accumulate across archives, like `POOL_*`, so a
/// one-archive CLI run is the case they are meant for):
///
/// * `feed` the producer's `next_block`, which on the caller's thread is the read. With
///   the pipeline thread on, this thread only *waits* on the bounded channel, so `feed`
///   is then the exposed read time rather than the read time.
/// * `enc`   `encode_window`: the whole window, so it includes the emitting this thread
///   does while the pool is still working. It is the window's wall clock, not a stage of
///   its own, and that is the number a pipeline change has to move.
/// * `emit` the sum of the per-block emit work: header format, `write_all` of every
///   payload, the digests, the parity. Summed across blocks, so with the streamed emit it
///   can exceed `enc` only if the emitter were the only thing running.
/// * `spawn` the part of the window spent inside `std::thread::scope` spawning the
///   workers, which is what says whether a window is big enough to pay for its threads.
///
/// Measured on the tree before the streamed emit they are what named the bound: at
/// `-T 24` on `binaries`, `feed` 9.6 ms + `enc` 14.3 ms + `emit` 7.4 ms, three serial
/// stages with the emitter's 7.4 ms constant at *every* thread count.
static STAGE_FEED_NS: AtomicUsize = AtomicUsize::new(0);
static STAGE_ENC_NS: AtomicUsize = AtomicUsize::new(0);
static STAGE_EMIT_NS: AtomicUsize = AtomicUsize::new(0);
static STAGE_SPAWN_NS: AtomicUsize = AtomicUsize::new(0);
/// `enc` split in two, so a speed lane can name what it is paying.
///
/// `enc` is one worker's whole block: `codec::encode_with_history` and then
/// [`block_digests`]' two XXH64 passes. They are different resources - a parse with a
/// match copy against a linear memory walk - and an earlier sweep "the encode is 5-12 % of a
/// pack" was a statement about their sum. Pricing them apart is what lets the container's
/// share be subtracted before a codec change is judged, and it is the pair of numbers a
/// checksum change has to move.
///
/// Same switch as the rest of `stages:`: one diagnostic, four clocks.
static STAGE_COMPUTE_NS: AtomicUsize = AtomicUsize::new(0);
static STAGE_DIGEST_NS: AtomicUsize = AtomicUsize::new(0);

/// Whether `CAT_STAGE_TRACE` asked for the stage clocks, read once.
fn stage_trace() -> bool {
    static ON: AtomicUsize = AtomicUsize::new(0);
    match ON.load(Ordering::Relaxed) {
        1 => false,
        2 => true,
        _ => {
            let on = std::env::var_os("CAT_STAGE_TRACE").is_some();
            ON.store(if on { 2 } else { 1 }, Ordering::Relaxed);
            on
        }
    }
}

/// Whether `CAT_POOL_TRACE` asked for the scheduler counters, read once.
///
/// The inflight pair used to be unconditional, which put four contended atomic
/// read-modify-writes on a shared cache line in every block's path - in the one place a
/// speed lane cannot afford them. The counters are a diagnostic, so they are paid for only
/// when the diagnostic is on.
fn pool_trace() -> bool {
    static ON: AtomicUsize = AtomicUsize::new(0);
    match ON.load(Ordering::Relaxed) {
        1 => false,
        2 => true,
        _ => {
            let on = std::env::var_os("CAT_POOL_TRACE").is_some();
            ON.store(if on { 2 } else { 1 }, Ordering::Relaxed);
            on
        }
    }
}

/// A block's encoded form together with the two XXH64s the container needs for it.
///
/// Both digests were computed in the emit loop - the one part of a pack that is serial by
/// construction - while the pool that encoded the block sat idle. They are pure functions
/// of the block and its payload, so the worker that produced the payload computes them:
/// the values are the same ones (`xxh64` of the same bytes), only the thread changed.
type EncodedBlock = (codec::Encoded, u64, u64);

/// Why `encode_window` takes its blocks as `Arc<Vec<u8>>` and not `Vec<u8>`.
///
/// The streamed emit has to be able to hand a stored block's buffer to the writer thread
/// *without copying it*, and it cannot take the buffer out of `blocks`: the pool is still
/// reading the other blocks of the window through that same slice. A reference count is the
/// cheapest thing that says both - the workers borrow through it, the emit clones it (one
/// atomic, not one megabyte), and the last owner puts the buffer back in the block pool.

/// The header's payload digest and the index's decoded-bytes digest for one block.
///
/// For a stored block the payload *is* the block, so the two digests are one value and one
/// pass (`stored_digest`); every other codec hashes different bytes twice. `enc` must be
/// the encoding of exactly `raw`. That the two are one number for a stored block was worth
/// +5.9 % to +8.7 % of the pack on 330 MB of incompressible data when it was found
/// (the earlier notes §2); this is the same saving, moved off the one
/// thread that could not parallelise it.
fn block_digests(raw: &[u8], enc: &codec::Encoded) -> (u64, u64) {
    let stored = codec::stored_digest(enc.stored_bytes(raw));
    if enc.codec == codec::CODEC_STORE {
        (stored, stored)
    } else {
        (stored, crate::xxh64::xxh64(raw))
    }
}

/// One block's worker time: the encode, then the two digests, with the split traced.
///
/// The two halves are charged to `STAGE_COMPUTE_NS` and `STAGE_DIGEST_NS` so the `stages:`
/// line can say how much of `enc` is the codec and how much is the container's own
/// checksums. The clocks are read only when the trace asked for it, exactly like the
/// pool's: this is the inner loop of the one profile whose only claim is throughput, and
/// it does not pay two `Instant::now()` calls for a number nobody reads.
fn encode_and_digest(
    raw: &[u8],
    profile: Profile,
    history: Option<(u32, &[u8])>,
    words: codec::WordMode,
    knobs: codec::Knobs,
) -> EncodedBlock {
    let trace = stage_trace();
    let t = trace.then(Instant::now);
    let enc = codec::encode_with_history(raw, profile, history, words, knobs);
    if let Some(t) = t {
        STAGE_COMPUTE_NS.fetch_add(t.elapsed().as_nanos() as usize, Ordering::Relaxed);
    }
    let t = trace.then(Instant::now);
    let (stored, raw_digest) = block_digests(raw, &enc);
    if let Some(t) = t {
        STAGE_DIGEST_NS.fetch_add(t.elapsed().as_nanos() as usize, Ordering::Relaxed);
    }
    (enc, stored, raw_digest)
}

/// Run one window's blocks through the pool, handing each encoded block to `sink` in
/// **block order**, as soon as every block before it is ready.
///
/// The sink is what lets a pack overlap its two serial ends. Until an earlier sweep this
/// function joined every worker and returned the whole window, and only then did
/// `flush_window` begin writing payloads - so a window was `encode` (parallel) followed
/// by `emit` (one thread, nothing else running), and the archive's own pipeline was
/// `read + encode + write` added together rather than overlapped. `CAT_STAGE_TRACE=1`
/// on `binaries` at `-T 24` prices it: `emit` is a constant 7.3-9.4 ms at *every* thread
/// count, which is 24 % of a 31.3 ms pack, and `feed` (the read) grows from 1.6 ms at
/// `-T 1` to 9.6 ms at `-T 24` with nothing to hide behind. Neither stage has any
/// dependency on the other: block `i` is written from its own payload and its own raw
/// bytes, so writing block 0 while blocks 1.. are still encoding changes *when* the
/// write happens and not one byte of what it writes.
///
/// Blocks complete out of order, so results land in `slots` and the sink is called for
/// the longest ready prefix (`ready`). The order they are written is still the order
/// they were handed in, which is what keeps the archive identical; the order they are
/// *encoded* in never mattered (`encode_with_history` is a pure function of the block,
/// its history and the knobs).

/// Which cross-block window the `balanced` lane uses, read once (an earlier sweep).
///
/// The default is `""`: `balanced` blocks stay independent and the archive is
/// byte-identical to the previous build. `chain` (an earlier sweep's measured arm) primes block *i* with
/// the raw previous block - the contract `mid` and `max` already use (`BLOCK_FLAG_HISTORY`,
/// decoded in order) - and `anchor` primes every block with the archive's first block
/// (the `ultra` contract, which still decodes in parallel).
///
/// It stays off because the an earlier sweep measurement priced the chain at +1.14 % of pooled ratio
/// for -47 % pack on enwik8 and -77 % extract (the earlier notes): the decode has to
/// walk the window in order, which costs 20x the decode budget. `anchor` keeps decode
/// parallel and buys +0.80 %, under the round's own 1 % gate.
fn xwin_mode() -> &'static str {
    static M: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    M.get_or_init(|| std::env::var("CAT_XWIN").unwrap_or_default())
}

fn encode_window<F>(
    blocks: &[(u32, std::sync::Arc<Vec<u8>>)],
    first_index: u32,
    profile: Profile,
    threads: usize,
    tail: Option<&[u8]>,
    anchor: Option<(u32, &[u8])>,
    words: codec::WordMode,
    knobs: codec::Knobs,
    series: bool,
    tracker: Option<&Arc<WriterProgress>>,
    mut sink: F,
) -> Result<()>
where
    F: FnMut(usize, EncodedBlock) -> Result<()>,
{
    let n = blocks.len();
    if n == 0 {
        return Ok(());
    }

    // A block may run its two candidate passes side by side when the window has more
    // workers than blocks. The LZ lanes (`fast`, `balanced`) queue a whole-block pass
    // per candidate - the plain parse and the word-tokenised one - so they fill the
    // pool at half the thread count, exactly the `lanes` accounting `mid`/`max` already
    // get at `src/archive/writer.rs:1700`. This changes *when* the passes run, never
    // which block they run over or which payload wins, so the archive is unchanged;
    // with the pool already full (`2n > threads`) the passes stay serial, because a
    // second thread per block there only oversubscribes it.
    // `CAT_INBLOCK` is the measurement seam, in the style of `CAT_CM_BITS`: 0 forces
    // the serial schedule, 2 relaxes the target from `2n <= threads` to `n <= threads`
    // (one candidate per core rather than one per spare core). An unset or unknown
    // value is the shipped policy.
    let policy = std::env::var("CAT_INBLOCK")
        .ok()
        .and_then(|v| v.parse::<u32>().ok());
    let mut knobs = knobs;
    knobs.parallel = threads > 1
        && match policy {
            Some(0) => false,
            Some(2) => n <= threads,
            _ => n.saturating_mul(2) <= threads,
        };
    // The history of block i is the raw content of block i-1: inside the window
    // that is the previous item, and for the first item it is the last block of
    // the previous window. The ratio lanes spend it on every block; the fast lane only
    // inside a detected version series, where the blocks are whole versions and the
    // predecessor is the version before. Off a series the fast lane keeps its independent
    // blocks, so no other corpus can change a byte.
    let xwin = xwin_mode();
    let xwin_bal = profile == Profile::Balanced && !xwin.is_empty() && xwin != "off";
    let history_for = |i: usize| -> Option<(u32, &[u8])> {
        if !(matches!(
            profile,
            Profile::Max | Profile::Mid | Profile::MidFast | Profile::Ultra
        ) || (series && profile == Profile::Fast)
            || xwin_bal)
        {
            return None;
        }
        // `ultra` primes every block from one anchor: same prefix for all of them, so the
        // decoder resolves the anchor once and then decodes the rest in parallel. The
        // first block of the archive has no anchor to use and stays cold.
        if profile == Profile::Ultra || (xwin_bal && xwin == "anchor") {
            return match anchor {
                Some((id, bytes)) if first_index + i as u32 > 0 && !bytes.is_empty() => {
                    Some((id, bytes))
                }
                _ => None,
            };
        }
        if i == 0 {
            return tail
                .filter(|t| !t.is_empty())
                .and_then(|t| first_index.checked_sub(1).map(|id| (id, t)));
        }
        Some((first_index + i as u32 - 1, blocks[i - 1].1.as_slice()))
    };
    // One block's worker time, with its progress meter installed for the codec loops.
    // The meter is scoped to this block: a tick from a candidate thread credits only
    // that thread's block, and the emit loop still owns `blocks_done` and the archive.
    let encode_one = |i: usize| -> EncodedBlock {
        let meter = tracker.map(|t| t.block_meter(blocks[i].1.len() as u64));
        let enc = {
            let guard = progress::enter_meter_opt(meter.clone());
            let enc = encode_and_digest(&blocks[i].1, profile, history_for(i), words, knobs);
            drop(guard);
            enc
        };
        // The block's whole byte weight is credited here, after every codec candidate
        // (including the ones that never reported) has returned. `block_written` still
        // counts finished blocks later, in the emit loop.
        if let Some(meter) = &meter {
            meter.finish();
        }
        enc
    };
    if threads <= 1 || n == 1 {
        for i in 0..n {
            let enc = encode_one(i);
            sink(i, enc)?;
        }
        return Ok(());
    }
    let workers = threads.min(n);
    // One block is a pure function of its bytes, its history and the knobs, so *which*
    // worker encodes it cannot change a byte - only when. That is what makes the claim
    // policy a free variable, and `CAT_CLAIM` is the seam that puts both policies in one
    // binary so they can be measured against each other in one window:
    //
    //   0 (default) the shared queue: one `fetch_add` per block, and a channel to publish
    //                the payload to the emitting thread.
    //   1            a per-worker stride: worker `w` takes blocks `w, w + workers, ...`,
    //                collects them in its own `Vec` and hands it back at join. No atomic,
    //                no lock. This is the variant that answers "is the queue the cost?"
    //                from the other side: if a strided pool and a claimed pool measure the
    //                same, the queue was never the cost.
    let stride = std::env::var("CAT_CLAIM")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        == Some(1);
    let trace = pool_trace();
    let t_window = Instant::now();
    if stride {
        let parts: Vec<Vec<(usize, EncodedBlock)>> = std::thread::scope(|s| {
            let mut hs = Vec::with_capacity(workers);
            for w in 0..workers {
                let encode_one = &encode_one;
                crate::archive::spawn_trace::note("pool");
                hs.push(s.spawn(move || {
                    let mut mine: Vec<(usize, EncodedBlock)> = Vec::new();
                    let mut busy = 0usize;
                    let mut i = w;
                    while i < n {
                        // The clock is read only when the trace asked for it: two
                        // `Instant::now()` calls per block are ~50 ns, which is nothing in a
                        // 4 MiB block and 0.003 % of a 64 KiB one, but a speed lane does not
                        // pay for a counter nobody reads.
                        let t = trace.then(Instant::now);
                        let enc = encode_one(i);
                        if let Some(t) = t {
                            busy += t.elapsed().as_nanos() as usize;
                        }
                        mine.push((i, enc));
                        i += workers;
                    }
                    if trace {
                        POOL_BUSY_NS.fetch_add(busy, Ordering::Relaxed);
                        POOL_BLOCKS.fetch_add(mine.len(), Ordering::Relaxed);
                    }
                    mine
                }));
            }
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        // A stride hands every block back, so the order to write in is the index order
        // and not the order the vectors came back in.
        let mut slots: Vec<Option<EncodedBlock>> = (0..n).map(|_| None).collect();
        for (i, enc) in parts.into_iter().flatten() {
            slots[i] = Some(enc);
        }
        for (i, enc) in slots.into_iter().enumerate() {
            sink(i, enc.unwrap())?;
        }
    } else {
        let next = AtomicUsize::new(0);
        // Unbounded on purpose: a worker must never block on the emitter, because the
        // emitter is the thread that is supposed to be busy writing. The number of
        // payloads in flight is bounded by the window itself (`n` blocks), which is the
        // same memory the old `slots` vector held.
        let (tx, rx) = std::sync::mpsc::channel::<(usize, EncodedBlock)>();
        // Pool instrumentation (`CAT_POOL_TRACE=1`): how many blocks of this window are
        // actually being encoded at the same time. Wall time cannot tell a pool that runs
        // 16 of 24 workers from one that runs 24 - a starved pool just looks like a slow
        // codec - so the number is counted here and reported by `write_archive`.
        let inflight = AtomicUsize::new(0);
        let spawn_stages = stage_trace();
        let mut slots: Vec<Option<EncodedBlock>> = (0..n).map(|_| None).collect();
        let mut ready = 0usize;
        let mut failure: Option<Error> = None;
        std::thread::scope(|s| {
            let t_spawn = spawn_stages.then(Instant::now);
            for _ in 0..workers {
                let inflight = &inflight;
                let encode_one = &encode_one;
                let next = &next;
                let tx = tx.clone();
                crate::archive::spawn_trace::note("pool");
                s.spawn(move || {
                    let mut busy = 0usize;
                    let mut done = 0usize;
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        if i >= n {
                            break;
                        }
                        if trace {
                            POOL_MAX_INFLIGHT.fetch_max(
                                inflight.fetch_add(1, Ordering::Relaxed) + 1,
                                Ordering::Relaxed,
                            );
                        }
                        let t = trace.then(Instant::now);
                        let enc = encode_one(i);
                        if let Some(t) = t {
                            busy += t.elapsed().as_nanos() as usize;
                        }
                        done += 1;
                        if trace {
                            inflight.fetch_sub(1, Ordering::Relaxed);
                        }
                        // A dead receiver means the pack has already failed and the
                        // emitter stopped; there is nothing left to encode for.
                        if tx.send((i, enc)).is_err() {
                            break;
                        }
                    }
                    if trace {
                        POOL_BUSY_NS.fetch_add(busy, Ordering::Relaxed);
                        POOL_BLOCKS.fetch_add(done, Ordering::Relaxed);
                    }
                });
            }
            if let Some(t) = t_spawn {
                STAGE_SPAWN_NS.fetch_add(t.elapsed().as_nanos() as usize, Ordering::Relaxed);
            }
            // Only the workers hold a sender now, so this is the count of live producers.
            drop(tx);
            let mut stop = false;
            for _ in 0..n {
                let Ok((i, enc)) = rx.recv() else {
                    break;
                };
                slots[i] = Some(enc);
                while !stop && ready < n {
                    let Some(enc) = slots[ready].take() else {
                        break;
                    };
                    if let Err(e) = sink(ready, enc) {
                        // Record it and keep draining: the workers are still running and a
                        // scoped thread joins when this closure returns, so returning here
                        // would leave them sending into a channel nobody reads.
                        failure = Some(e);
                        stop = true;
                        break;
                    }
                    ready += 1;
                }
            }
        });
        if let Some(e) = failure {
            return Err(e);
        }
    }
    if trace {
        POOL_WORKERS.fetch_max(workers, Ordering::Relaxed);
        POOL_WINDOW.fetch_max(n, Ordering::Relaxed);
        POOL_WINDOWS.fetch_add(1, Ordering::Relaxed);
        POOL_AVAIL_NS.fetch_add(
            t_window.elapsed().as_nanos() as usize * workers,
            Ordering::Relaxed,
        );
    }
    Ok(())
}

fn allocate(
    e: &mut Entry,
    size: u64,
    block_raw: &mut Vec<u32>,
    cur: &mut usize,
    bs: usize,
    align: bool,
) {
    // `align` starts a new block at this file. Snapshot series want one version per
    // block: the first version is the only expensive one, and every later version
    // is then a copy of a whole block that the history chain already holds.
    //
    // `close_after` is the other half of that, and it was missing: starting a version
    // on a boundary is not enough when the version is smaller than the block, because
    // the next version then fills the rest of it and the pair has to be coded *inside*
    // one block, where the copy sits only a few megabytes back - past what the match
    // finder reaches. Measured on the 111 MB snapshot corpus at `max`: 8 MiB blocks
    // (versions accidentally aligned, 14 blocks) 1,015,134 B, 16 MiB 1,495,530 B
    // (+47.3 %), 32 MiB 1,291,475 B (+27.2 %), all with the same 8 x 6.9 MB versions.
    if align && *cur > 0 {
        block_raw.push(*cur as u32);
        *cur = 0;
    }
    e.first_block = block_raw.len() as u64;
    e.first_offset = *cur as u64;
    let mut remaining = size;
    while remaining > 0 {
        let space = bs - *cur;
        let take = space.min(remaining as usize);
        *cur += take;
        remaining -= take as u64;
        if *cur == bs {
            block_raw.push(bs as u32);
            *cur = 0;
        }
    }
}

/// Where the archive bytes go: a file we may seek back over, or a pipe.
///
/// A pipe cannot be patched, so the streaming path declares the features its
/// profile may use before the first byte instead of setting them afterwards.
enum Sink<'a> {
    File(&'a mut File),
    Stream(Box<dyn Write + 'a>),
}

/// `CAT_SINK=null` turns every write into a no-op, which is how the write phase is priced:
/// the archive is still built, byte for byte, it just goes nowhere. A measurement seam, not
/// a mode - the file it "writes" is empty and the summary reports its real length.
fn sink_null() -> bool {
    static ON: AtomicUsize = AtomicUsize::new(0);
    match ON.load(Ordering::Relaxed) {
        1 => false,
        2 => true,
        _ => {
            let on = matches!(std::env::var("CAT_SINK").as_deref(), Ok("null"));
            ON.store(if on { 2 } else { 1 }, Ordering::Relaxed);
            on
        }
    }
}

impl Write for Sink<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if sink_null() {
            return Ok(buf.len());
        }
        match self {
            Sink::File(f) => f.write(buf),
            Sink::Stream(w) => w.write(buf),
        }
    }
    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        if sink_null() {
            return Ok(());
        }
        match self {
            Sink::File(f) => f.write_all(buf),
            Sink::Stream(w) => w.write_all(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        if sink_null() {
            return Ok(());
        }
        match self {
            Sink::File(f) => f.flush(),
            Sink::Stream(w) => w.flush(),
        }
    }
}

/// Recycled block buffers, handed from the writer back to the data pass.
///
/// A fresh `Vec::with_capacity(1 MiB)` per block is a new mapping, and the first touch of
/// every page in it is a fault the kernel has to zero before the read can land in it. The
/// blocks of one archive are all the same size, so one buffer per block in flight is
/// enough to replace that with reuse: the buffer is `clear()`ed and then filled with
/// exactly the bytes a fresh one would have held, so the archive is byte-identical.
pub type BlockPool = std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>;

/// How many recycled block buffers to keep. Blocks in flight are bounded by the window and
/// the pipeline depth (`<= threads` either way), and a pool that holds more than that gives
/// nothing back; the byte bound keeps a `ultra` geometry (64 MiB blocks) from pinning a
/// gigabyte of dead buffers, because those are not recycled at all.
const BLOCK_POOL_MAX: usize = 8;
const BLOCK_POOL_MAX_BLOCK: usize = 16 << 20;

/// Take a cleared buffer of at least `len` bytes, or a fresh one.
fn pool_take(pool: &BlockPool, len: usize) -> Vec<u8> {
    let v = pool.lock().ok().and_then(|mut p| p.pop());
    match v {
        Some(mut v) => {
            // `clear` keeps the capacity, so the common case is a buffer that is already
            // big enough: it is filled to `len` by the caller and not one byte more.
            v.clear();
            if v.capacity() < len {
                v.reserve_exact(len);
            }
            v
        }
        None => Vec::with_capacity(len),
    }
}

/// Hand a finished block's buffer back for the next block.
fn pool_give(pool: &BlockPool, v: Vec<u8>) {
    if v.capacity() == 0 || v.capacity() > BLOCK_POOL_MAX_BLOCK {
        return;
    }
    if let Ok(mut p) = pool.lock() {
        if p.len() < BLOCK_POOL_MAX {
            p.push(v);
        }
    }
}

/// The data pass's block source: cuts the plan's blocks out of the inputs, in plan order.
///
/// This was the body of the data pass, interleaved with the encoder: read a block, read
/// until the window is full, encode the whole window, write it, repeat. That made the
/// input read a phase *of* the writer, so the read of window N+1 could not start until
/// window N had been written - which is invisible at `ultra` (a 1 MB/s decode beside a
/// 40-400 MB/s write) and is the whole cost at a speed lane, where encode, read and write
/// are all in the same order of magnitude.
///
/// Pulling the source out of the loop costs nothing in bytes: a block is cut at the same
/// plan offsets, from the same members in the same order, and the per-member digest is
/// computed over the same bytes as before.
struct BlockFeed<'a> {
    scanned: &'a [Scanned],
    entries: &'a [Entry],
    /// Which members the digest pass computed a *content key* for (`key_needed`). A
    /// member without one has no digest to compare against, so this pass does not hash it
    /// and `close_member` checks its length instead - see `close_member`.
    keyed: &'a [bool],
    /// Members the digest pass kept in memory (`KEEP_MAX_FILE`).
    kept: &'a [Option<Vec<u8>>],
    /// `--dedupe-chunks`: the unique chunk stream replaces the per-file pass, with its
    /// own cursor because it is one stream and not a list of members.
    unique: Option<(&'a [u8], usize)>,
    /// The plan: every block's raw length, in archive order.
    plan: &'a [u32],
    /// The next block of `plan` and the next member to open.
    next_block: usize,
    next_member: usize,
    /// The member being consumed, if one is open. A block may span members, so this
    /// survives between `next_block` calls.
    member: Option<Member<'a>>,
    /// Buffers the writer finished with, ready for the next block.
    pool: BlockPool,
}

/// One member being cut into blocks, and the hash the plan's digest check uses.
struct Member<'a> {
    /// The member's bytes when they are already in memory (the digest pass kept them, or
    /// they are the unique chunk stream); `None` means they come from `file`.
    bytes: Option<&'a [u8]>,
    at: usize,
    file: Option<File>,
    /// `Some` only for a member the plan holds a content key for. `None` is a member whose
    /// key would answer nothing, and hashing it here would be a second pass over its bytes
    /// to compare against a value nobody computed.
    hasher: Option<Xxh64>,
    /// Bytes handed to a block from this member, which is what the length contract in
    /// `close_member` is checked against.
    consumed: u64,
    /// Index into `entries`, or `UNIQUE_MEMBER` for the chunk stream, which has no entry
    /// and therefore no digest to check.
    entry: usize,
}

/// The `Member::entry` of the unique chunk stream (`--dedupe-chunks`).
const UNIQUE_MEMBER: usize = usize::MAX;

impl<'a> BlockFeed<'a> {
    fn new(
        scanned: &'a [Scanned],
        entries: &'a [Entry],
        keyed: &'a [bool],
        kept: &'a [Option<Vec<u8>>],
        unique: Option<&'a [u8]>,
        plan: &'a [u32],
        pool: BlockPool,
    ) -> Self {
        BlockFeed {
            scanned,
            entries,
            keyed,
            kept,
            unique: unique.map(|u| (u, 0)),
            plan,
            next_block: 0,
            next_member: 0,
            member: None,
            pool,
        }
    }

    /// The next block of the plan, or `None` when the plan is exhausted.
    ///
    /// A block is cut at `plan[i]` bytes, which is where the plan says it ends; a member
    /// boundary does not end a block, exactly as before, so a tree of small files still
    /// packs into the same solid blocks.
    fn next_block(&mut self) -> Result<Option<Vec<u8>>> {
        let Some(&want) = self.plan.get(self.next_block) else {
            // The plan is done, but the member that filled its last block is still open
            // and still owes its digest check - that check is the writer's proof that the
            // member did not change between the digest pass and this read, so it must not
            // be skipped for the last one.
            self.close_member()?;
            return Ok(None);
        };
        let target = want as usize;
        let mut out: Vec<u8> = pool_take(&self.pool, target);
        while out.len() < target {
            if self.member.is_none() {
                self.member = self.open_member()?;
                if self.member.is_none() {
                    // The inputs ran out before the plan did. The old loop left the
                    // half-filled buffer alone and reported this at the end of the pass;
                    // the same condition is an error here because there is no buffer to
                    // leave behind.
                    return Err(Error::io_text(
                        "internal: block plan and data pass disagree",
                    ));
                }
            }
            // The open member is taken out of `self` for the duration of the fill: the
            // error paths need `scanned` and `entries` at the same time, and a block may
            // span members, so it goes back (or is retired) at the end of each step.
            let mut m = self.member.take().unwrap();
            let space = target - out.len();
            let exhausted;
            match m.bytes {
                Some(bytes) => {
                    let take = space.min(bytes.len() - m.at);
                    out.extend_from_slice(&bytes[m.at..m.at + take]);
                    if let Some(h) = m.hasher.as_mut() {
                        h.update(&bytes[m.at..m.at + take]);
                    }
                    m.consumed += take as u64;
                    m.at += take;
                    exhausted = m.at == bytes.len();
                }
                None => {
                    let start = out.len();
                    let disk = &self.scanned[m.entry].disk;
                    let fh = m.file.as_mut().unwrap();
                    let n = Read::by_ref(fh)
                        .take(space as u64)
                        .read_to_end(&mut out)
                        .map_err(|err| {
                            Error::io(format!("read {}: {err}", disk.display()), &err)
                        })?;
                    if let Some(h) = m.hasher.as_mut() {
                        h.update(&out[start..]);
                    }
                    m.consumed += n as u64;
                    exhausted = n == 0;
                }
            }
            if exhausted {
                self.member = Some(m);
                self.close_member()?;
            } else {
                self.member = Some(m);
            }
        }
        self.next_block += 1;
        Ok(Some(out))
    }

    /// Open the next member that contributes bytes, or `None` when there are none left.
    fn open_member(&mut self) -> Result<Option<Member<'a>>> {
        // The chunk stream is the whole input when it is present, and it has no entries:
        // its bytes are the unique chunks, in map order.
        if let Some((bytes, at)) = self.unique {
            if at < bytes.len() {
                self.unique = Some((bytes, bytes.len()));
                return Ok(Some(Member {
                    bytes: Some(&bytes[at..]),
                    at: 0,
                    file: None,
                    hasher: None,
                    consumed: 0,
                    entry: UNIQUE_MEMBER,
                }));
            }
            return Ok(None);
        }
        while self.next_member < self.scanned.len() {
            let idx = self.next_member;
            self.next_member += 1;
            let s = &self.scanned[idx];
            let e = &self.entries[idx];
            if s.kind != EntryKind::File || e.dedup || e.size == 0 {
                continue;
            }
            // `kept` is empty when the digest pass could not afford the cache, so it is
            // looked up, never indexed.
            let hasher = self.keyed[idx].then(Xxh64::new);
            if let Some(data) = self.kept.get(idx).and_then(|o| o.as_deref()) {
                return Ok(Some(Member {
                    bytes: Some(data),
                    at: 0,
                    file: None,
                    hasher,
                    consumed: 0,
                    entry: idx,
                }));
            }
            let fh = File::open(&s.disk)
                .map_err(|err| Error::io(format!("open {}: {err}", s.disk.display()), &err))?;
            return Ok(Some(Member {
                bytes: None,
                at: 0,
                file: Some(fh),
                hasher,
                consumed: 0,
                entry: idx,
            }));
        }
        Ok(None)
    }

    /// Retire the open member: check it against the plan and drop the handle.
    ///
    /// A member the digest pass computed a content key for is checked against that key,
    /// which is the writer's proof that it did not change between that pass and this read.
    ///
    /// A member *without* a key was read exactly once - this is the read - so there is no
    /// earlier observation to disagree with and no window for a change to hide in. What
    /// this pass still owes is that the member is the length the plan budgeted for it: a
    /// member that grew between the walk and now would otherwise hand its tail to the next
    /// member's blocks, and one that shrank is caught by the plan running out of input
    /// (`block plan and data pass disagree`). Same error a digest mismatch would have
    /// raised, one field earlier, and nothing is written that the block digests do not
    /// cover - every byte of a block is hashed into the index whether or not its member
    /// has a key.
    fn close_member(&mut self) -> Result<()> {
        let Some(m) = self.member.take() else {
            return Ok(());
        };
        if m.entry == UNIQUE_MEMBER {
            return Ok(());
        }
        let want = self.entries[m.entry].size;
        match m.hasher {
            Some(h) => {
                if h.digest() != self.entries[m.entry].digest {
                    return Err(Error::io_text(format!(
                        "{} changed while packing (digest mismatch)",
                        self.scanned[m.entry].disk.display()
                    )));
                }
            }
            None => {
                if m.consumed != want {
                    return Err(Error::io_text(format!(
                        "{} changed while packing (length {} -> {})",
                        self.scanned[m.entry].disk.display(),
                        want,
                        m.consumed
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Charge a block against the window budget, flush the window when it is full, and
/// queue the bytes for the packer.
///
/// `budget` is the **pool's** budget, not `opts.memory` (`pool_budget`): it decides when the
/// window closes, which is one of the three scheduling decisions that figure is allowed to
/// make. `opts.memory` stays the gate the CDC stage and the chunker read.
///
/// The block's bytes arrive already cut (`BlockFeed`): the data pass used to own one
/// reused buffer and hand it back here, which made the read a phase of the writer and
/// the writer a phase of the read. `block` is the block's own allocation now, so the
/// feeder can run ahead of this call on another thread.
#[allow(clippy::too_many_arguments)]
fn seal_block(
    dw: &mut DataWriter<'_>,
    pending: &mut Vec<(u32, Vec<u8>)>,
    pending_mem: &mut u64,
    block: Vec<u8>,
    per_block: usize,
    budget: u64,
    opts: &Options,
    threads: usize,
    window: usize,
    cm_tables: usize,
) -> Result<()> {
    let target = block.len();
    let mut estimate = per_block as u64;
    // The PAQ lane's charge follows the gate that *starts* the lane, not a different
    // proxy: `ultra` runs it on every block of 4 MiB or more, `max` on the line-dense
    // trial (`codec::pq_block_memory`). Charging it only for `prose_like` blocks let a
    // binaries or media block at `ultra` hold a gigabyte the pool had not been told
    // about; charging it nowhere at `max` did the same for every trial block.
    let pq = crate::codec::pq_block_memory(opts.profile, &block);
    if pq > 0 {
        estimate = pq + (target as u64) * 3;
    }
    if !pending.is_empty() && (*pending_mem + estimate > budget || pending.len() >= window) {
        dw.flush_window(pending, opts, threads, cm_tables)?;
        *pending_mem = 0;
    }
    pending.push((target as u32, block));
    *pending_mem += estimate;
    Ok(())
}

/// The bytes of one queued record.
///
/// `Shared` is the block's own buffer, shared with the window that encoded it: a stored
/// block's payload *is* its block, and the window holds it in an `Arc` because the pool is
/// still reading the other blocks of that window. Cloning the `Arc` is a refcount, not a
/// megabyte, and the last owner hands the buffer back to the pool.
///
/// `Coded` is a payload the encoder built, which nobody else holds.
enum Payload {
    Shared(std::sync::Arc<Vec<u8>>),
    Coded(Vec<u8>),
}

impl Payload {
    fn bytes(&self) -> &[u8] {
        match self {
            Payload::Shared(a) => a.as_slice(),
            Payload::Coded(v) => v.as_slice(),
        }
    }
}

/// One unit of work for the writer thread: bytes it already owns, so the emit loop hands a
/// payload over instead of copying it.
enum Job {
    /// A block record: the header bytes, then the payload where it lies.
    Block { rec: Vec<u8>, payload: Payload },
    /// Bytes that go out as they lie - the recovery record.
    Bytes(Vec<u8>),
}

/// Write one block record: the header, then the payload where it lies.
///
/// Two writes, not one. Building one record meant copying every stored byte into `rec`
/// first, which is a full extra pass over the archive; the codec already left the payload
/// in its own buffer, so write that where it lies. The record header is smaller than the
/// `BufWriter`'s buffer and is flushed by the payload write behind it, so this is still one
/// syscall per block in the common case.
///
/// A payload this large is written where it lies. `BufWriter::write_all` only bypasses its
/// own buffer at or above the buffer's capacity (1 MiB), so a 512 KiB stored block -
/// `fast`'s geometry - was memcpy'd into it first, and that copy costs more than the
/// `flush` + direct write it replaces. Below the threshold the buffered path stays, so a
/// tree of small blocks still coalesces into one syscall, and at 1 MiB the two paths are
/// the same one, so this is a no-op exactly there (measured: +2.3 % and +3.4 % at 512 KiB
/// blocks, against controls reading -0.4 % and -0.5 %, and +1.65 % at 1 MiB where nothing
/// changes - which is this box's bias floor for a change of this size).
fn write_block_record<W: Write>(w: &mut BufWriter<W>, rec: &[u8], payload: &[u8]) -> Result<()> {
    w.write_all(rec).map_err(io)?;
    const DIRECT_MIN: usize = 256 << 10;
    if payload.len() >= DIRECT_MIN {
        w.flush().map_err(io)?;
        w.get_mut().write_all(payload).map_err(io)?;
    } else {
        w.write_all(payload).map_err(io)?;
    }
    Ok(())
}

/// Whether this profile holds a raw block across windows as the next one's history.
///
/// `ultra` is not in the list: `encode_window`'s `history_for` returns the archive anchor
/// for every block of that profile, so a predecessor would be a whole raw block of
/// retention nothing indexes. The fast lane holds it when the plan cut one block per
/// version, so a series longer than one window does not start each window cold.
fn keeps_history(profile: Profile, series_plan: bool) -> bool {
    matches!(profile, Profile::Max | Profile::Mid | Profile::MidFast)
        || (series_plan && profile == Profile::Fast)
}

/// How deep the writer thread's queue is, or `None` to keep every write on the caller.
///
/// Three things have to hold, and each of them is a correctness rule rather than a tuning
/// choice except the last:
///
/// - the sink is a **file**: a stream is not seekable, so the header patch could not reach
///   it and the archive would come out wrong rather than slow;
/// - the profile does not **keep history** (`keeps_history`): the raw block is the next
///   window's dictionary, so that buffer cannot leave the emit loop;
/// - the plan has more than one block, or there is nothing to run behind - `worth_a_thread`
///   is the caller's answer to "is this pack long enough to hide a write behind", and it is
///   now a question about the plan rather than about core count (see the call site: the
///   third of the four rules it replaced was measured neutral at 10-63 MB and worth 1.8-8.7 %
///   at 60-412 MB, which is a difference in the plan and not in the machine).
///
/// The depth is one window: a window's writes have to be able to run under the next
/// window's encode, and one window of payloads is memory the pass already holds.
#[allow(clippy::too_many_arguments)]
fn emit_queue_depth(
    seam: Option<u32>,
    file_backed: bool,
    worth_a_thread: bool,
    blocks: usize,
    profile: Profile,
    series_plan: bool,
    window: usize,
) -> Option<usize> {
    if !file_backed {
        return None;
    }
    match seam {
        Some(0) => None,
        Some(1) => Some(window.max(2)),
        _ => {
            let worth_it = worth_a_thread && blocks > 1 && !keeps_history(profile, series_plan);
            if worth_it {
                Some(window.max(2))
            } else {
                None
            }
        }
    }
}

/// The writer thread: write every job in the order it was queued, and hand the writer back.
///
/// Order is the whole contract. The queue is FIFO, the emit loop pushes in record order, so
/// the bytes land exactly as they would have on the calling thread - which is why this
/// changes a pack's wall clock and not its archive.
fn writer_thread<W: Write>(
    mut w: BufWriter<W>,
    rx: std::sync::mpsc::Receiver<Job>,
    pool: BlockPool,
) -> Result<BufWriter<W>> {
    while let Ok(job) = rx.recv() {
        match job {
            Job::Block { rec, payload } => {
                let t = emit_trace_on().then(Instant::now);
                write_block_record(&mut w, &rec, payload.bytes())?;
                if let Some(t) = t {
                    EMIT_BUSY_NS.fetch_add(t.elapsed().as_nanos() as u64, Ordering::Relaxed);
                    EMIT_JOBS.fetch_add(1, Ordering::Relaxed);
                }
                // The last owner of a block buffer puts it back. It usually is the last:
                // the emitter streams, so by the time a window returns, the writer has
                // already written most of it and dropped its `Arc`.
                if let Payload::Shared(a) = payload {
                    if let Ok(v) = std::sync::Arc::try_unwrap(a) {
                        pool_give(&pool, v);
                    }
                }
            }
            Job::Bytes(b) => w.write_all(&b).map_err(io)?,
        }
    }
    Ok(w)
}

/// The file half of a [`Sink`], on its own so it can be moved to the writer thread.
///
/// `Sink` itself cannot go: its stream half holds a `dyn Write` that is not `Send`, and a
/// pipe is not seekable, so it could not be patched either. Only a file is ever queued, and
/// the two halves are rebuilt into a `Sink` when the thread hands the writer back. The
/// `CAT_SINK=null` seam is honoured here too - a measurement that prices the write has to
/// price the write, on whichever thread it runs.
struct FileSink<'a>(&'a mut File);

impl Write for FileSink<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if sink_null() {
            return Ok(buf.len());
        }
        self.0.write(buf)
    }
    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        if sink_null() {
            return Ok(());
        }
        self.0.write_all(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        if sink_null() {
            return Ok(());
        }
        self.0.flush()
    }
}

/// `CAT_EMIT_TRACE=1`: what the writer thread did, so "the write is overlapped" is a
/// measurement and not a belief. Printed after the data phase, next to the pool's trace.
static EMIT_JOBS: AtomicUsize = AtomicUsize::new(0);
static EMIT_BUSY_NS: AtomicU64 = AtomicU64::new(0);
static EMIT_WAIT_NS: AtomicU64 = AtomicU64::new(0);
static EMIT_TRACE: AtomicU8 = AtomicU8::new(0);

fn emit_trace_on() -> bool {
    match EMIT_TRACE.load(Ordering::Relaxed) {
        1 => false,
        2 => true,
        _ => {
            let on = std::env::var_os("CAT_EMIT_TRACE").is_some();
            EMIT_TRACE.store(if on { 2 } else { 1 }, Ordering::Relaxed);
            on
        }
    }
}

/// The data pass's write target.
///
/// Read, encode and write were serialized inside a window: `flush_window` encoded the
/// window, then wrote it, and the pool sat idle for the second half. The read has its own
/// thread (`CAT_PIPE`); the write gets one too, because on a speed lane the write is not a
/// rounding error - on the 62.9 MB stored corpus it is ~30 ms of a 75 ms pack at `-T 1`
/// (`CAT_SINK=null` prices it exactly), and it is the one phase whose byte count cannot
/// shrink.
///
/// What moves is the *ownership* of the payload buffer, not a copy of it: a stored block's
/// payload is the block's own `Vec`, a coded block's is the encoder's, and both are handed
/// over as they are. The archive is byte-identical because the thread writes the same
/// records in the same order at the same file position - only the thread differs.
enum Emit<'a> {
    /// On the calling thread, as it has always been.
    Here(BufWriter<Sink<'a>>),
    /// Queued to the writer thread.
    Queued(Option<std::sync::mpsc::SyncSender<Job>>),
    /// The writer thread has been told to finish and has not handed the buffer back yet.
    /// Nothing may be written in this state, so a write here is an error and not a panic:
    /// it would mean the emit loop ran past its own shutdown.
    Finished,
}

impl<'a> Emit<'a> {
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Emit::Here(w) => w.flush(),
            // The thread flushes behind its own writes; the queue itself holds nothing.
            Emit::Queued(_) => Ok(()),
            Emit::Finished => Ok(()),
        }
    }

    /// Any bytes that are not a block record - the recovery record.
    fn bytes(&mut self, b: &[u8]) -> Result<()> {
        match self {
            Emit::Here(w) => w.write_all(b).map_err(io),
            Emit::Queued(Some(tx)) => tx.send(Job::Bytes(b.to_vec())).map_err(stopped),
            Emit::Queued(None) | Emit::Finished => Err(stopped_err()),
        }
    }

    /// One block record, with the payload handed over as an owned buffer.
    fn block(&mut self, rec: Vec<u8>, payload: Payload) -> Result<()> {
        match self {
            // Someone turned the thread off between two blocks; write it here rather than
            // lose it. Only reachable if the seam moves after the pass has started.
            Emit::Here(w) => write_block_record(w, &rec, payload.bytes()),
            Emit::Queued(Some(tx)) => {
                let t = emit_trace_on().then(Instant::now);
                let r = tx.send(Job::Block { rec, payload }).map_err(stopped);
                if let Some(t) = t {
                    EMIT_WAIT_NS.fetch_add(t.elapsed().as_nanos() as u64, Ordering::Relaxed);
                }
                r
            }
            Emit::Queued(None) | Emit::Finished => Err(stopped_err()),
        }
    }

    /// The sink, when writes still happen here. `None` while the thread holds it.
    fn sink_mut(&mut self) -> Option<&mut Sink<'a>> {
        match self {
            Emit::Here(w) => Some(w.get_mut()),
            _ => None,
        }
    }

    /// Tell the writer thread there is nothing more to write. The sender is dropped, which
    /// is what ends its `recv` loop; the buffer comes back from `join`.
    fn finish(&mut self) {
        // Only the queued target has anything to finish. The inline one is left alone: its
        // `BufWriter` is the writer the index and footer are written through next.
        if let Emit::Queued(tx) = self {
            *tx = None;
            *self = Emit::Finished;
        }
    }

    /// Take the writer back, once the thread is joined.
    fn into_writer(self) -> Option<BufWriter<Sink<'a>>> {
        match self {
            Emit::Here(w) => Some(w),
            _ => None,
        }
    }
}

/// A send that failed because the writer thread has stopped: the thread's own error is the
/// one that matters, and the caller returns that when it joins.
fn stopped<T>(_: std::sync::mpsc::SendError<T>) -> Error {
    stopped_err()
}

fn stopped_err() -> Error {
    Error::io(
        "the writer thread stopped before the data pass finished".to_string(),
        &std::io::Error::other("writer thread stopped"),
    )
}

struct DataWriter<'a> {
    /// Where the data pass's bytes go: this thread, or the writer thread that runs behind
    /// the pool. See [`Emit`].
    out: Emit<'a>,
    pos: u64,
    blocks: Vec<BlockDesc>,
    /// XXH64 of every block's *decoded* bytes, in block order: the index's digest table as
    /// of 1.9 (`the format definition` §5.5). Hashed here, while the bytes are in hand, so a reader never
    /// has to trust a member's span for it.
    raw_digests: Vec<u64>,
    per_codec: [usize; 5],
    /// The plan cut one block per version of a detected series, so the fast lane may take
    /// its predecessor as history (see `encode_window`).
    series_plan: bool,
    /// Raw bytes of the last block written, the history candidate for the first
    /// block of the next window.
    history_tail: Vec<u8>,
    /// Tail of the archive's first block, kept for `ultra`'s anchor priming: every later
    /// block is primed from this one prefix instead of its predecessor, so the archive
    /// decodes as one serial step plus a wave instead of a chain (see
    /// [`format::BLOCK_FLAG_DICT_ANCHOR`]).
    anchor_tail: Option<Vec<u8>>,
    /// Buffers of blocks that have been written and are not kept as history, handed back
    /// to the data pass so the next block does not pay for a fresh mapping.
    block_pool: BlockPool,
    /// True once any block referenced its predecessor, so the header has to
    /// declare the feature.
    used_history: bool,
    /// A block went out as codec 4, so the header must name the `PQ` feature.
    used_pq: bool,
    /// At least one block primed from the archive's anchor, so the header has to say 1.6.
    used_anchor: bool,
    /// At least one block went out with filter 9, so the header must name `BCJ2` (1.10).
    used_bcj2: bool,
    /// At least one block went out with filter 10, so the header must name `BCJ3` (1.11).
    used_bcj3: bool,
    /// At least one block went out with filter 12, so the header must name `TEXT` (1.13) and
    /// declare `DEFLATE` for the transformed length in front of that block's payload.
    used_text: bool,
    /// At least one block went out with filter 11, so the header must name `DEFLATE` (1.12),
    /// the bit its `BLOCK_FLAG_TRANSFORM_LEN` is gated on. Set from the block's filter id
    /// (`codec::FILTER_REPLAY`) rather than from the flag word, so the two cannot disagree: the
    /// codec is the only thing that may name filter 11, and it always frames the payload with
    /// the declaration.
    used_replay: bool,
    /// At least one payload is codec 1's method 15, so the header must name `FAST_LZ4`.
    used_fast_lz4: bool,
    /// At least one payload - a block's or the packed metadata region's - took codec 1's
    /// methods 13/14, so the header has to declare [`features::FAST_SPLIT_CODED`].
    used_coded_model: bool,
    /// The feature word and minor the header was *first* written with, so the late patch
    /// adds to them instead of rebuilding the word. `CDC` and `EXOTIC_PATHS` are known
    /// before the header goes out (the chunk map and the paths are both decided by then)
    /// and no block can discover them later: a rebuild that started from `features::NONE`
    /// silently dropped both, which is what `ultra --dedupe-chunks` produced.
    declared_features: u32,
    declared_minor: u16,
    /// Recovery group size, if parity is being written.
    rec_group: Option<u32>,
    /// One parity shard: every 16 KiB shard of the group XORed together.
    parity: Vec<u8>,
    /// Payload bytes seen in the current group, for shard alignment.
    group_bytes: u64,
    group_first: u32,
    group_count: u32,
    group_index: u32,
    /// Optional live-progress ledger shared by every block worker.
    tracker: Option<Arc<WriterProgress>>,
}

impl<'a> DataWriter<'a> {
    /// Rewrite the header so it declares the history feature, once any block has
    /// actually used one. The header is written before the blocks (metadata comes
    /// first), so the bit can only be set afterwards; the write is at offset 0 and
    /// the file is seekable, and the header checksum is recomputed.
    fn patch_header_features(&mut self) -> Result<()> {
        if !self.used_history
            && !self.used_pq
            && !self.used_anchor
            && !self.used_coded_model
            && !self.used_bcj2
            && !self.used_bcj3
            && !self.used_text
            && !self.used_replay
            && !self.used_fast_lz4
        {
            return Ok(());
        }
        // Start from what the header already declares, never from zero: a feature the
        // metadata region or the path set announced at write time cannot be re-derived
        // here, because the writer no longer looks at the inputs once the data pass runs.
        let mut required = self.declared_features;
        // Never drop the metadata version while adding a feature bit.
        let mut minor = self.declared_minor;
        if self.used_history {
            required |= features::HISTORY;
            minor = minor.max(format::VERSION_MINOR_HISTORY);
        }
        if self.used_pq {
            required |= features::PQ;
            minor = minor.max(format::VERSION_MINOR_PQ);
        }
        if self.used_fast_lz4 {
            // A capability, not a version: the minor stays at 10, because a 1.9 reader that
            // meets the bit refuses at the header either way, and an archive that never
            // chooses method 15 does not carry it (the format definition §11.1).
            required |= features::FAST_LZ4;
        }
        if self.used_bcj2 {
            required |= features::BCJ2;
            minor = minor.max(format::VERSION_MINOR_BCJ2);
        }
        if self.used_bcj3 {
            required |= features::BCJ3;
            minor = minor.max(format::VERSION_MINOR_BCJ3);
        }
        if self.used_text {
            // Both bits: `TEXT` names the filter, and `DEFLATE` is what the block's
            // `BLOCK_FLAG_TRANSFORM_LEN` is gated on - a reader refuses that flag without it
            // (`reader::checked_header`), so the two travel together.
            required |= features::TEXT | features::DEFLATE;
            minor = minor.max(format::VERSION_MINOR_TEXT);
        }
        if self.used_replay {
            // One bit and 1.12: `DEFLATE` covers the declaration in front of a filter-11
            // payload, and 1.12 is the minor that introduced both the bit and the flag. The
            // filter's own id needs no bit - it is inside `FILTER_MAX` and the reader inverts
            // it, and a reader that *predates* it refuses at the header on `DEFLATE`, which is
            // the whole job of the bit. Raised only where a block actually took the filter, so
            // an archive that does not keeps the minor (and the bytes) it had.
            required |= features::DEFLATE;
            minor = minor.max(format::VERSION_MINOR_DEFLATE);
        }
        if self.used_coded_model {
            // A capability, not a version: the minor stays where it is, because a 1.7
            // reader that meets the bit refuses at the header either way, and an archive
            // that never chooses method 13/14 does not carry it at all (the format definition §11.1).
            required |= features::FAST_SPLIT_CODED;
        }
        if self.used_anchor {
            // No feature bit of its own: an anchor block is a history block that names
            // block 0, so `HISTORY` above covers it, and the flag bit itself is refused by
            // any reader that does not define it (`format::BLOCK_FLAG_KNOWN`, the format definition §5).
            minor = minor.max(format::VERSION_MINOR_ANCHOR);
        }
        self.out.flush().map_err(io)?;
        let header = format::Header {
            major: format::VERSION_MAJOR,
            minor: minor.max(format::VERSION_MINOR_BCJ3),
            required_features: required
                | features::BLOCK_DIGESTS
                | features::DEDUP_BY_INDEX
                | features::LEAN_BLOCKS
                | features::SPAN_CONTINUATION,
            header_bytes: format::HEADER_BYTES as u32,
        };
        let end = self.pos;
        // Runs after the data pass and after the writer thread has handed the buffer back,
        // so the sink is reachable here; `None` would mean a patch issued while the thread
        // still held it, which cannot happen and is refused rather than skipped.
        match self.out.sink_mut() {
            Some(Sink::File(f)) => {
                f.seek(SeekFrom::Start(0))
                    .map_err(|e| Error::io(format!("seek: {e}"), &e))?;
                f.write_all(&header.encode()).map_err(io)?;
                f.seek(SeekFrom::Start(end))
                    .map_err(|e| Error::io(format!("seek: {e}"), &e))?;
            }
            // A stream declared them already, because it had to.
            Some(Sink::Stream(_)) => {}
            None => {
                return Err(Error::io(
                    "header patch while the writer thread holds the archive".to_string(),
                    &std::io::Error::other("writer busy"),
                ))
            }
        }
        Ok(())
    }

    /// XOR one block payload into this group's parity shard, and say when the group has to
    /// be closed.
    ///
    /// Two steps, not one, because the record a full group emits has to land *after* the
    /// block that filled it - that is where it has always been in the stream, and a repair
    /// reads the records in that order. The XOR happens while the payload is still on this
    /// thread; the record goes out through [`DataWriter::write_parity`] once the block it
    /// covers has been handed over.
    ///
    /// The group's payloads are treated as one stream chopped into [`REC_SHARD`]
    /// byte shards, all XORed into a single 16 KiB line. That keeps the cost one
    /// shard per group whatever the blocks weigh, instead of one whole block -
    /// stored payloads vary a lot in size, and padding parity to the largest one
    /// is what makes a whole-block scheme expensive on small archives.
    fn parity_add(&mut self, payload: &[u8]) -> Result<bool> {
        let group = match self.rec_group {
            Some(n) => n,
            None => return Ok(false),
        };
        if self.group_count == 0 {
            self.group_first = self.blocks.len() as u32;
        }
        for (i, b) in payload.iter().enumerate() {
            let k = ((self.group_bytes + i as u64) % REC_SHARD as u64) as usize;
            if k >= self.parity.len() {
                self.parity.resize(k + 1, 0);
            }
            self.parity[k] ^= b;
        }
        self.group_bytes += payload.len() as u64;
        self.group_count += 1;
        Ok(self.group_count >= group)
    }

    /// Emit the current group's parity as a record a reader can skip.
    fn write_parity(&mut self) -> Result<()> {
        // One shard cannot rebuild anything: a "group" of a single shard is just a
        // second copy of it. Two or more is what makes the line redundant.
        let shards = (self.group_bytes as usize).div_ceil(REC_SHARD);
        if self.group_count == 0 || shards < 2 {
            self.group_count = 0;
            self.group_bytes = 0;
            self.parity.clear();
            return Ok(());
        }
        let mut body = Vec::with_capacity(24 + self.parity.len());
        body.extend_from_slice(b"CRSH");
        body.extend_from_slice(&self.group_index.to_le_bytes());
        body.extend_from_slice(&self.group_first.to_le_bytes());
        body.extend_from_slice(&self.group_count.to_le_bytes());
        body.extend_from_slice(&(self.parity.len() as u32).to_le_bytes());
        let crc = crate::crc32::crc32c(&body);
        body.extend_from_slice(&crc.to_le_bytes());
        body.extend_from_slice(&self.parity);
        let mut rec = Vec::with_capacity(12 + body.len());
        // A skippable record: an older reader knows its length and ignores it.
        format::record_header(kinds::SKIP, body.len(), &mut rec);
        rec.extend_from_slice(&body);
        self.out.bytes(&rec)?;
        self.pos += rec.len() as u64;
        self.group_index += 1;
        self.group_count = 0;
        self.group_bytes = 0;
        self.parity.clear();
        Ok(())
    }

    fn flush_window(
        &mut self,
        pending: &mut Vec<(u32, Vec<u8>)>,
        opts: &Options,
        threads: usize,
        cm_tables: usize,
    ) -> Result<()> {
        if pending.is_empty() {
            return Ok(());
        }
        // The window's blocks are shared with whoever writes them: a stored block's payload
        // *is* its block, and by the time block `i` is emitted the pool is still reading the
        // blocks after it. See `encode_window`.
        let items: Vec<(u32, std::sync::Arc<Vec<u8>>)> = std::mem::take(pending)
            .into_iter()
            .map(|(n, b)| (n, std::sync::Arc::new(b)))
            .collect();
        let first_index = self.blocks.len() as u32;
        let stages = stage_trace();
        // Both of these are read by `encode_window` while the emit closure holds `&mut
        // self`, so they are lifted out of `self` first. `history_tail` is *taken*, not
        // copied: the emit loop no longer touches it (the buffers go back to the pool
        // after the window), so the field is empty for the duration and set once at the
        // end.
        let series_plan = self.series_plan;
        let tail_buf = std::mem::take(&mut self.history_tail);
        let tail = if tail_buf.is_empty() {
            None
        } else {
            Some(tail_buf.as_slice())
        };
        let words = if opts.words {
            codec::WordMode::Force
        } else if opts.no_words {
            codec::WordMode::Off
        } else {
            codec::WordMode::Auto
        };
        // The anchor `ultra` primes every block from: the archive's first block. Inside the
        // first window that block is in hand (`items[0]`), and for later windows it is the
        // copy kept in `anchor_tail`. Without the in-window case a single-window archive -
        // which is most of them, because `ultra`'s geometry leaves one or two windows -
        // would silently lose its priming entirely, which is exactly what a first build
        // did: byte-identical output to the cold path and 40 % less time.
        // The anchor is *borrowed* from where it already lives - `anchor_tail` for a
        // later window, `items[0]` for the first one - instead of being cloned into a
        // second 16 MiB buffer for the duration of the pass. `anchor_tail` is moved out
        // because the write loop below re-captures it.
        let mut anchor_buf: Option<Vec<u8>> = self.anchor_tail.take();
        let anchor_from_items: Option<&[u8]> = if anchor_buf.is_none()
            && (opts.profile == Profile::Ultra
                || (opts.profile == Profile::Balanced && xwin_mode() == "anchor"))
            && first_index == 0
        {
            items.first().map(|(_, b)| {
                let at = b.len().saturating_sub(codec::PRIME_TAIL_MAX);
                &b[at..]
            })
        } else {
            None
        };
        let anchor = anchor_buf
            .as_ref()
            .map(|a| a.as_slice())
            .or(anchor_from_items)
            .filter(|a| !a.is_empty())
            .map(|a| (0u32, a));
        let mut knobs = opts.knobs();
        knobs.cm_tables = cm_tables;
        let t_enc = stages.then(Instant::now);
        // The window streams: `encode_window` calls this closure for block `i` the moment
        // every block before `i` has finished, so the payloads are written while the pool
        // is still encoding the rest of the window instead of after it. Nothing in here
        // depends on the encode being complete - a block's payload is built from that
        // block and its own header - and the closure is called in block order, so the
        // archive bytes are the ones the old join-then-write loop produced.
        let tracker = self.tracker.clone();
        let write_one = |i: usize, (mut enc, stored_hash, raw_hash): EncodedBlock| -> Result<()> {
            let raw_len = items[i].0;
            let raw = &items[i].1;
            let t_emit = stages.then(Instant::now);
            let index = self.blocks.len() as u32;
            // Keep the archive's first block as the anchor later windows prime from.
            // Unconditional: block 0 never uses history itself, so `enc.history` says
            // nothing about whether it is a usable anchor.
            if self.anchor_tail.is_none() && index == 0 && !raw.is_empty() {
                let tail_at = raw.len().saturating_sub(codec::PRIME_TAIL_MAX);
                self.anchor_tail = Some(raw[tail_at..].to_vec());
            }
            // The block's own bytes are the payload when it stored, so the borrow has to
            // be taken before `raw` moves into `history_tail` at the end of this body.
            let payload = enc.stored_bytes(&raw);
            let stored_len = payload.len() as u32;
            // Both digests came back from the worker that encoded this block (`block_digests`),
            // so the emit loop no longer hashes a byte: it formats the header, writes the
            // record and moves on.
            let h = format::BlockHeader {
                block_index: index,
                raw_len,
                stored_len,
                codec: enc.codec,
                filter: enc.filter,
                // Which dictionary the payload actually used is the codec's answer, not the
                // profile's: `max` offers both and keeps the smaller payload, so the header
                // has to follow the winner.
                flags: {
                    let mut f = if enc.history {
                        if enc.anchor {
                            format::BLOCK_FLAG_HISTORY | format::BLOCK_FLAG_DICT_ANCHOR
                        } else {
                            format::BLOCK_FLAG_HISTORY
                        }
                    } else {
                        0
                    };
                    // A payload whose filter changed the block's length carries that length in
                    // front of it (`codec::carries_transform_len`): both ids frame it the same
                    // way - id 12's transformed block is shorter than the block, id 11's
                    // container longer - and the varint is inside `stored_len`, because it is
                    // `enc.payload`'s own first bytes, so the stored digest above already
                    // covers it. The reader strips it before the codec rather than passing it
                    // on.
                    if crate::codec::carries_transform_len(enc.filter) {
                        f |= format::BLOCK_FLAG_TRANSFORM_LEN;
                    }
                    f
                },
                stored_digest: stored_hash,
            };
            let hb = h.encode_lean();
            let mut rec = Vec::with_capacity(1 + 10 + format::LEAN_BLOCK_HEADER_BYTES);
            format::record_header(kinds::BLOCK, hb.len() + payload.len(), &mut rec);
            let header_off = self.pos + rec.len() as u64;
            rec.extend_from_slice(&hb);
            // The record's two parts go out as they always did - see
            // `write_block_record` for the flush discipline - but *where* they go is now a
            // choice: inline on this thread, which is the streaming emit the pool overlaps
            // with its own encode, or queued to the writer thread that runs a window behind
            // both. The queued form hands over the payload buffer itself - a reference
            // count for a stored block, the encoder's own `Vec` for a coded one - so it
            // copies nothing.
            let record_len = rec.len() as u64 + payload.len() as u64;
            // Everything that reads the payload reads it before the buffer may leave this
            // thread: the parity XOR, and the two capability bits its first bytes decide.
            let close_group = self.parity_add(payload)?;
            // The capability bits below read the payload's *method byte*, and a block that
            // declared its transformed length keeps that byte behind the declaration
            // (`format::BLOCK_FLAG_TRANSFORM_LEN`), so the reader of those bits has to skip it
            // exactly as the archive's own decoder does - otherwise a method-15 or method-13
            // payload behind a varint goes undeclared, and a reader that cannot decode it does
            // not refuse at the header.
            let coded = if crate::codec::carries_transform_len(enc.filter) {
                let mut at = 0usize;
                let _ = crate::varint::read_varint(payload, &mut at);
                &payload[at..]
            } else {
                payload
            };
            if enc.codec == crate::codec::CODEC_FAST && crate::fast::carries_lz4(coded) {
                self.used_fast_lz4 = true;
            }
            if enc.codec == crate::codec::CODEC_FAST && crate::fast::carries_coded_model(coded) {
                self.used_coded_model = true;
            }
            if enc.filter == crate::codec::FILTER_REPLAY {
                self.used_replay = true;
            }
            let queued = matches!(self.out, Emit::Queued(_));
            if queued {
                let owned = if enc.codec == crate::codec::CODEC_STORE {
                    Payload::Shared(std::sync::Arc::clone(&items[i].1))
                } else {
                    Payload::Coded(std::mem::take(&mut enc.payload))
                };
                self.out.block(rec, owned)?;
            } else {
                match &mut self.out {
                    Emit::Here(w) => write_block_record(w, &rec, payload)?,
                    _ => unreachable!("the branch above covered every non-inline target"),
                }
            }
            // After the block it covers, which is where it has always been in the stream.
            if close_group {
                self.write_parity()?;
            }
            self.blocks.push(BlockDesc {
                record_offset: header_off,
                raw_len,
                stored_len,
                codec: enc.codec,
                filter: enc.filter,
            });
            self.raw_digests.push(raw_hash);
            self.pos += record_len;
            self.per_codec[enc.codec as usize] += 1;
            if let Some(tracker) = &self.tracker {
                tracker.block_written();
            }
            if enc.history {
                self.used_history = true;
            }
            if enc.codec == crate::codec::CODEC_PQ {
                self.used_pq = true;
            }
            if enc.anchor {
                self.used_anchor = true;
            }
            if enc.filter == crate::codec::FILTER_BCJ3 {
                self.used_bcj3 = true;
            }
            if enc.filter == crate::codec::FILTER_BCJ2 {
                self.used_bcj2 = true;
            }
            if enc.filter == crate::codec::FILTER_TEXT {
                self.used_text = true;
            }
            // Held only for the next window's history, so it outlives every read of
            // `raw` in this body and no longer keeps the block alive while it is written.
            // `ultra` is not in the list: `encode_window`'s `history_for` returns the
            // archive anchor for every block of that profile, so a predecessor would be a
            // whole raw block of retention nothing indexes.
            // The fast lane keeps it when the plan cut one block per version: a series
            // longer than one window would otherwise start each window from a cold block,
            // which is one full version per window.
            //
            // The buffers themselves are handed back *after* the window has finished, not
            // here: the closure only ever borrows `items`, because the pool is still
            // reading those bytes while the emitter runs.
            if let Some(t) = t_emit {
                STAGE_EMIT_NS.fetch_add(t.elapsed().as_nanos() as usize, Ordering::Relaxed);
            }
            Ok(())
        };
        let streamed = encode_window(
            &items,
            first_index,
            opts.profile,
            threads,
            tail,
            anchor,
            words,
            knobs,
            series_plan,
            tracker.as_ref(),
            write_one,
        );
        if let Some(t) = t_enc {
            STAGE_ENC_NS.fetch_add(t.elapsed().as_nanos() as usize, Ordering::Relaxed);
        }
        // The anchor the streaming emit may have captured from block 0 comes first: on the
        // first window `anchor_buf` is empty and the emit set the field, so an unconditional
        // `anchor_buf.take()` here would wipe it and every later window of an `ultra` pack
        // would lose its priming - a different archive, and a slower one. On a later window
        // the field is empty for the duration (it was taken into `anchor_buf`) and this puts
        // it back.
        if self.anchor_tail.is_none() {
            self.anchor_tail = anchor_buf.take();
        }
        streamed?;
        // Every block is written; now the raw buffers are ours again. The last one is the
        // next window's history where the profile uses one, exactly as before.
        let keep_history = matches!(opts.profile, Profile::Max | Profile::Mid | Profile::MidFast)
            || (series_plan && opts.profile == Profile::Fast);
        //
        // A buffer the writer thread still holds is not ours to recycle: the thread is the
        // last owner and puts it back itself (see `writer_thread`). With the emit streamed
        // it usually has already written and dropped its reference by now, so the window is
        // the last owner and the recycle happens here.
        let last = items.len().saturating_sub(1);
        for (i, (_, raw)) in items.into_iter().enumerate() {
            let owned = std::sync::Arc::try_unwrap(raw);
            if keep_history && i == last {
                // A history profile never queues (see `keeps_history`), so the emit did not
                // keep a reference and this cannot take the clone arm; it is written as a
                // clone rather than an `unwrap` so a future policy change cannot panic a
                // pack.
                self.history_tail = match owned {
                    Ok(v) => v,
                    Err(a) => a.as_ref().clone(),
                };
            } else if let Ok(v) = owned {
                pool_give(&self.block_pool, v);
            }
        }
        if !keep_history {
            self.history_tail = Vec::new();
        }
        Ok(())
    }
}

/// Shard size of the recovery record: the unit a parity line can rebuild.
///
/// Small enough that a group's cost is a rounding error on a real archive (16 KiB
/// per group), large enough that a repair is a handful of XORs rather than one per
/// byte.
pub const REC_SHARD: usize = 16 * 1024;

/// Block sizes `ultra` packs the payload at before choosing: the profile's own geometry,
/// the smaller one that wins on data with per-block structure, and a 2 MiB point that was
/// added because the first two bracket the whole answer on two of the eleven corpora.
///
/// The trial is a *measurement*, not a prediction - every candidate is packed whole and the
/// smallest archive is kept - so adding a point can never grow an archive, and the only
/// question a new point has to answer is whether any corpus's minimum is at it. Two were at
/// sizes this list did not contain. Measured at `-p ultra` on the benchmark corpora, archive
/// bytes against the 64/8 MiB pair (`the measurement log`'s tables are whole-corpus; these are the
/// an earlier benchmark copies):
///
/// | corpus | 64 MiB (auto before) | 4 MiB | 2 MiB | 1 MiB |
/// |---|---:|---:|---:|---:|
/// | canterbury | 397,860 | 397,860 | 370,365 | **369,740** |
/// | media | 10,163,355 (the 8 MiB arm won) | 10,154,745 | **10,150,592** | 10,234,392 |
/// | json | **367,818** | 368,893 | 372,735 | 379,332 |
/// | csv | **517,379** | 519,591 | 521,977 | 525,995 |
/// | binaries | **4,377,008** | 4,401,459 | 4,423,254 | - |
/// | tree, smallfiles, logs, versioned, enwik8, silesia | **best** | - | worse | - |
///
/// So `canterbury` - eleven unrelated files, which is the shape a small block is for - is
/// **7.07 %** smaller at 1 MiB and 6.91 % at 2 MiB, and `media` is 0.126 % smaller at 2 MiB.
/// 4 MiB is in the table because it was measured and is *not* in the list: it wins nowhere.
/// 1 MiB is not in the list either, and that one is a judgement rather than a measurement -
/// it is 625 B better than 2 MiB on canterbury and worse everywhere else, for a fourth full
/// pack of every archive under 128 MiB. One more line here if that trade is ever wanted.
const ULTRA_GEOMETRIES: [usize; 3] = [64 << 20, 8 << 20, 2 << 20];

/// The geometry `ultra` uses for a version series: one version per 16 MiB block, which is
/// neither of [`ULTRA_GEOMETRIES`] and therefore has its own temporary file name.
const SERIES_GEOMETRY: usize = 16 << 20;

/// Every `<archive>.geom<KiB>` candidate any pass can create beside the destination.
///
/// One list, read both by `create_dual_geometry` when it names the temporaries and by
/// [`own_outputs`] when it keeps them out of the member walk. The two used to be separate
/// - `ULTRA_GEOMETRIES` for the exclusion and a bare `16 << 20` for the series pass - so
/// the series candidate was archived into the archive it was producing.
const OWN_OUTPUT_GEOMETRIES: [usize; 4] = [64 << 20, 8 << 20, 2 << 20, SERIES_GEOMETRY];

/// Above this many input bytes `ultra` keeps its own geometry and does not run the geometry
/// trial. The candidates differ by how much context a model gets and how often it can
/// re-choose, which stops mattering once an archive has dozens of blocks either way, while
/// the trial packs the whole archive once per candidate. 128 MiB is the size below which
/// every benchmark corpus that moves sits; beyond it the largest geometry is the one that
/// wins anyway. `-b 64M` restores the single pass at any size.
const ULTRA_TRIAL_MAX: u64 = 128 << 20;

/// Per mille of sampled 8-byte words that recur in another 64 KiB window at least two
/// windows away - the signal that the stream carries copies of itself, which is what a
/// snapshot or version series is and what a small block destroys.
///
/// Up to sixteen windows are read at even offsets, so one megabyte of reads answers the
/// question for a corpus of any size. Windows are hashed word by word; a word that appears
/// in two windows separated by at least two window widths counts once, and the result is
/// `hits * 1000 / words`. Measured on the benchmark corpora: `versioned` reads far above
/// the 300 threshold and every other corpus far below it (the measurement log §2.91).
fn long_range_dup_pm(scanned: &[Scanned], total: u64) -> u32 {
    /// Window compared against itself at each candidate version stride.
    const WINDOW: u64 = 64 << 10;
    if total < (8 << 20) {
        return 0;
    }
    let Some(big) = scanned
        .iter()
        .filter(|s| s.kind == EntryKind::File && s.size >= (8 << 20))
        .max_by_key(|s| s.size)
    else {
        return 0;
    };
    let Ok(mut f) = File::open(&big.disk) else {
        return 0;
    };
    let mut head = vec![0u8; WINDOW as usize];
    if f.read_exact(&mut head).is_err() {
        return 0;
    }
    let mut best = 0u32;
    let mut other = vec![0u8; WINDOW as usize];
    // A version series is one document written over and over, so the stream repeats at
    // exactly its own version length: compare the first 64 KiB with the 64 KiB at
    // `size/k` for every plausible version count. A table or a log repeats *fragments*, not
    // a whole window at a fixed stride, which is what separates the two - measured across
    // the corpora, `versioned` scores 951 per mille here and nothing else reaches 200
    // (the measurement log §2.91).
    for k in 2..=8u64 {
        let stride = big.size / k;
        if stride < WINDOW * 2 || stride + WINDOW > big.size {
            continue;
        }
        if f.seek(SeekFrom::Start(stride)).is_err() || f.read_exact(&mut other).is_err() {
            continue;
        }
        let mut same = 0u64;
        let mut words = 0u64;
        for (x, y) in head.chunks_exact(8).zip(other.chunks_exact(8)) {
            words += 1;
            if x == y {
                same += 1;
            }
        }
        if words > 0 {
            best = best.max(((same * 1000) / words) as u32);
        }
    }
    best
}

/// Bytes the way the CLI's `--memory` flag spells them, so a message about a budget
/// can be acted on without arithmetic.
fn bytes_human(bytes: u64) -> String {
    const KIB: u64 = 1 << 10;
    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;
    if bytes >= GIB {
        format!("{:.2} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}

/// Create `archive` from `inputs`. Returns what was written and how long it took.
pub fn create(archive: &Path, inputs: &[PathBuf], opts: &Options) -> Result<Summary> {
    // `ultra` exists to maximise ratio, and its block size is a ratio knob with no right
    // answer for every corpus: 64 MiB is one model reset and one candidate comparison for
    // the whole file, 8 MiB primes each block from its predecessor and chooses a candidate
    // per block. Measured on whole corpora (the measurement log §2.58): json packs 0.36 % smaller at
    // 8 MiB, csv 0.27 % larger, logs 0.18 % larger, the many-file corpus 1.23 % larger. A
    // sample cannot be trusted to pick that - unlike a codec candidate, nothing compares the
    // result afterwards, and this profile may not take a change that can grow an archive -
    // so the payload is packed at both geometries and the smaller archive is kept.
    //
    // Only when the geometry was left automatic: `-b`, `--blocks` and an explicit `-l` all
    // fix it, and a caller who fixed it meant it.
    if opts.profile == Profile::Ultra
        && opts.block_size.is_none()
        && opts.blocks.is_none()
        && opts.level.is_none()
    {
        return create_dual_geometry(archive, inputs, opts);
    }
    // Write beside the destination and move it into place, so a run that fails part
    // way through - an unreadable member, a full disk, an interrupt - cannot leave a
    // half-written file at the archive path, and cannot have truncated a good archive
    // that was already there. The rename is on the same filesystem and therefore
    // atomic. A `--recovery` archive is written the same way; nothing reads the file
    // while it is being produced.
    let outputs = own_outputs(archive);
    // Before the staging file exists: a refused run must not leave one behind.
    refuse_self_input(inputs, &outputs)?;
    let mut part = archive.as_os_str().to_owned();
    part.push(".part");
    let part = PathBuf::from(part);
    let written = {
        let mut f = take_staging(&part)?;
        let r = write_archive(Sink::File(&mut f), Some(archive), &outputs, inputs, opts);
        if r.is_err() {
            drop(f);
            let _ = fs::remove_file(&part);
            return r;
        }
        r
    };
    fs::rename(&part, archive).map_err(|e| {
        let _ = fs::remove_file(&part);
        Error::io(
            format!("rename {} -> {}: {e}", part.display(), archive.display()),
            &e,
        )
    })?;
    let mut summary = written?;
    summary.archive_bytes = fs::metadata(archive)
        .map(|m| m.len())
        .unwrap_or(summary.archive_bytes);
    Ok(summary)
}

/// Which `ultra` geometries a corpus of `total` bytes is actually packed at.
///
/// Three rules, in the order they were measured:
///
/// * a version series takes [`SERIES_GEOMETRY`] alone - [`ULTRA_GEOMETRIES`] does not
///   contain it, and one version per block is the cut the alignment needs;
/// * nothing can differ at or below the smallest candidate's block size, where every
///   candidate produces the same single block, and above [`ULTRA_TRIAL_MAX`] the extra
///   passes would each repeat a pack that is already hours long;
/// * and **a candidate at or above the corpus is the same archive as any larger one**.
///   A block's payload is a pure function of the bytes it covers: the block size a pass
///   was *planned* with is not in the container (its header carries no geometry) and the
///   codec's gates read the block's own length, so two candidates that both cut one block
///   of the whole corpus write the same file. Only the largest of them can be the
///   smallest, so the rest are dropped.
///
/// The last rule is the one this round added, and it is not a rounding detail: the scored
/// corpora are 2.8-15.2 MB, so the trial fires on twelve of thirteen and on ten of those
/// the 8 MiB and 64 MiB candidates cut the same single block. Packing the duplicate costs
/// a third of `ultra`'s pack wall on those ten and cannot change a byte - measured on
/// `enwik8` and `silesia` (8,388,608 B), where `-b 8M`, `-b 64M` and `-b 128M` are one
/// sha256. Which archive is *kept* cannot change either: a dropped candidate could only
/// have tied the largest one.
fn ultra_trial_sizes(total: u64, series_like: bool) -> Vec<usize> {
    if series_like {
        return vec![SERIES_GEOMETRY];
    }
    let small_block = ULTRA_GEOMETRIES[ULTRA_GEOMETRIES.len() - 1] as u64;
    if !(total > small_block && total <= ULTRA_TRIAL_MAX) {
        return vec![ULTRA_GEOMETRIES[0]];
    }
    let mut sizes: Vec<usize> = Vec::with_capacity(ULTRA_GEOMETRIES.len());
    let mut kept_one_block = false;
    for &g in ULTRA_GEOMETRIES.iter() {
        if g as u64 >= total {
            // `ULTRA_GEOMETRIES` is descending, so the first keeper is the largest.
            if kept_one_block {
                continue;
            }
            kept_one_block = true;
        }
        sizes.push(g);
    }
    sizes
}

/// Pack at every [`ULTRA_GEOMETRIES`] point, keep the smallest archive, and move it into
/// place.
///
/// Each candidate is written to a temporary file beside the destination (the same filesystem,
/// so the final step is a rename) and the losers are removed. Peak disk is one archive per
/// candidate for the duration of the run, which is what the profile already spends in memory:
/// at `ultra` a block in flight holds three 2^27 counter tables.
///
/// The candidates are independent pure functions of the same input and write different files,
/// so they run *concurrently*: same payloads, same comparison, same archive, one pack of wall
/// clock instead of one per candidate (the measurement log §2.75). Each one gets `--memory` divided by
/// the candidate count while they are all live, because the writer's block pool charges that
/// budget per writer.
fn create_dual_geometry(archive: &Path, inputs: &[PathBuf], opts: &Options) -> Result<Summary> {
    let t0 = Instant::now();
    // Appended, not `with_extension`: an archive already named `x.geom8192` must not have its
    // own name handed to the temporary file.
    let temp_for = |size: usize| -> PathBuf {
        let mut tmp = archive.to_path_buf().into_os_string();
        tmp.push(format!(".geom{}", size >> 10));
        PathBuf::from(tmp)
    };
    // Whether a second geometry can differ at all is [`ultra_trial_sizes`]'s rule, and it is
    // applied before any pass runs instead of after the first one: a candidate that cuts the
    // same block(s) as a larger one is dropped, so a duplicate pack is never started and a
    // duplicate `.geom<KiB>` temporary is never created. The walk is metadata only and the
    // skip path is the one the first candidate will pass to `write_archive`, so the total is
    // the same number that pass would have reported.
    let outputs = own_outputs(archive);
    let scanned = walk_parallel(inputs, &outputs, opts.threads)?;
    let total: u64 = scanned.iter().map(|s| s.size).sum();
    // A version series is the one shape where the two candidates cannot differ: `large_align`
    // cuts one block per version, which is the same cut for any geometry at or above a
    // version, so the second pass would repeat the first byte for byte. It also needs the
    // alignment *carried through* - naming a block size turns it off - and `ultra`'s own
    // series geometry is 16 MiB (the measurement log §2.91), not the 64 MiB candidate. Detected from
    // metadata alone here: two or more large members of exactly the same size. The full test
    // in `write_archive` still has to agree before a block is cut on a version boundary.
    let mut same_size: HashMap<u64, u32> = HashMap::new();
    for s in &scanned {
        if s.kind == EntryKind::File && s.size >= 4 << 20 {
            *same_size.entry(s.size).or_insert(0) += 1;
        }
    }
    let series_like = same_size.values().copied().max().unwrap_or(0) >= 2;
    let sizes: Vec<usize> = ultra_trial_sizes(total, series_like);
    let share = (opts.memory / sizes.len() as u64).max(1);
    let outputs = &outputs;
    // With more than one geometry the passes run concurrently, so their progress is
    // averaged into one line. Each pass reports the raw input bytes it has credited;
    // the wrapper keeps the maximum per pass and gives the caller the mean. With one
    // geometry the pass already reports exact block counts, so it is left untouched.
    let progress_parent = opts.progress.clone();
    let progress_slots: Option<Arc<Vec<AtomicU64>>> = (progress_parent.is_set() && sizes.len() > 1)
        .then(|| {
            Arc::new(
                (0..sizes.len())
                    .map(|_| AtomicU64::new(0))
                    .collect::<Vec<_>>(),
            )
        });
    let progress_passes = sizes.len() as u64;
    let outcomes: Vec<Result<(PathBuf, Summary)>> = std::thread::scope(|s| {
        let handles: Vec<_> = sizes
            .iter()
            .enumerate()
            .map(|(pass, &size)| {
                let tmp = temp_for(size);
                let mut o = opts.clone();
                o.block_size = Some(size);
                o.series_align = series_like;
                o.memory = share;
                if let Some(slots) = &progress_slots {
                    let slots = Arc::clone(slots);
                    let parent = progress_parent.clone();
                    o.progress = ProgressCallback::new(move |p| {
                        let before = slots[pass].fetch_max(p.bytes_done, Ordering::Relaxed);
                        if p.bytes_done > before {
                            let sum: u64 =
                                slots.iter().map(|slot| slot.load(Ordering::Relaxed)).sum();
                            parent.call(Progress {
                                bytes_done: (sum / progress_passes).min(total),
                                bytes_total: Some(total),
                                blocks_done: 0,
                                blocks_total: None,
                            });
                        }
                    });
                }
                s.spawn(move || {
                    // The candidate is the archive for this pass: `write_archive` stats
                    // that path at the end for the byte count, and uses it to keep the
                    // output out of the input walk - both have to name the file actually
                    // being written, not the destination.
                    //
                    // The candidate name is taken the same way the plain path's `.part`
                    // is (see `take_staging`): a leftover `.geom<KiB>` that is a hard
                    // link to a member would otherwise be truncated under the walk, and
                    // a second run would write into this one's candidate.
                    let mut f = match take_staging(&tmp) {
                        Ok(f) => f,
                        // Nothing of ours exists, so nothing of ours may be removed:
                        // the name belongs to someone else.
                        Err(e) => return Err(e),
                    };
                    match write_archive(
                        Sink::File(&mut f),
                        Some(tmp.as_path()),
                        &outputs,
                        inputs,
                        &o,
                    ) {
                        Ok(summary) => Ok((tmp, summary)),
                        Err(e) => {
                            drop(f);
                            let _ = fs::remove_file(&tmp);
                            Err(e)
                        }
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err(Error::io_text("geometry candidate panicked")))
            })
            .collect()
    });
    let mut candidates: Vec<(PathBuf, Summary)> = Vec::with_capacity(outcomes.len());
    let mut first_err = None;
    for outcome in outcomes {
        match outcome {
            Ok(candidate) => candidates.push(candidate),
            Err(e) => {
                first_err = Some(e);
            }
        }
    }
    if candidates.is_empty() {
        // Nothing was written, so leave whatever the destination held alone.
        return Err(first_err.unwrap_or_else(|| Error::io_text("no candidate archive")));
    }
    let mut best = 0usize;
    for (i, (_, s)) in candidates.iter().enumerate() {
        if s.archive_bytes < candidates[best].1.archive_bytes {
            best = i;
        }
    }
    for (i, (tmp, _)) in candidates.iter().enumerate() {
        if i == best {
            fs::rename(tmp, archive)
                .map_err(|e| Error::io(format!("rename {}: {e}", tmp.display()), &e))?;
        } else {
            let _ = fs::remove_file(tmp);
        }
    }
    let mut summary = candidates.swap_remove(best).1;
    summary.pack_seconds = t0.elapsed().as_secs_f64();
    Ok(summary)
}

/// Pack to anything that can be written forward-only, such as a pipe or a socket.
///
/// The layout is unchanged - header, metadata, blocks, index, footer - because it
/// was already written front to back; only the header needs care. It is written
/// before the blocks, so a file has its `HISTORY`/`PQ` feature bits patched in
/// afterwards, while a stream declares up front whatever its profile may use. A
/// streamed `max` archive therefore asks the reader for `HISTORY` even when no
/// block took one: free on a current reader, and the price of not being able to
/// seek back.
pub fn create_stream<W: Write>(out: W, inputs: &[PathBuf], opts: &Options) -> Result<Summary> {
    write_archive(Sink::Stream(Box::new(out)), None, &[], inputs, opts)
}

/// The largest metadata region that gets a second, model-based candidate.
///
/// The token lane's entropy stage refuses anything under 16 KiB (`rans::MIN_INPUT`),
/// so below that it is a bare token stream: 362 bytes of entry records come out at
/// 285 through it and at 217 through the CM lane, and on a 920-byte archive that
/// 68 bytes is 7.4 % of the file. Above the cap the same pass would cost the speed
/// lanes real wall clock - a many-file corpus has a 27-44 kB region, and the pass is
/// a full model run over it - so the second candidate is bounded by the region's own
/// size. the earlier notes §5-A has the measurement and the cliff.
const META_CM_MAX: usize = 8 << 10;

/// Encode the metadata region with the best lane the profile and the region's size
/// can justify.
///
/// `max`/`ultra` are unchanged: they already ask the ratio ladder, so their archives
/// stay byte-identical to 1.7. The speed lanes keep the token lane, and gain the
/// model only where the region is small enough that the pass is bounded - which is
/// exactly the tiny and many-file shape the token lane is worst at. Both candidates
/// are coded and the smaller payload wins, so no archive can grow because of this.
fn encode_meta(meta: &[u8], profile: Profile) -> codec::Encoded {
    match profile {
        // The directory region is decoded *before* the first block and on the critical
        // path of every extraction, so `fastest` codes it with the lane it uses for
        // blocks: one token parse, no entropy stage. The CM trial every other speed
        // profile pays here is a model build for a few kilobytes of path names.
        Profile::Fastest => codec::encode(meta, Profile::Fastest),
        Profile::Max | Profile::Ultra => codec::encode(meta, Profile::Max),
        _ if meta.len() <= META_CM_MAX => {
            let token = codec::encode(meta, Profile::Fast);
            // `mid`, not `max`: `cm_mem_bits` sizes the counter table to the block,
            // so a 362-byte region pays 2^17 slots instead of the profile's 2^26
            // (64 MiB), and a two-byte region pays for a two-byte region. The payload
            // declares its own table size, so nothing about the reader changes.
            let modelled = codec::encode(meta, Profile::Mid);
            if modelled.payload.len() < token.payload.len() {
                modelled
            } else {
                token
            }
        }
        _ => codec::encode(meta, Profile::Fast),
    }
}

fn write_archive(
    sink: Sink<'_>,
    archive: Option<&Path>,
    outputs: &[PathBuf],
    inputs: &[PathBuf],
    opts: &Options,
) -> Result<Summary> {
    let t0 = Instant::now();
    if inputs.is_empty() {
        return Err(Error::InvalidInput("no input paths"));
    }
    refuse_self_input(inputs, outputs)?;
    let streaming = archive.is_none();

    // `CAT_PHASE_TRACE=1`: where a pack's wall clock goes, in the four phases the
    // writer has always had. A starved pool and a serial pre-pass look identical from
    // outside - both read as "the codec is slow" - so the split is printed instead of
    // inferred. Diagnostic only: nothing here touches a byte of the archive.
    let mut phase = PhaseTrace::new();
    let mut scanned: Vec<Scanned> = walk_parallel(inputs, outputs, opts.threads)?;
    phase.mark("walk");

    // Normalize and reject duplicates early: two members with one name would make
    // extraction order-dependent.
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut exotic_paths = false;
    for (i, s) in scanned.iter_mut().enumerate() {
        // `NUL`, `CON`, `COM1`, ... are ordinary files on Unix and devices on Windows.
        // Refusing to *store* one used to abort the whole compression on a tree any
        // Unix user may legitimately have, and did it with a decode-side error
        // ("corrupt compressed stream"). The name is recorded instead, and the archive
        // declares `EXOTIC_PATHS` so a Windows extractor can refuse just that member.
        // A name this build cannot store is a property of the *input*, not of an
        // archive: nothing has been written yet. Reporting it through the reader's
        // `Corrupt` class made `catzip compress` exit 2 ("corrupt archive") and print
        // "corrupt compressed stream" for a tree it had refused to pack, and the
        // static reason never named the file. Re-report it with the path attached.
        let raw = s.stored.clone();
        s.stored = pathsafe::normalize_stored_with(&s.stored, true)
            .map_err(|e| Error::Path(format!("{raw:?}: {}", pathsafe::reason(&e))))?;
        if s.stored.split('/').any(pathsafe::is_device_component) {
            exotic_paths = true;
        }
        if seen.insert(s.stored.clone(), i).is_some() {
            return Err(Error::InvalidInput("duplicate member path"));
        }
    }

    if opts.group_by_type {
        order_members(&mut scanned);
    }

    // Snapshot data (a series of near-identical versions) is coded better one
    // version per block, where the per-block codec choice can take CM for the
    // reference copy and LZ against the history chain for its duplicates. Uniform
    // data keeps the plain block size, where CM gets the most context.
    //
    // One pass over the files computes the digests the plan needs and, on the max
    // profile, the shape statistic that recognises a series: it is the read the
    // plan used to do per file, so the test costs no extra I/O. The probe looks at
    // up to 32 MiB of the input, enough for the first versions of a series and
    // small next to a max-profile pack.
    // `series_align` says the geometry came from the dual pass but the *shape* decision is
    // still wanted: the probe is what recognises a version series, and skipping it because a
    // block size was named is what left `ultra` behind `max` on `versioned` (73.785 against
    // 92.803) - no probe, no `version_series`, no one-block-per-version cut.
    //
    // The size histogram comes first because two decisions read it: the probe gate below and
    // the geometry. It is free - the walk already took every size.
    let mut big_sizes: HashMap<u64, u32> = HashMap::new();
    for s in &scanned {
        if s.kind == EntryKind::File && s.size >= 4 << 20 {
            *big_sizes.entry(s.size).or_insert(0) += 1;
        }
    }
    // The largest group of equal-sized large members, and their size. Ties go to the
    // smaller size so the choice does not depend on hash-map iteration order.
    let (series_size, series_len) =
        big_sizes
            .iter()
            .map(|(&size, &count)| (size, count))
            .fold((0u64, 0u32), |acc, x| {
                if x.1 > acc.1 || (x.1 == acc.1 && x.0 < acc.0) {
                    x
                } else {
                    acc
                }
            });
    // The fast lane asks for the probe only when the corpus has a shape that could be a
    // series at all. The probe path is serial and gives up the small-file cache, and `fast`
    // is the lane whose whole point is pack speed: a corpus with no group
    // of equal-sized members >= 4 MiB (`tree`, `smallfiles`, `json`, `binaries`, `media`)
    // keeps the parallel cached digest pass and cannot change a byte.
    let want_probe = (opts.block_size.is_none() || opts.series_align)
        && opts.blocks.is_none()
        && opts.level.is_none()
        && (matches!(
            opts.profile,
            Profile::Max | Profile::Mid | Profile::MidFast | Profile::Ultra
        ) || (opts.profile == Profile::Fast && series_len >= 2));
    let mut file_digests: Vec<u64> = vec![0u64; scanned.len()];
    // The digest pass reads every input byte before any block is encoded. It is
    // one hash per file with no shared state, so it shards cleanly. It is *not* the
    // cost of a `fast` pack on a tree of small files - that was the walk (36 %,
    // the measurement log §2.24) - but the payload pass used to open every member a second
    // time, which was 109 ms of a 324 ms pack; the cache above removes it. The
    // probe path below
    // stays serial on purpose: `DupProbe` sees files in order and its rolling
    // state decides per-file blocks and series detection, so reordering it would
    // change ratios.
    // Every file needs a digest even when there is exactly one of them: the
    // content pass compares its own hash against `file_digests[i]` and reports a
    // mismatch otherwise, so a single-file input used to fail its integrity check
    // ("changed while packing") at every profile that does not run the probe.
    let any_file = scanned.iter().any(|s| s.kind == EntryKind::File);
    // Which members need a content digest at all.
    //
    // A content digest has exactly two readers, and neither is the container: it is the
    // whole-file dedupe key, and it is what `BlockFeed::close_member` compares the
    // payload pass's own read against. The key is looked up as `(size, digest)`, so a
    // member can only ever match another member of *exactly the same size* - which makes
    // the rule: a member whose size is unique among the file members has no key to match,
    // and no later member of its size will ever look it up, because there is none. For
    // that member the digest is an answer to no question, and hashing it is a pass over
    // every input byte that changes nothing.
    //
    // That matters at a speed lane because the digest pass shards per *file*: a corpus
    // that is one big file runs it on one thread however many `-T` asked for
    // (`bigrand`: one 60 MB member, so `min(threads, 1)`), and it is ~27 % of that pack's
    // wall clock (the measurement log §2.127).
    //
    // Skipping the *lookup and the insert* as well as the hash is what keeps this a
    // provable no-op rather than a change: the map is written only by members that are
    // `key_needed`, and read only by members that are `key_needed`, because same size
    // implies same multiplicity. The archive it writes is byte-identical.
    //
    // The probe path (`want_probe`) keeps every digest: there the read is already
    // happening for the shape statistic, so the hash is a by-product, and `series_guard`
    // reads the digests of a same-sized group, which is `key_needed` by construction.
    let mut size_hist: HashMap<u64, u32> = HashMap::new();
    if opts.dedupe && !want_probe {
        for s in &scanned {
            if s.kind == EntryKind::File && s.size > 0 {
                *size_hist.entry(s.size).or_insert(0) += 1;
            }
        }
    }
    let key_needed: Vec<bool> = scanned
        .iter()
        .map(|s| {
            want_probe
                || (s.kind == EntryKind::File
                    && s.size > 0
                    && size_hist.get(&s.size).copied().unwrap_or(0) >= 2)
        })
        .collect();
    // Keep the small members' bytes from the digest pass so the payload pass can
    // take them from memory. The sizes are already known, so whether the cache
    // fits is a decision made once, before any thread starts - no atomics, and a
    // corpus of big files never allocates it at all.
    let small_total: u64 = scanned
        .iter()
        .filter(|s| s.kind == EntryKind::File && s.size <= KEEP_MAX_FILE)
        .map(|s| s.size)
        .sum();
    let keep_small =
        !want_probe && small_total > 0 && small_total <= KEEP_MAX_TOTAL && keep_cache_on();
    let mut kept: Vec<Option<Vec<u8>>> = if keep_small {
        vec![None; scanned.len()]
    } else {
        Vec::new()
    };
    if !want_probe && any_file {
        // The members this pass will actually act on, which is what bounds its width (see
        // `prep_chunks`): a member at or below the cache limit is read, and a member the plan
        // needs a content key for is hashed. Everything else is skipped by both arms below.
        let touched = scanned
            .iter()
            .enumerate()
            .filter(|(i, s)| {
                s.kind == EntryKind::File && (s.size <= KEEP_MAX_FILE || key_needed[*i])
            })
            .count();
        let n = prep_chunks(opts.threads, scanned.len(), touched);
        let chunk = scanned.len().div_ceil(n.max(1)).max(1);
        // `n == 0` is "nothing to read and nothing to hash" - most corpora with large
        // members - and it spawns no thread at all.
        if n > 0 {
            let err: Mutex<Option<Error>> = Mutex::new(None);
            if keep_small {
                std::thread::scope(|s| {
                    for (((dslice, sslice), kslice), nslice) in file_digests
                        .chunks_mut(chunk)
                        .zip(scanned.chunks(chunk))
                        .zip(kept.chunks_mut(chunk))
                        .zip(key_needed.chunks(chunk))
                    {
                        let err = &err;
                        s.spawn(move || {
                            for (i, ((d, sf), &needed)) in dslice
                                .iter_mut()
                                .zip(sslice.iter())
                                .zip(nslice.iter())
                                .enumerate()
                            {
                                if sf.kind != EntryKind::File {
                                    continue;
                                }
                                if sf.size <= KEEP_MAX_FILE {
                                    // Kept either way: the payload pass takes these from
                                    // memory instead of opening them again, which is a saving
                                    // the digest decision has no say in.
                                    match read_file_keep(&sf.disk, needed) {
                                        Ok((v, bytes)) => {
                                            *d = v;
                                            kslice[i] = Some(bytes);
                                        }
                                        Err(e) => {
                                            *err.lock().unwrap() = Some(e);
                                            return;
                                        }
                                    }
                                    continue;
                                }
                                if !needed {
                                    continue;
                                }
                                match hash_file(&sf.disk) {
                                    Ok(v) => *d = v,
                                    Err(e) => {
                                        *err.lock().unwrap() = Some(e);
                                        return;
                                    }
                                }
                            }
                        });
                    }
                });
            } else {
                std::thread::scope(|s| {
                    for ((dslice, sslice), nslice) in file_digests
                        .chunks_mut(chunk)
                        .zip(scanned.chunks(chunk))
                        .zip(key_needed.chunks(chunk))
                    {
                        let err = &err;
                        s.spawn(move || {
                            for ((d, sf), &needed) in
                                dslice.iter_mut().zip(sslice.iter()).zip(nslice.iter())
                            {
                                if sf.kind != EntryKind::File || !needed {
                                    continue;
                                }
                                match hash_file(&sf.disk) {
                                    Ok(v) => *d = v,
                                    Err(e) => {
                                        *err.lock().unwrap() = Some(e);
                                        return;
                                    }
                                }
                            }
                        });
                    }
                });
            }
            if let Some(e) = err.into_inner().unwrap() {
                return Err(e);
            }
        }
    }
    let most_copied_pm = {
        let mut probe = DupProbe::new();
        let mut budget: u64 = 32 << 20;
        let mut most_copied_pm = 0u32;
        let mut seen_text = false;
        let mut seen_binary = false;
        for (i, s) in scanned.iter().enumerate() {
            if s.kind != EntryKind::File {
                continue;
            }
            // Empty files digest to the constant hash of nothing, which is *not*
            // zero, so they must be hashed like any other file.
            if want_probe && s.size > 0 {
                probe.next_file();
                let take = budget.min(s.size).max(1);
                file_digests[i] = hash_file_probed(&s.disk, Some((&mut probe, take as u64)))?;
                budget = budget.saturating_sub(take as u64);
                // A whole large file that copies earlier data is one version of a
                // document. Big files that only share fragments (a web log, a JSON
                // dump) do not count.
                if s.size >= 4 << 20 {
                    most_copied_pm = most_copied_pm.max(probe.file_coverage_pm());
                }
                // Files big enough to say something about their own content.
                if s.size >= 64 << 10 {
                    let pm = probe.file_printable_pm();
                    if pm >= 850 {
                        seen_text = true;
                    } else if pm <= 400 {
                        seen_binary = true;
                    }
                }
            } else if want_probe {
                file_digests[i] = hash_file(&s.disk)?;
            }
        }
        (most_copied_pm, seen_text && seen_binary)
    };
    phase.mark("digest");
    // The pre-pass's own split, on the same switch: `digest` above is the wall clock, and
    // this says which resource it was spent on.
    digest_report(scanned.iter().filter(|s| s.kind == EntryKind::File).count());
    let (most_copied_pm, mixed_content) = most_copied_pm;

    // A version series is several large files of exactly the same size, and at
    // least one of them mostly copying an earlier file. Same size says "fixed-size
    // snapshot of one document" (a CSV dump, a table, a disk image); the coverage
    // guard keeps two unrelated equal-sized blobs from qualifying. Both halves are
    // free: the sizes are already known (the histogram above), the coverage comes out
    // of the hash pass.
    //
    // A version series edited with inserts and deletes is invisible to `DupProbe`'s
    // fixed grid - its 24-byte windows stop lining up, so `versioned` reads as 0 pm of
    // copies while the LZ lane still finds 99 % of the bytes - so it is recognised
    // directly: several large members of exactly the same size, whose contents are *not*
    // identical (identical ones are collapsed by whole-file dedupe) and whose samples
    // mostly match. Measured: `versioned` group=8 distinct=8 similar=997 pm; `enwik8`
    // has a group of 2 but distinct=1, and no other corpus has a group at all.
    let series_guard = if series_len >= 2 && most_copied_pm < 250 {
        let group: Vec<usize> = scanned
            .iter()
            .enumerate()
            .filter(|(_, s)| s.kind == EntryKind::File && s.size == series_size)
            .map(|(i, _)| i)
            .collect();
        let distinct: std::collections::HashSet<u64> =
            group.iter().map(|&i| file_digests[i]).collect();
        distinct.len() >= 2
            && similar_files(&scanned[group[0]].disk, &scanned[group[1]].disk)? >= 200
    } else {
        false
    };
    // Deliberately *not* OR-ed with `series_guard`: aligning one block per version was
    // measured on this shape and loses (max 1,015,134 -> 1,132,133 B, ultra 914,316 ->
    // 1,034,200 B, mid 1,015,160 -> 1,132,162 B), because a block cut on a version
    // boundary has no neighbour left to match against. the measurement log §2.28.
    let version_series = series_len >= 2 && most_copied_pm >= 250;
    // A block is the unit of parallelism, so a fixed per-profile size leaves the
    // pool idle on corpora that fit in one or two blocks: `json` (25 files,
    // 35.5 MB) was packed as **2 blocks** and `binaries` (32 MB) as **1 block**, so
    // 24 threads compressed at single-thread throughput (0.5 and 0.7 MB/s).
    //
    // The speed profiles therefore size the default block from the work and the
    // threads - roughly one block per worker, never below a floor that keeps the
    // model warm - and the ratio profiles keep their documented geometry (`max`
    // 32 MiB, `ultra` 32 MiB): there a bigger block is the ratio, and `-b 8M` is
    // the documented way to trade it for speed (measured on `json`: 2.7x faster
    // for 0.4 % ratio). An explicit `-b` or `-l` always wins.
    let total_bytes: u64 = scanned.iter().map(|s| s.size).sum();
    let auto_block =
        !matches!(opts.block_size, Some(_)) && opts.blocks.is_none() && opts.level.is_none();
    // `fast` and `balanced` only: they are LZ on every block, so splitting one
    // big block into several changes throughput and nothing else. `mid` is
    // excluded on purpose - splitting a 32 MiB executable block into 1.3 MiB ones
    // moves it under the 4 MiB CM-trial gate, so mid on the binaries corpus went
    // 7.5 s -> 23 s (denser, 3.054 -> 3.378, but three times slower), which is the
    // opposite of what the profile promises. `max`/`ultra` keep their geometry too.
    // `ultra` alone keeps a fixed geometry, because there ratio is the whole
    // point. `max` and `mid` take an *8 MiB* floor: still above the 4 MiB CM-trial
    // gate, so the codec decision for a binary block does not change (that is what
    // broke `mid` at 4 MiB), while a corpus that would have been one or two blocks
    // gets one block per worker.
    // `max` stays in this arm, and a twelve-corpus sweep says why (the measurement log §2.20):
    // bigger blocks win on homogeneous data - enwik8 22,199,794 -> 21,811,980 (16 MiB)
    // -> 21,538,971 (32 MiB), smallfiles 5,232,776 -> 5,103,704 -> 4,602,650 - and lose
    // far more on the corpora that carry a copy of themselves a few megabytes later:
    // versioned 1,015,134 -> 1,495,530 -> 1,291,475 B, logs 1,070,821 -> 1,065,479 ->
    // 1,254,787 B. The 8 MiB floor is what makes the snapshot corpus land one version
    // per block, and no single constant beats it across the set. `-b 16M` / `-b 32M`
    // remain the way to ask for the homogeneous-data trade.
    // A version series must keep the block that lines up with one version: below 8 MiB the
    // `versioned` corpus goes 769,639 -> 4,457,267 B (+479 %), because the per-version
    // alignment and the CM trial that depends on it both stop working (the measurement log §2.91).
    // The series is detected by sampling the stream for 8-byte words that recur megabytes
    // away - the same signal §2.85's long-range statistic used, but taken here over a few
    // 64 KiB windows, which costs one megabyte of reads and no extra pass.
    let copies_itself =
        if auto_block && matches!(opts.profile, Profile::Mid | Profile::MidFast | Profile::Max) {
            // Two shapes of the same thing: several snapshot files, which the walk's own
            // cross-file coverage already measures, and one file that repeats at its own version
            // length, which the alignment test below catches.
            most_copied_pm >= 500 || long_range_dup_pm(&scanned, total_bytes) >= 20
        } else {
            false
        };
    let speed_floor = match opts.profile {
        // The floor `fastest`'s 1 MiB cap is thread-sized down to: a corpus too small to
        // fill the pool with 1 MiB blocks keeps the old 256 KiB geometry and its old pack
        // rate, which `canterbury` (2.8 MB, 3 blocks at 1 MiB) needs - -7.2 % of pack for
        // +3.0 % of extract is not a trade this profile's own rule accepts.
        Profile::Fastest => 256 << 10,
        // 1 MiB, and an earlier sweep is why. An earlier sweep measured 512 KiB from a 2 MiB gate on a
        // contended box and read pooled pack +27 %; my own paired run on the merged tree
        // (3 reps, 9 corpora, -T 24) reproduced the bytes (+1.4403 %) but not the claim:
        // wall +33..+54 % on canterbury/versioned/csv/smallfiles, but **binaries -12.0 %,
        // tree -3.6 %, logs -0.3 %** - and binaries is the corpus that dominates pack time.
        // CPU per byte got worse on eight of nine (pooled CPU median -13.5 %, stderr 4.0),
        // which is the per-block setup: the lane's payload is chooser + rANS, and 512 KiB
        // pays that twice as often. Reverted (the gate with it); the idea belongs to
        // `fastest`, whose ratio is free and whose payload has no model setup to pay.
        Profile::Fast => 1 << 20,
        // an earlier sweep track A, candidate C3: 1 MiB, down from 2 MiB. At 2 MiB the
        // small pooled corpora cannot fill the 24-wide pool (canterbury packs
        // as ONE block - one worker at -T 24; csv/logs/smallfiles get 5-10
        // blocks), so balanced runs at a fraction of the machine. The floor
        // only binds where total/24 < floor, i.e. corpora under ~24-48 MiB;
        // tree/enwik8 already plan 24 blocks and are unchanged. Ratio cost is
        // measured per corpus in an earlier benchmark before any
        // timed window; versioned is a version_series and never reads this
        // floor. Other profiles keep their own floors.
        // `fastplus` is the same lane at a cheaper parse, so it takes the same floor:
        // the floor exists to fill the pool on corpora under ~24-48 MiB, which is a
        // property of the pool, not of the parse.
        Profile::Balanced | Profile::FastPlus => 1 << 20,
        // `mid` and `max` run two candidate passes per block, so the pool fills at half the
        // thread count and a block per thread oversubscribes it: `tree` at `-T 24` packs in
        // 8 MiB blocks in 49.8 s, in 4 MiB blocks in 49.6 s and in 2 MiB blocks in 71.5 s
        // (the measurement log §2.91). 2 MiB is the floor that fills a 24-thread pool on a 20-40 MB
        // corpus - csv 32 MiB 70.5 s, 8 MiB 60.7 s, 4 MiB 34.6 s, 2 MiB 21.5 s for +1.26 %
        // of archive - and a version series keeps 8 MiB.
        Profile::Mid | Profile::MidFast if !copies_itself => 2 << 20,
        // `max` is the ratio profile, and 2 MiB was measured to leave it *behind* `zpaq -m4`
        // on both axes on the many-small-file corpus: 2 MiB 7.312 in 12.6 s against 8 MiB
        // 7.695 in 31.2 s, with `zpaq -m4` at 7.543. A point that no competitor has to beat
        // is not a trade, it is a loss, so `max` takes the 8 MiB floor the version-series
        // case already uses. Cost on the corpora measured at 24 threads: smallfiles
        // +5.2 % ratio for 2.5x pack, csv +0.5 % for 2.8x, logs +0.8 % for 2.9x, tree
        // +2.9 % for 1.35x; corpora above ~96 MiB are untouched (their thread-sized block
        // is already larger).
        Profile::Max if !copies_itself => 8 << 20,
        Profile::Mid | Profile::MidFast | Profile::Max => 8 << 20,
        _ => usize::MAX,
    };
    // Below this there is nothing to fill: the pool would get two blocks of a megabyte
    // each and the run is dominated by fixed cost, which measured *slower* (canterbury at
    // `-T 24`: 399,704 B in 9.0 s before, 372,567 B in 10.4 s after), so a small corpus
    // keeps one block. That was measured on the ratio lanes, whose per-block cost is a
    // model warm-up; the `fast` lane's is a fraction of that, and its corpora are the small
    // ones - seven of the nine tuning corpora are under 8 MiB, so under the old gate they
    // were never split at all. It therefore fills from 2 MiB, where a corpus still gets
    // four blocks at the 512 KiB floor.
    //
    // This gate and the floor above moved together, and the paired A/B quoted there is the
    // pair of them, not one at a time: at 4.2 MB (`smallfiles`) the two arms plan 5 and 9
    // blocks, so an arm that moved only the gate would be the control.
    // A version series is the exception, and it is why this arm reads `!version_series`: the
    // `large_align` rule below cuts one block per version anyway, so the *version* is the
    // unit of parallelism there, not the block size. Shrinking the block under a version
    // does not add a worker, it splits every version across two blocks and throws the
    // alignment away - measured on `versioned` at `max` with 24 threads: 16 blocks,
    // 4,244,311 B, 12.466:1 against 8 blocks, 600,xxx B, 92.803:1 for the same corpus and
    // profile at one thread. The pool still fills: eight versions are eight blocks.
    // The 8 MiB floor below is a ratio-lane measurement ("below this there is nothing to
    // fill"), and `fastest` is the profile where that stopped being true: its per-block
    // cost is a memset and its corpora are the small ones. So the speed lane is sized from
    // 64 KiB up, and the floor above is what keeps a tiny corpus on its old geometry.
    // an earlier sweep track A, candidate C3: the 2 MiB gate is `balanced`-only, so
    // `fast`/`mid`/`max` keep the shared 8 MiB gate and their geometry (and
    // archives) are untouched; `fastest` keeps its own clause. At balanced the
    // gate now lets corpora from 2 MiB up take the thread-sized plan (canterbury
    // 2.8 MB goes from 1 block to ~3), where before everything under 8 MiB
    // packed as a single block on one worker.
    let thread_sized = if auto_block
        && !version_series
        && speed_floor != usize::MAX
        && (total_bytes >= (8 << 20)
            || opts.profile == Profile::Fastest
            || (matches!(opts.profile, Profile::Balanced | Profile::FastPlus)
                && total_bytes >= (2 << 20)))
    {
        thread_sized_block(total_bytes, opts.profile, plan_threads(), speed_floor)
    } else {
        usize::MAX
    };
    let block_size = match opts.blocks {
        // `--blocks N`: the smallest block that still yields N of them.
        Some(n) if n > 0 => {
            let n = n as u64;
            ((total_bytes + n - 1) / n).max(1) as usize
        }
        _ => opts.block_size.unwrap_or_else(|| match opts.level {
            Some(0) => 4 << 20,
            Some(1..=3) => 1 << 20,
            Some(8..=9) => 8 << 20,
            _ => opts.profile.block_size().min(thread_sized),
        }),
    }
    .clamp(64 << 10, format::MAX_BLOCK_RAW as usize);
    // ---- plan -------------------------------------------------------------
    let mut entries: Vec<Entry> = Vec::with_capacity(scanned.len());
    // The 1.9 index carries one digest per **block** over the block's decoded bytes, not
    // one per member: 8 bytes for every block instead of 8 for every file, which on the
    // `tiny` fixture is 8 B instead of 144 B of an 845 B archive. The per-member hashes
    // still exist (`Entry::digest`), but only inside this process: they are how the data
    // pass proves a member did not change between the digest pass and the read.
    let mut block_raw: Vec<u32> = Vec::new();
    let mut cur: usize = 0;
    let mut dedupe_map: HashMap<(u64, u64), usize> = HashMap::new();
    let mut dedup_saved = 0u64;

    // Snapshot series are packed one version per block instead of by block size;
    // an explicit `-b` or `-l` keeps the plain geometry.
    // Per-file blocks pay when a corpus mixes text and binary files (canterbury
    // 6.159 -> 6.741, measured) and cost a lot when it does not (smallfiles
    // 6.877 -> 4.358, json -4.8 %, logs -3.8 %), because homogeneous files share
    // their model. So they are only enabled for a detected mix, a small file count
    // and a small corpus; an explicit `-b` or `-l` always wins.
    // A block per member only where a member is big enough to be a block.
    //
    // An earlier sweep added this rule against a per-block LZ lane, and it won 9.4 % on Canterbury
    // then. The ratio lanes have since grown a 2^27-counter context model and a PAQ-class
    // lane, and a 470 KB block can amortize neither: re-measured on the same corpus, one
    // solid block is **-30.6 %** at `max` (724,840 -> 502,791 B) and **-44.2 %** at
    // `ultra` (722,304 -> 403,013 B), and it also decodes 47 % faster, because twelve CM
    // tables in flight were being serialized by the memory budget anyway.
    //
    // Where the members are a few megabytes the rule is still the better half of the
    // trade: twelve 3 MB mixed files pack to the same size either way (16,737,162 B
    // per-file against 16,744,367 B solid at `ultra`, i.e. a wash) but the solid block
    // takes 142 s against 37 s, because a 35 MB block is long enough for the PAQ lane to
    // join in. So the median member has to clear the 1 MiB floor below, which is the
    // point where a block is bigger than the model's own ramp-up and the codecs' framing.
    let median_member = {
        let mut sizes: Vec<u64> = scanned
            .iter()
            .filter(|s| s.kind == EntryKind::File && s.size > 0)
            .map(|s| s.size)
            .collect();
        sizes.sort_unstable();
        sizes.get(sizes.len() / 2).copied().unwrap_or(0)
    };
    let per_file = mixed_content
        && scanned.len() <= 64
        && median_member >= (1 << 20)
        && (opts.block_size.is_none() || opts.series_align)
        && opts.blocks.is_none()
        && opts.level.is_none()
        && matches!(
            opts.profile,
            Profile::Max | Profile::Mid | Profile::MidFast | Profile::Ultra
        );
    // `balanced` is excluded on purpose: the per-version cut is what the ratio lanes want
    // (their payloads delta against a whole version and prime from it), but the LZ lane
    // starts every block cold, so cutting at a version boundary throws away the model and
    // the match window that the *next* version was about to reuse. Measured on `versioned`
    // at `-T 24`: aligned blocks 4,163,025 B (13.33:1), one 32 MiB block 924,547 B
    // (60.01:1), 64 MiB 899,193 B (61.70:1) - a 4.5x smaller archive for the same decoding
    // work. the measurement log §2.123.
    //
    // `fast` is *not* excluded, because the reason `balanced` is excluded does not apply to
    // it: the fast lane has no 4 MiB window to throw away, and without the cut a snapshot
    // series is one cold block per megabyte, where the seventh copy of a version is coded as
    // expensively as the first. Given the cut, the predecessor's raw bytes and the XOR delta
    // that `max` already uses, every later version costs its own few kilobytes instead.
    // Numbers: the measurement log §2.125.
    //
    // `fastest` is excluded too, and for the plainest reason: it keeps no history, so the
    // cut buys it nothing - the versions are already independent blocks - while it would
    // replace the profile's own 256 KiB geometry with one block per version (megabytes),
    // which is the wrong shape for a lane whose block is also the unit of parallelism on
    // both sides. Its archive on the versioned corpus is larger than `fast`'s, and that is
    // the trade the profile is named after.
    let large_align = version_series
        && (opts.block_size.is_none() || opts.series_align)
        && opts.blocks.is_none()
        && opts.level.is_none()
        && !matches!(
            opts.profile,
            Profile::Balanced | Profile::FastPlus | Profile::Fastest
        );
    // `ultra`'s pinned 64 MiB is the wrong shape for a series: six near-identical versions
    // inside one block leave the matcher and the model far less than one version at a time.
    // Measured on `versioned`: 64 MiB 2,276,680 B, 16 MiB 914,316 B, 8 MiB 941,387 B, so the
    // rule sets 16 MiB rather than scaling the block. The alignment above then cuts at the
    // version boundaries anyway, which is where the remaining gain comes from.
    let mut block_size = block_size;
    // The fast lane's 1 MiB block is smaller than a version, so the cut above would leave
    // seven blocks per version and the history a block sees would be the *previous megabyte
    // of the same version* - a delta against unrelated bytes. A series therefore takes the
    // version size as its block size, which is what makes one block one version and the
    // predecessor the version before it. `series_size` is the size of the largest group of
    // equal-sized members >= 4 MiB, so the block is at least that big and the alignment cuts
    // exactly where the versions end.
    if version_series
        && opts.profile == Profile::Fast
        && opts.block_size.is_none()
        && opts.blocks.is_none()
        && opts.level.is_none()
    {
        block_size = (series_size as usize).clamp(64 << 10, format::MAX_BLOCK_RAW as usize);
    }
    // A version series at `balanced` is one long, self-similar stream: the gain comes from
    // every version sharing one window and one model, so the block is raised to 32 MiB
    // rather than cut per version. The gate is the detected series *length*, not
    // `version_series`: that one also demands `most_copied_pm >= 250`, which the sampled
    // windows of `versioned` do not reach (it measures 0), so it would never fire on the
    // corpus this is for. 32 MiB rather than 64 because the ratio difference is 1.7 % and
    // the encoder holds a 64 MiB window per block.
    if series_len >= 2
        && matches!(opts.profile, Profile::Balanced | Profile::FastPlus)
        && opts.block_size.is_none()
        && opts.blocks.is_none()
        && opts.level.is_none()
    {
        block_size = (32 << 20).min(format::MAX_BLOCK_RAW as usize);
    }
    if series_guard
        && opts.profile == Profile::Ultra
        && opts.block_size.is_none()
        && opts.blocks.is_none()
        && opts.level.is_none()
    {
        block_size = block_size.min(16 << 20);
    }
    for s in &scanned {
        let mut e = Entry {
            path: s.stored.clone(),
            kind: s.kind,
            size: s.size,
            first_block: block_raw.len() as u64,
            first_offset: cur as u64,
            mode: s.mode,
            mtime: s.mtime,
            dedup: false,
            link: s.link.clone(),
            digest: 0,
            dedup_original: None,
        };
        let mut digest = 0u64;
        let align = per_file || (large_align && s.size >= 4 << 20);
        // `--dedupe` looks a member up in the map only when it has a key, and it has a key
        // only when another member shares its size - so the map holds exactly the members
        // that can match and exactly the members that can be matched. A member with a
        // unique size takes both halves of that exchange out, which is why the digest pass
        // does not have to read it (`key_needed`).
        let can_dedupe = opts.dedupe && key_needed[entries.len()] && s.size > 0;
        if s.kind == EntryKind::File {
            digest = file_digests[entries.len()];
            if s.size > 0 {
                if !can_dedupe {
                    allocate(&mut e, s.size, &mut block_raw, &mut cur, block_size, align);
                } else if let Some(&prev) = dedupe_map.get(&(s.size, digest)) {
                    let p = &entries[prev];
                    e.first_block = p.first_block;
                    e.first_offset = p.first_offset;
                    e.dedup = true;
                    // 1.9 writes this instead of the span: the entry it reuses, by
                    // index. It is what lets the index stop carrying a content digest
                    // per member - the reader no longer has to find the original by
                    // hashing every member it walks past (`the format definition` §4 I6).
                    e.dedup_original = Some(prev as u32);
                    dedup_saved += s.size;
                } else {
                    dedupe_map.insert((s.size, digest), entries.len());
                    allocate(&mut e, s.size, &mut block_raw, &mut cur, block_size, align);
                }
            }
        }
        e.digest = digest;
        // Only a member with content has a content digest. A directory's slot was a
        // constant zero - 8 bytes of nothing per directory, 1,352 B on the 1,554-member
        // tree - and nothing ever read it: every verification compares a file's hash,
        // and `list --long` printed the zero verbatim. The entry count that the table
        // no longer implies is in `META_END`, under the region digest.
        entries.push(e);
    }
    if cur > 0 {
        block_raw.push(cur as u32);
    }

    // ---- chunk dedupe (opt-in, 1.5) ---------------------------------------
    // Whole-file dedupe above collapses byte-identical files. What it cannot see is
    // two files that share most of their *chunks* and differ in a few hundred bytes,
    // which is what a version series or a vendored source tree looks like: measured
    // on this project's corpora, 48.5 % of the 112 MB source tree's archive and 49.6 %
    // of the log corpus at `balanced`, and 40.2 % at `ultra` where the corpus spans
    // more than one block.
    //
    // The stage runs before the metadata region is built, because the region has to
    // carry the map. It reads the members once, in the order the data pass below would
    // stream them, feeds each straight into the chunker - so the logical stream is
    // never held in memory, only the unique stream it produces - and then re-plans the
    // blocks against those unique bytes. Entries keep pointing into the *logical*
    // stream; a reader restores it from the map and slices entries out of it exactly
    // as before.
    let mut cdc_unique: Option<Vec<u8>> = None;
    let mut cdc_map: Option<Vec<u8>> = None;
    // The chunk stage is on by default at `balanced` (the profile backups are packed
    // with) and at `ultra` (since an earlier sweep). The numbers it was chosen from (**-38.9 %** on a 8,009,783 B versioned
    // corpus, and +30.2 % for the same flag at `max`) are from a corpus generation that
    // no longer exists, and an earlier sweep re-measured the whole trade on the corpora that do:
    //
    // * at the shipping geometry the stage is **declined on all seventeen corpora** - the
    //   current `versioned` corpus is 6,934,716 B of 119,977 rows with no repeated row and
    //   no repeated chunk, so it removes 0.00 % there, 0.00 % on `media`, 0.00 % on
    //   `random`, 0.02 % on `binaries`, 0.71 % on `tree` and 1.10 % on `smallfiles`, all
    //   under the 5 % floor - and the archive is byte-identical to `--no-dedupe-chunks`;
    // * the gate is what keeps that honest, not the profile: forcing the stage at `ultra`
    //   on `versioned`, `media` and `tree` gives 555,482 / 10,150,592 / 452,165 B, the
    //   same three numbers the packs produce without it (sha256-identical), and the CLI
    //   note says "declined: chunk dedupe";
    // * the door is still worth having for the one input class it wins: an eight-version
    //   series of incompressible bytes is 8,405,553 -> 4,121,492 B (**-50.96 %**) at
    //   `balanced`, and 8,405,381 -> 4,121,440 B (**-50.97 %**) at `ultra` with
    //   `--dedupe-chunks`.
    //
    // The size gate keeps the unique stream - which is held in memory - inside a quarter
    // of the budget.
    let input_bytes: u64 = scanned
        .iter()
        .filter(|s| s.kind == EntryKind::File && s.size > 0)
        .map(|s| s.size)
        .sum();
    // `fast` stays out of this arm. It is worth +5.4 % of pooled ratio there (4.086 ->
    // 6.697 on `versioned`) for 36 % of pack speed, and decode is at parity on the
    // tuning corpora, but on the held-out `media` folder the same stage rewrites the
    // layout for +8 % of ratio and 71 % of decode throughput - which the objective
    // forbids. Gating it on `version_series` does not rescue it either: that
    // heuristic fires on copied-file trees, not on a version series (it left
    // `versioned` at 4.086 while costing `tree` 35 % of pack). the work log has the
    // table; `--dedupe-chunks` remains the way to ask for it by hand in the lanes that
    // still leave it out.
    // `ultra` joined this gate in an earlier sweep, which is the first round that priced the
    // stage against the CM lanes that ship now. The interaction the gate was hiding:
    // the CM lane is *not* a substitute for a chunk map over long-range duplication.
    // On an eight-version text series (8,063,578 B, 34.4 % of the stream repeated in
    // 8 KiB chunks) `ultra` codes the raw stream to 310,928 B and the unique stream to
    // 234,863 B - **-24.46 %** - while `balanced`'s LZ lane already finds those repeats
    // and grows 165 B when the map is added. On an incompressible series the same gate
    // is worth -50.97 %. What it costs: a tree whose duplication clears the 5 % floor
    // loses the map's per-chunk bytes against a match model that was already finding
    // short repeats - measured at the payload level as +0.44 % on `tree`'s 0.71 %, and
    // +1.86 % on that same content at a 2 KiB target's 5.49 %. Every corpus on this
    // bench declines the stage at the shipping geometry (0.00-1.10 % removed), so the
    // gate is free there: `versioned`, `media` and `tree` pack to 555,482 / 10,150,592 /
    // 452,165 B with the stage on or off, sha256-identical.
    let cdc_default = matches!(
        opts.profile,
        Profile::Balanced | Profile::FastPlus | Profile::Ultra
    ) && input_bytes > 0
        && input_bytes <= opts.memory / 4;
    // `--dedupe-chunks` used to override the gate above outright, and the stage holds
    // the whole unique stream, so a 40 GiB input against a 4 GiB budget asked the
    // allocator for 40 GiB and the process died with no message - the one failure mode
    // a packer must not have. Forcing the stage now forces it *where it fits*; past
    // that the request is refused before a byte is read, with the budget named.
    if opts.dedupe_chunks
        && !opts.no_dedupe_chunks
        && !streaming
        && input_bytes > 0
        && input_bytes > opts.memory / 4
    {
        return Err(Error::Unsupported(crate::cdc::NEEDS_MEMORY));
    }
    let want_cdc = (opts.dedupe_chunks || cdc_default) && !opts.no_dedupe_chunks;
    // Why a documented default did not fire. `Summary` carries this to the CLI so a
    // pack that silently lost the stage can say so; before this the only way to learn
    // it was to read this file.
    let mut declined: Vec<(&'static str, String)> = Vec::new();
    if !want_cdc
        && !opts.no_dedupe_chunks
        && !opts.dedupe_chunks
        && !streaming
        && matches!(
            opts.profile,
            Profile::Balanced | Profile::FastPlus | Profile::Ultra
        )
        && input_bytes > 0
    {
        declined.push((
            "chunk dedupe",
            format!(
                "the input ({}) is over a quarter of the --memory budget ({}); the stage \
                 holds the unique stream in memory, so raise --memory",
                bytes_human(input_bytes),
                bytes_human(opts.memory / 4)
            ),
        ));
    }
    if want_cdc && !streaming {
        let mut builder =
            crate::cdc::Builder::with_cap(crate::cdc::Chunker::default(), opts.memory.max(1));
        let mut fed: u64 = 0;
        for (idx, s) in scanned.iter().enumerate() {
            let e = &entries[idx];
            if s.kind != EntryKind::File || e.dedup || e.size == 0 {
                continue;
            }
            match std::fs::read(&s.disk) {
                Ok(bytes) => {
                    // This read is a *second* read of a member when the plan holds a key
                    // for it, so the key is what proves the member did not change
                    // underneath the chunker. A member without one is read here and then
                    // never again (the payload pass takes the unique stream), so all this
                    // owes is that its length is the one the entries and the block plan
                    // were built from - a different length would slice every member after
                    // it out of the wrong place in the logical stream.
                    if key_needed[idx] {
                        if crate::xxh64::xxh64(&bytes) != e.digest {
                            return Err(Error::io_text(format!(
                                "{} changed while packing (digest mismatch)",
                                s.disk.display()
                            )));
                        }
                    } else if bytes.len() as u64 != e.size {
                        return Err(Error::io_text(format!(
                            "{} changed while packing (length {} -> {})",
                            s.disk.display(),
                            e.size,
                            bytes.len()
                        )));
                    }
                    fed += bytes.len() as u64;
                    builder.feed(&bytes)?;
                }
                Err(err) => {
                    return Err(Error::io(format!("read {}: {err}", s.disk.display()), &err));
                }
            }
        }
        match builder.finish()? {
            // Removing *a little* duplication is worse than removing none: the coder
            // then sees a slightly denser stream whose blocks were re-cut on chunk
            // boundaries instead of the input's own, while LZ was already coding those
            // repeats for a handful of bytes each. Measured at `balanced` on the
            // single-framing corpora, removed fraction against archive size - the first
            // block of rows is the corpus generation of the measurement log §2.32, the second is
            // an earlier sweep re-measuring the same corpora as they are today:
            //
            // | corpus    | bytes removed | archive vs no map |
            // |-----------|--------------:|------------------:|
            // | versioned |        39.2 % |         **-38.87 %** |  (older corpus)
            // | media     |        12.6 % |          **-3.01 %** |  (older corpus)
            //
            // | corpus    | bytes removed | archive vs no map |
            // |-----------|--------------:|------------------:|
            // | versioned |         0.00 % | 0 (declined) |
            // | media     |         0.00 % | 0 (declined) |
            // | tree      |         0.71 % | 0 (declined by the floor below) |
            // | smallfiles|         1.10 % | 0 (declined by the floor below) |
            // | logs      |         0.00 % | 0 (declined) |
            // | tree, at a 2 KiB target | 5.49 % | **+1.257 %** |
            // | smallfiles, same        | 7.23 % | **+0.878 %** |
            //
            // So the map has to buy at least `DEDUPE_MIN_REMOVED_PCT` of the stream to
            // be worth its layout change; below that it is declined and the archive is
            // byte-identical to one packed without the flag.
            Some(built)
                if fed > 0
                    && 100 - (built.unique.len() as u64) * 100 / fed < DEDUPE_MIN_REMOVED_PCT =>
            {
                // Too little duplication to pay for the layout change; fall through as
                // if `build` had declined the stream.
                let pct = 100 - (built.unique.len() as u64) * 100 / fed;
                declined.push((
                    "chunk dedupe",
                    format!(
                        "only {pct} % of the stream is duplicated, below the \
                         {DEDUPE_MIN_REMOVED_PCT} % the layout change has to buy back"
                    ),
                ));
            }
            Some(built) => {
                // Blocks now hold the unique stream; the entry offsets above still
                // index the logical one, which is what the map restores.
                let mut remaining = built.unique.len();
                block_raw.clear();
                while remaining > 0 {
                    let take = remaining.min(block_size);
                    block_raw.push(take as u32);
                    remaining -= take;
                }
                if block_raw.is_empty() {
                    block_raw.push(0);
                }
                cdc_map = Some(built.map_body());
                cdc_unique = Some(built.unique);
            }
            // `build` declines a stream with nothing to dedupe, and only reports a
            // map when the map itself is smaller than what it saves.
            None => declined.push((
                "chunk dedupe",
                "the map would have cost more than the bytes it saves".to_string(),
            )),
        }
    }

    // ---- metadata ---------------------------------------------------------
    let mut w = BufWriter::with_capacity(1 << 20, sink);
    // A stream declares now what a file can patch later (see `create_stream`).
    let (head_minor, head_features) = if streaming {
        // A stream declares now what a file can patch later.
        let mut feats = features::BLOCK_DIGESTS
            | features::DEDUP_BY_INDEX
            | features::LEAN_BLOCKS
            | features::SPAN_CONTINUATION;
        // 1.3: the metadata uses the front-coded entry record below, so the minor
        // version has to say so even for a stream that cannot be patched later.
        let mut minor = format::VERSION_MINOR_COMPACT;
        if matches!(
            opts.profile,
            Profile::Max | Profile::Mid | Profile::MidFast | Profile::Ultra
        ) {
            feats |= features::HISTORY;
            minor = minor.max(format::VERSION_MINOR_HISTORY);
        }
        // `fast` takes the predecessor's raw bytes as history when the plan cut the corpus
        // into a version series (`keeps_history`, `:2305`), and that cut *is* `large_align`
        // - the same predicate the block flags come from (`:4654`), so it is decided before
        // this header. Without the bit, a streamed `fast` archive of a series writes
        // `BLOCK_FLAG_HISTORY` into a header that never promised the feature, and this
        // build's own reader refuses it (`reader.rs:1938`); a file archive is repaired
        // afterwards by `patch_header_features` (`:2631`), a stream cannot be.
        //
        // Conditional on purpose. Broadening the list above would put the bit in every
        // streamed `fast` header, and `fast` archives are byte-identical by contract.
        if matches!(opts.profile, Profile::Fast) && large_align {
            feats |= features::HISTORY;
            minor = minor.max(format::VERSION_MINOR_HISTORY);
        }
        // Codec 1's coded-model split (methods 13/14) can come out of the metadata region
        // and out of the cheap block lane, and a stream cannot patch the word afterwards,
        // so it promises the capability whenever the profile may choose one - the same
        // rule as `HISTORY` just above, and the reason a streamed archive may declare a
        // bit whose methods it did not end up using.
        //
        // `balanced` is not such a profile, and promising for it was the bug: a file
        // archive at that profile declares the bit only when a payload took 13/14, and none
        // ever can. `codec::encode_form` stores an incompressible block before the lane is
        // reached (`src/codec/mod.rs:1264`) and skips the lane for every other block
        // (`fast_lane = profile != Profile::Balanced`, `:1627`), so no `balanced` block is
        // codec 1 at all - the profile's only producer is the packed metadata region, which
        // is decided below, before this header, and covered by `meta_coded` for both sinks.
        // Promising the capability anyway made a streamed archive differ from the file's in
        // this word (offset 12) and in the header CRC that covers it, which is what
        // `streaming_writes_the_same_archive_a_file_would` reports (a regression test).
        // The one way the lane can reach `balanced` is the `CAT_XWIN` seam, which hands it
        // a history prefix; the block still has to look incompressible for the lane to be
        // offered, so this holds for every shipped configuration and `Profile::Balanced`
        // belongs back in this list only if that seam ships.
        if matches!(
            opts.profile,
            Profile::Fast | Profile::Mid | Profile::MidFast
        ) {
            feats |= features::FAST_SPLIT_CODED;
        }
        // The same promise for the two profiles that reach methods 13/14 through a
        // *candidate* rather than through their own lane: `max` and `ultra` both keep the
        // fast payload when it beats the model, and `split: true` is in every lane
        // configuration except `fastest`'s (`src/codec/mod.rs:1154`, `:1687`). A file
        // patches the bit when a payload actually took 13/14 (`:2670`); a stream that never
        // declares it hands a 1.7 reader a payload id it does not know, mid-decode, instead
        // of refusing at the header - the one direction of this bit that can make an
        // archive unreadable.
        //
        // The opposite direction stays open, as a decision rather than an omission:
        // `fast`/`mid`/`midfast` promise the bit whether or not a block takes 13/14, which
        // is conservative, free on a current reader, and cannot be closed anyway - a stream
        // would have to know the answer before the data pass runs.
        if matches!(opts.profile, Profile::Max | Profile::Ultra) {
            feats |= features::FAST_SPLIT_CODED;
        }
        if matches!(opts.profile, Profile::Ultra) {
            feats |= features::PQ;
            minor = minor.max(format::VERSION_MINOR_PQ);
            // A stream cannot patch its header, and `ultra` may put filter 9 on any block
            // whose payload pays for it, so the capability is declared before the first
            // block instead of being discovered by one.
            feats |= features::BCJ2;
            minor = minor.max(format::VERSION_MINOR_BCJ2);
            // Same argument one id further: `ultra` may put filter 10 on a block, so the
            // capability is declared before the first block.
            feats |= features::BCJ3;
            minor = minor.max(format::VERSION_MINOR_BCJ3);
            // And once more for 1.12: a block may declare the length its payload is
            // transformed to (`format::BLOCK_FLAG_TRANSFORM_LEN`), which an ultra archive is
            // the one that may set, and a stream has to promise the capability before the
            // first block. `ultra` is where both length-changing filters live (ids 11 and 12),
            // so the bit and the minor are promised here and a *file* is raised to them at the
            // bottom of this function only when a block actually carries one - which is why
            // this moves no file archive's bytes. The same "may carry it" contract as `BCJ2`,
            // `BCJ3`, `PQ` and `FAST_LZ4` above.
            feats |= features::DEFLATE;
            minor = minor.max(format::VERSION_MINOR_DEFLATE);
            // And the 1.13 arrival, on the same contract: `ultra` may put filter 12 on a
            // block whose wordiness sample says it is text, and a stream cannot patch its
            // header after the fact.
            feats |= features::TEXT;
            minor = minor.max(format::VERSION_MINOR_TEXT);
            // A stream cannot patch its header, so it declares the anchor flag up front.
            minor = minor.max(format::VERSION_MINOR_ANCHOR);
        }
        // Method 15 (§5.1.1.3) is `fastest`'s own payload: `codec::fastest_params` asks
        // for `lz4: true` (`src/codec/mod.rs:1155`), so every coded block of that lane is
        // method 15. `ultra` reaches it only through the `CAT_FAST_LZ4` seam on its fast
        // candidate, and a promise wider than the use is the safe direction, so that
        // profile keeps the bit. A file patches it in when a payload carried it (`:2639`);
        // a stream cannot, so it promises up front.
        //
        // This used to sit inside the `ultra` arm, whose own params never ask for method
        // 15 - the shape that left a streamed `fastest` archive carrying method 15 with no
        // `FAST_LZ4` bit, so a 1.8 reader meets an unknown method mid-decode instead of
        // refusing at the header.
        if matches!(opts.profile, Profile::Fastest | Profile::Ultra) {
            feats |= features::FAST_LZ4;
        }
        (minor.max(format::VERSION_MINOR_BCJ3), feats)
    } else {
        (
            format::VERSION_MINOR_BCJ3,
            features::BLOCK_DIGESTS
                | features::DEDUP_BY_INDEX
                | features::LEAN_BLOCKS
                | features::SPAN_CONTINUATION,
        )
    };
    // The region is built before the header so that packing it can raise the minor
    // version: a stream cannot seek back to patch a field it got wrong.
    let mut meta = Vec::new();
    // Front-coded against the predecessor: adjacent entries share a directory and
    // usually a timestamp. On a 1723-file corpus the old fixed-width mtime and mode
    // alone were 22 KB of a 2.77 MB archive.
    let mut prev_path = String::new();
    let mut prev_mtime = 0i64;
    // Where the last member with content ended: the compact record continues from here
    // rather than repeating a block id and an absolute offset (1.9, `the format definition` §4). The
    // chain is the members with a span of their own, in entry order - never a `dedup` copy,
    // whose fields name the entry it reuses, and never a directory or a symlink.
    let mut prev_span: Option<crate::archive::entry::PrevSpan> = None;
    for e in &entries {
        let mut body = Vec::new();
        e.encode_compact(&mut body, &prev_path, prev_mtime, true, prev_span);
        format::record_header(kinds::ENTRY_COMPACT, body.len(), &mut meta);
        meta.extend_from_slice(&body);
        prev_path.clear();
        prev_path.push_str(&e.path);
        prev_mtime = e.mtime;
        if e.kind == EntryKind::File && !e.dedup && e.size > 0 {
            prev_span = Some(crate::archive::entry::PrevSpan::new(
                e.first_block,
                e.first_offset + e.size,
            ));
        }
    }
    if let Some(map) = &cdc_map {
        format::record_header(kinds::CDC_MAP, map.len(), &mut meta);
        meta.extend_from_slice(map);
    }
    let mut end = Vec::new();
    write_varint(&mut end, entries.len() as u64);
    // The metadata has no per-record checksum, so one digest over the whole
    // region is what makes a flipped path or length fail at open instead of at
    // extraction. It covers every byte before this record.
    end.extend_from_slice(&crate::xxh64::xxh64(&meta).to_le_bytes());
    format::record_header(kinds::META_END, end.len(), &mut meta);
    meta.extend_from_slice(&end);
    // ---- metadata packing (1.4) -------------------------------------------
    // Entry records are text: paths, UTF-8 link targets, modes. On a 1723-file corpus
    // the region is 43,743 B of a 2,711,080 B archive (1.6 %), and the cheap token lane
    // takes roughly half of it. Packing is applied only when it pays, so an archive can
    // never grow because of this. Which lane packs it is [`encode_meta`]'s business, and
    // on a *tiny* archive that is the whole story: 362 bytes of entries go to 285
    // through the token lane and to 218 through the model, because the token lane's
    // entropy stage declines below 16 KiB (`rans::MIN_INPUT`) - 67 bytes of a 912-byte
    // archive for one candidate pass.
    // Keep the plain region if a redundant copy was asked for; it is written
    // *unpacked* on purpose, so a reader can recover the listing even when the
    // packed primary cannot be decoded.
    let plain_meta = if opts.meta_copy {
        Some(meta.clone())
    } else {
        None
    };
    let mut meta_coded = false;
    let (meta, meta_packed) = {
        let packed = encode_meta(&meta, opts.profile);
        // The metadata region goes through the same `Encoded`, so it has the same rule:
        // a stored payload is the region itself and was never copied.
        let packed_bytes = packed.stored_bytes(&meta);
        if packed.codec == codec::CODEC_FAST && crate::fast::carries_coded_model(packed_bytes) {
            // The packed region is decoded before any block, so the declaration has to
            // cover this payload too: an undeclared one would fail mid-metadata.
            meta_coded = true;
        }
        if packed_bytes.len() + 8 < meta.len() {
            let mut body = Vec::with_capacity(packed_bytes.len() + 8);
            body.push(packed.codec);
            write_varint(&mut body, meta.len() as u64);
            body.extend_from_slice(packed_bytes);
            let mut region = Vec::with_capacity(body.len() + 8);
            format::record_header(kinds::META_PACK, body.len(), &mut region);
            region.extend_from_slice(&body);
            (region, true)
        } else {
            (meta, false)
        }
    };
    let mut meta = meta;
    if let Some(plain) = plain_meta {
        format::record_header(kinds::META_COPY, plain.len(), &mut meta);
        meta.extend_from_slice(&plain);
    }
    let mut head_minor = if meta_packed {
        head_minor.max(format::VERSION_MINOR_META)
    } else {
        head_minor
    };
    let mut head_features = head_features;
    if meta_coded {
        head_features |= features::FAST_SPLIT_CODED;
    }
    if cdc_map.is_some() {
        head_features |= features::CDC;
        head_minor = head_minor.max(format::VERSION_MINOR_CDC);
    }
    if exotic_paths {
        head_features |= features::EXOTIC_PATHS;
        head_minor = head_minor.max(format::VERSION_MINOR_EXOTIC);
    }
    // The per-block digest table is what this writer always emits, and a dedup entry always
    // names its original by index, so both bits are always set: a 1.8 reader has to refuse
    // the archive at the header rather than read a digest table of the wrong shape and a
    // dedup entry's span out of the middle of a record.
    head_features |= features::BLOCK_DIGESTS
        | features::DEDUP_BY_INDEX
        | features::LEAN_BLOCKS
        | features::SPAN_CONTINUATION;
    head_minor = head_minor.max(format::VERSION_MINOR_BCJ3);
    let header = format::Header {
        major: format::VERSION_MAJOR,
        minor: head_minor,
        required_features: head_features,
        header_bytes: format::HEADER_BYTES as u32,
    };
    w.write_all(&header.encode()).map_err(io)?;
    let meta_off = format::HEADER_BYTES as u64;
    w.write_all(&meta).map_err(io)?;
    let meta_len = meta.len() as u64;
    let pos = meta_off + meta_len;

    phase.mark("plan");
    // ---- data -------------------------------------------------------------
    let threads = opts.threads.max(1);
    // Bytes of encoder state per input byte, measured by the engines: the LZ
    // finder's tables dominate (34 B/input byte at level >= 8), and CM adds
    // its counter table (~40 MiB) per block in flight.
    // Per block in flight, in bytes. The ratio lanes are dominated by a *fixed* cost -
    // the 2^26 counter table (128 MiB) plus two 4 MiB match tables - which does not
    // shrink with the block, so an estimate expressed per input byte over-charges
    // small blocks and leaves workers idle: at 8 MiB blocks the old 16 B/byte plus a
    // 64 MiB constant came to 192 MiB/block, which capped a 24-thread pool at 21
    // workers. Measured peak with the default budget puts 26 such blocks in 4 GiB, so
    // the fixed figure is 136 MiB plus the block's raw and filtered copies. That is
    // what makes `--profile mid -T 24` reach its full pool (silesia 64.9 s -> 47.6 s,
    // identical archive).
    let mut per_block = per_block_bytes(opts.profile, block_size);
    // The chunk-dedupe stage holds the whole unique stream in memory for the duration of
    // the block pass (`cdc_unique`, below). Charging it to both budgets is what keeps the
    // promise additive instead of overlapping: without it a window divides the *full*
    // budget while a quarter of it is already spoken for.
    let cdc_share = cdc_unique.as_ref().map_or(0, |u| u.len() as u64);
    // The encoder budget the *decision gates* read, unchanged from what `--memory` always
    // meant: it is passed to `cdc::Builder::with_cap` and subtracted from the CDC
    // admission test above, and either of those can change which stages run.
    let encoder_memory = opts.memory.saturating_sub(cdc_share);
    // The schedule's budget - `--pool-memory`, or a quarter of this machine's RAM clamped
    // to 4..16 GiB (`pool_budget`). Exactly three uses read it, below: `plan_pool`, the
    // window's block count, and the backpressure gate `seal_block` is handed. All three are
    // scheduling, so no archive byte can depend on it; `opts.memory` stays the gate.
    let pool_memory = pool_budget(opts.memory, opts.pool_memory).saturating_sub(cdc_share);
    // The ratio lanes offer more than one CM candidate per block, so the charge has to
    // price the candidate set or the pool admits several times the memory it names.
    // `plan_pool` picks the split that keeps the most candidate passes in flight inside
    // the budget and returns exactly what one block may then hold; `seal_block` charges
    // that figure and `flush_window` hands the corresponding allowance to the encoder.
    // Every candidate still runs, and they are compared by length, so no archive byte
    // depends on the plan - only how much of it is live at once.
    let plan = codec::plan_pool(opts.profile, block_size, threads, pool_memory);
    // `CAT_WIN` is the speed lanes' window multiplier's measurement seam, in the style of
    // `CAT_PIPE` and `CAT_EMIT`: an unset or unparseable value is the shipped
    // `WINDOW_BLOCKS_PER_WORKER`, and `2` reproduces the policy that preceded it.
    let win_mult = std::env::var("CAT_WIN")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(WINDOW_BLOCKS_PER_WORKER)
        .max(1);
    let (window, cm_tables) = match opts.profile {
        Profile::Ultra | Profile::Max | Profile::Mid | Profile::MidFast => {
            per_block = plan.per_block.max(1) as usize;
            (plan.window, plan.cm_tables)
        }
        _ => {
            // The speed lanes keep the *encoder* budget for their window: their charge is
            // the LZ finder's (`per_block_bytes`), which is a different quantity from the
            // ratio lanes' `plan.per_block`, and at 4 GiB this window already holds more
            // blocks than there are threads (30 at `balanced`'s 8 MiB, the earlier notes
            // section 2d), so a wider pool budget would buy nothing and only widen the
            // read-ahead. Left exactly as it shipped.
            let by_memory = (encoder_memory as usize / per_block.max(1)).max(1);
            (
                speed_window(threads, win_mult, by_memory, block_raw.len()),
                plan.cm_tables,
            )
        }
    };

    // One pool for the whole pack: the producer fills blocks from it and the emit loop
    // returns them (see `BlockPool`).
    let block_pool: BlockPool = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let progress_total_bytes: u64 = block_raw.iter().map(|&b| u64::from(b)).sum();
    let tracker = if opts.progress.is_set() {
        Some(WriterProgress::new(
            opts.progress.clone(),
            progress_total_bytes,
            block_raw.len(),
        ))
    } else {
        None
    };
    let mut dw = DataWriter {
        out: Emit::Here(w),
        pos,
        series_plan: large_align,
        history_tail: Vec::new(),
        anchor_tail: None,
        block_pool: block_pool.clone(),
        used_history: false,
        used_pq: false,
        used_anchor: false,
        used_coded_model: false,
        used_bcj2: false,
        used_bcj3: false,
        used_text: false,
        used_replay: false,
        used_fast_lz4: false,
        declared_features: head_features,
        declared_minor: head_minor,
        rec_group: opts.recovery,
        parity: Vec::new(),
        group_bytes: 0,
        group_first: 0,
        group_count: 0,
        group_index: 0,
        blocks: Vec::with_capacity(block_raw.len()),
        raw_digests: Vec::with_capacity(block_raw.len()),
        per_codec: [0; 5],
        tracker: tracker.clone(),
    };
    if let Some(tracker) = &tracker {
        tracker.emit();
    }
    // For the `CAT_POOL_TRACE` diagnostic: how many blocks of the charge above fit in the
    // **pool's** budget. For the ratio lanes this is after `plan_pool` set the charge, so
    // the number the trace prints is the one the pool actually ran with; for a speed lane
    // its window came from `encoder_memory` instead, and `by_memory` here is the read-ahead
    // ceiling (`spare`, below). Both are scheduling figures.
    let by_memory = (pool_memory as usize / per_block.max(1)).max(1);
    let mut pending: Vec<(u32, Vec<u8>)> = Vec::with_capacity(window);
    // What the blocks already in `pending` will allocate, so the budget below bounds real
    // memory rather than an average: the PAQ lane's 512 MiB per prose block is charged to
    // the blocks that will use it and to nothing else.
    let mut pending_mem: u64 = 0;
    // ---- the pipeline -----------------------------------------------------
    // The three phases of the data pass are read, encode and write. They used to be
    // strictly serial - a window was read, then encoded, then written - which cost
    // nothing at `ultra`, where encode is 40-400x the other two, and cost the whole
    // profile at a speed lane, where a stored block is a memcpy in and a memcpy out.
    //
    // The read now runs on its own thread, one queue depth ahead of the pool: while the
    // pool encodes window N and this thread writes it, the feeder has already cut the
    // blocks of window N+1. The queue is bounded, so the read stops when it is one depth
    // ahead instead of racing the pool for memory, and `depth` is what the pool's own
    // budget has *spare* after the window it already admitted - on `ultra` the answer is
    // often zero blocks, which leaves the ratio lanes on the schedule they were measured
    // on.
    //
    // Two things are deliberately not overlapped. The write: a block's payload may *be* its
    // raw bytes, so a writer thread would need those buffers to outlive the encoder, and the
    // measured share is small (`CAT_SINK=null` prices it: the same pack with every write
    // turned into a no-op). And the encoder, because the pool is what the write waits for
    // anyway - the stage to hide behind a write is the read, which is the one with no
    // dependency on it.
    //
    // The reader needs a core, and that used to be the rule this followed: it ran when the
    // caller asked for fewer threads than the machine has, and not when the pool already
    // held every core - "a prefetch thread there is a `-T 24` run with 25 runnable threads".
    //
    // An earlier sweep re-measured the rule and it is the wrong question. What decides whether the
    // overlap pays is not how many cores were asked for but whether the stages are long
    // enough to hide behind each other, and that is a property of the plan. On the 412 MB
    // `media` corpus at `-T 24` the pack's data phase is **271.9 ms** of which `feed` (the
    // read, on this thread) is **102.6 ms**, `enc` is 157.5 and `emit` 94.5 - three stages
    // that add up (102.6 + 157.5 = 260.1) rather than overlap, while `CAT_POOL_TRACE` puts
    // the pool's worker-busy at **52.4 %**. The cores were never the constraint; the
    // schedule was. Overlapping the read alone is worth **-4.5 %** of the pack there,
    // `-6.4 %` on `silesia`, `-2.2 %` on `enwik8` (an earlier benchmark, 9 paired reps against
    // this box's 1.9-3.1 % control band, `-T 24`).
    //
    // So the rule is the plan's size: a helper thread runs when there is more than one
    // window of work, which is the smallest plan where a stage can run *ahead* of another
    // instead of merely beside it. Everything below that keeps the schedule it had - the
    // same cells the old rule covered - and the depth bound below still keeps a ratio lane
    // with no spare memory on the schedule it was measured on.
    //
    // The earlier neutral reading (an earlier benchmark: -1.8 % +- 2.0 and +3.1 % +- 6.7
    // at `-T 24`) was taken on corpora of 10-60 MB, where the three stages are a few
    // milliseconds each and the spawn costs as much as the overlap; an earlier benchmark
    // reproduces that on the same sizes (six corpora 10-53 MB, -3.9 % to +2.9 %) and finds
    // the effect on the 100-412 MB ones. Both readings are right; only one of them was
    // measured on a corpus big enough to see the schedule.
    //
    // `CAT_PIPE` is the seam: `0` runs the same code on the calling thread, `1` forces the
    // thread on at any width. An unset or unknown value is the shipped policy.
    let pipe = std::env::var("CAT_PIPE")
        .ok()
        .and_then(|v| v.parse::<u32>().ok());
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(threads);
    // More than one window of work: the read can run a window ahead, and (below) the write
    // can lag a window behind. `window` is already clamped to the plan's block count, so
    // `blocks > window` is exactly "the plan is not one window long".
    let overlap = block_raw.len() > window;
    let worth_a_thread = threads < cores || overlap;
    let pipe_on = match pipe {
        Some(0) => false,
        Some(1) => true,
        _ => worth_a_thread,
    };
    let spare = by_memory.saturating_sub(window);
    let stages = stage_trace();
    let depth = if pipe_on {
        window.min(threads.max(1)).min(spare)
    } else {
        0
    };

    // ---- the write's own thread -------------------------------------------
    // The data pass has three stages and, with `CAT_PIPE`, the read is already off this
    // thread. The write is the third. `encode_window` streams the emit - block `i` is
    // written the moment every block before it is done - which overlaps the write with the
    // pool's encode; this overlaps it with *both*, by handing the record to a thread that
    // runs behind them. On a speed lane the write is not a rounding error: `CAT_SINK=null`
    // prices it at 24.6 ms of a 45.8 ms data phase on the 62.9 MB stored corpus at `-T 1`.
    //
    // What is queued is the payload buffer itself, not a copy of it: a stored block hands
    // over a clone of the `Arc` its window holds (a refcount, not a megabyte), a coded block
    // the encoder's own `Vec`. Whoever drops last puts a block buffer back in the pool.
    //
    // Two things are excluded by construction rather than by tuning. `keeps_history` says
    // the raw block is the next window's dictionary, so for those profiles the buffer does
    // not leave the emit loop at all. A stream is excluded because it is not seekable: it
    // cannot be patched, so it stays on the calling thread where the header patch can reach
    // it. And the schedule: the third exclusion used to be "at or above the machine's core
    // count", on a measurement taken at 10-63 MB (`-T 24`: bigrand 1.000, media 1.052) where
    // the write is a few milliseconds. Re-measured on the corpora where the stage is long
    // enough to matter (an earlier benchmark, 9 paired reps, `-T 24`), the write behind the
    // encode is worth **-8.7 %** of the pack on `media`, **-6.7 %** on `silesia`, `-1.8 %`
    // on `enwik8` and `-2.4 %` on `bigrand`, against this box's 0.4-3.1 % control band, so the
    // line is drawn where the read's is: more than one window of work, not core count.
    //
    // `CAT_EMIT` is the seam: `0` keeps every write on the calling thread, `1` forces the
    // thread at any width. Unset or unknown is the shipped policy.
    let file_backed = matches!(dw.out.sink_mut(), Some(Sink::File(_)));
    let emit_depth = emit_queue_depth(
        std::env::var("CAT_EMIT")
            .ok()
            .and_then(|v| v.parse::<u32>().ok()),
        file_backed,
        worth_a_thread,
        block_raw.len(),
        opts.profile,
        dw.series_plan,
        window,
    );
    let data = |dw: &mut DataWriter<'_>,
                pending: &mut Vec<(u32, Vec<u8>)>,
                pending_mem: &mut u64|
     -> Result<()> {
        {
            let mut feed = BlockFeed::new(
                &scanned,
                &entries,
                &key_needed,
                &kept,
                cdc_unique.as_ref().map(|u| u.as_slice()),
                &block_raw,
                block_pool.clone(),
            );
            let seal = |block: Vec<u8>,
                        dw: &mut DataWriter<'_>,
                        pending: &mut Vec<(u32, Vec<u8>)>,
                        pending_mem: &mut u64|
             -> Result<()> {
                seal_block(
                    dw,
                    pending,
                    pending_mem,
                    block,
                    per_block,
                    pool_memory,
                    opts,
                    threads,
                    window,
                    cm_tables,
                )
            };
            if depth == 0 {
                loop {
                    let t = stages.then(Instant::now);
                    let next = feed.next_block();
                    if let Some(t) = t {
                        STAGE_FEED_NS.fetch_add(t.elapsed().as_nanos() as usize, Ordering::Relaxed);
                    }
                    match next? {
                        Some(block) => seal(block, dw, pending, pending_mem)?,
                        None => break,
                    }
                }
            } else {
                // One producer, one consumer, and both ends survive an error: the feeder
                // sends its failure before it stops, and a consumer that fails drops the
                // receiver, which is what makes `send` return and the thread exit.
                let (tx, rx) = std::sync::mpsc::sync_channel::<Result<Vec<u8>>>(depth);
                std::thread::scope(|s| -> Result<()> {
                    crate::archive::spawn_trace::note("feed");
                    s.spawn(move || loop {
                        match feed.next_block() {
                            Ok(Some(block)) => {
                                if tx.send(Ok(block)).is_err() {
                                    return;
                                }
                            }
                            Ok(None) => return,
                            Err(e) => {
                                let _ = tx.send(Err(e));
                                return;
                            }
                        }
                    });
                    loop {
                        let t = stages.then(Instant::now);
                        let msg = rx.recv();
                        if let Some(t) = t {
                            STAGE_FEED_NS
                                .fetch_add(t.elapsed().as_nanos() as usize, Ordering::Relaxed);
                        }
                        let Ok(msg) = msg else { break };
                        seal(msg?, dw, pending, pending_mem)?;
                    }
                    Ok(())
                })?;
            }
        }
        dw.flush_window(pending, opts, threads, cm_tables)
    };
    std::thread::scope(|s| -> Result<()> {
        let mut joiner = None;
        if let Some(emit_depth) = emit_depth {
            // Take the writer off this thread: flush what the metadata region left in it,
            // then hand the file to the queue. Until the buffer comes back `out` refuses
            // every write rather than letting one slip past the thread's back.
            let here = std::mem::replace(&mut dw.out, Emit::Finished);
            match here {
                Emit::Here(w) => {
                    let sink = w.into_inner().map_err(|e| {
                        Error::io(format!("flush before the writer thread: {e}"), e.error())
                    })?;
                    match sink {
                        Sink::File(f) => {
                            let (tx, rx) = std::sync::mpsc::sync_channel::<Job>(emit_depth);
                            dw.out = Emit::Queued(Some(tx));
                            let pool = dw.block_pool.clone();
                            let w = BufWriter::with_capacity(1 << 20, FileSink(f));
                            crate::archive::spawn_trace::note("emit");
                            joiner = Some(s.spawn(move || writer_thread(w, rx, pool)));
                        }
                        // Unreachable through the policy above; refuse rather than quietly
                        // change how the archive is written.
                        Sink::Stream(_) => {
                            return Err(Error::io(
                                "the writer thread needs a seekable sink".to_string(),
                                &std::io::Error::other("stream sink"),
                            ))
                        }
                    }
                }
                _ => {
                    return Err(Error::io(
                        "the writer was already handed to a thread".to_string(),
                        &std::io::Error::other("writer busy"),
                    ))
                }
            }
        }
        // A panic in the pass must not leave this scope joining a thread that is still
        // waiting on a sender the frame owns: the queue is closed first and the panic is
        // then resumed unchanged, so a bug still reports itself instead of hanging.
        let body = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            data(&mut dw, &mut pending, &mut pending_mem)
        }));
        let panicked = body.is_err();
        // Whatever the pass decided, the thread is told to finish and its buffer comes back
        // before anything else touches the file. The pass's own error is returned only if
        // the writer has none: a full disk has to surface as the write failure it is, not as
        // the queue that noticed it.
        dw.out.finish();
        if let Some(h) = joiner {
            match h.join() {
                Ok(Ok(w)) => {
                    let f = w.into_inner().map_err(|e| {
                        Error::io(format!("flush from the writer thread: {e}"), e.error())
                    })?;
                    dw.out = Emit::Here(BufWriter::with_capacity(1 << 20, Sink::File(f.0)));
                }
                // The write failed and the pass is about to report it. If the pass itself
                // panicked, that panic is the one to raise.
                Ok(Err(e)) if !panicked => return Err(e),
                Ok(Err(_)) | Err(_) if !panicked => {
                    return Err(Error::io(
                        "the writer thread stopped without reporting why".to_string(),
                        &std::io::Error::other("writer thread stopped"),
                    ))
                }
                _ => {}
            }
        }
        match body {
            Ok(r) => r,
            Err(p) => std::panic::resume_unwind(p),
        }
    })?;
    phase.mark("data");
    if emit_trace_on() {
        let jobs = EMIT_JOBS.swap(0, Ordering::Relaxed);
        let busy = EMIT_BUSY_NS.swap(0, Ordering::Relaxed) as f64 / 1e6;
        let wait = EMIT_WAIT_NS.swap(0, Ordering::Relaxed) as f64 / 1e6;
        eprintln!(
            "emit: jobs={jobs} writer_busy={busy:.1}ms producer_blocked={wait:.1}ms              threads={threads} window={window} depth={emit_depth:?}"
        );
    }
    if std::env::var_os("CAT_POOL_TRACE").is_some() {
        eprintln!(
            "pool: profile={} threads={} block={}KiB per_block={}MiB by_memory={} window={} \
             depth={} windows={} blocks_per_window<={} workers<={} max_inflight={} \
             blocks={} util={:.1}%",
            opts.profile.name(),
            threads,
            block_size / 1024,
            per_block / (1 << 20),
            by_memory,
            window,
            depth,
            POOL_WINDOWS.load(Ordering::Relaxed),
            POOL_WINDOW.load(Ordering::Relaxed),
            POOL_WORKERS.load(Ordering::Relaxed),
            POOL_MAX_INFLIGHT.load(Ordering::Relaxed),
            POOL_BLOCKS.load(Ordering::Relaxed),
            // Busy worker-time over available worker-time: the fraction of the pool a
            // window actually used, which is the number a block size has to be judged by.
            // Since the emit is streamed, the window's wall clock now includes the write
            // this thread does while the pool encodes, so this reads *lower* for the same
            // amount of encoding than it did before that change - compare it across
            // geometries within one build, not across builds.
            100.0 * POOL_BUSY_NS.load(Ordering::Relaxed) as f64
                / (POOL_AVAIL_NS.load(Ordering::Relaxed).max(1) as f64),
        );
    }
    dw.patch_header_features()?;
    if std::env::var_os("CAT_STAGE_TRACE").is_some() {
        let ms = |a: &AtomicUsize| a.load(Ordering::Relaxed) as f64 / 1e6;
        eprintln!(
            "stages: profile={} threads={} feed={:.1}ms enc={:.1}ms emit={:.1}ms spawn={:.1}ms \
             cmp={:.1}ms dig={:.1}ms",
            opts.profile.name(),
            threads,
            ms(&STAGE_FEED_NS),
            ms(&STAGE_ENC_NS),
            ms(&STAGE_EMIT_NS),
            ms(&STAGE_SPAWN_NS),
            ms(&STAGE_COMPUTE_NS),
            ms(&STAGE_DIGEST_NS),
        );
    }
    if crate::archive::spawn_trace::on() {
        eprintln!(
            "spawns: pack profile={} threads={} window={} blocks={} depth={} emit_depth={:?} total={}",
            opts.profile.name(),
            threads,
            window,
            block_raw.len(),
            depth,
            emit_depth,
            crate::archive::spawn_trace::total(),
        );
    }
    // No "plan and data pass disagree" check here any more: it was the half-filled buffer's
    // report, and the buffer is gone. `BlockFeed::next_block` returns `None` only when the
    // plan is exhausted and reports the same error, under the same message, the moment a
    // member list cannot fill the block it is on - so an archive can still never be sealed
    // with a short block, and it is refused earlier rather than later.

    // ---- index ------------------------------------------------------------
    dw.write_parity()?;
    let per_codec = dw.per_codec;
    let blocks_written = dw.blocks;
    let block_digests = dw.raw_digests;
    let mut w = dw.out.into_writer().ok_or_else(|| {
        Error::io(
            "the writer was not handed back before the index".to_string(),
            &std::io::Error::other("writer busy"),
        )
    })?;
    let index = Index {
        blocks: blocks_written,
        digests: block_digests,
        layout: crate::archive::index::DigestLayout::PerBlock,
    };
    let index_body = index.encode();
    let index_off = dw.pos;
    let mut rec = Vec::new();
    format::record_header(kinds::INDEX, index_body.len(), &mut rec);
    rec.extend_from_slice(&index_body);
    w.write_all(&rec).map_err(io)?;
    let pos = index_off + rec.len() as u64;
    let index_len = rec.len() as u64;

    // ---- footer -----------------------------------------------------------
    let footer = format::Footer {
        flags: 0,
        index_off,
        index_len,
        meta_off,
        meta_len,
        entry_count: entries.len() as u64,
        block_count: block_raw.len() as u64,
        total_len: pos + format::FOOTER_BYTES as u64,
    };
    w.write_all(&footer.encode()).map_err(io)?;
    w.flush().map_err(io)?;
    drop(w);
    phase.mark("index");
    phase.report();
    // The writer knows exactly how many bytes it wrote, so a failure to *stat* the
    // result must not turn a finished archive into an error. `create` re-reads the
    // length from the final path once the archive is in place.
    let archive_bytes = match archive {
        Some(p) => fs::metadata(p)
            .map(|m| m.len())
            .unwrap_or(pos + format::FOOTER_BYTES as u64),
        None => pos + format::FOOTER_BYTES as u64,
    };

    Ok(Summary {
        entries: entries.len(),
        files: entries.iter().filter(|e| e.kind == EntryKind::File).count(),
        dirs: entries.iter().filter(|e| e.kind == EntryKind::Dir).count(),
        symlinks: entries
            .iter()
            .filter(|e| e.kind == EntryKind::Symlink)
            .count(),
        blocks: block_raw.len(),
        input_bytes: scanned.iter().map(|s| s.size).sum(),
        archive_bytes,
        dedup_saved_bytes: dedup_saved,
        pack_seconds: t0.elapsed().as_secs_f64(),
        per_codec,
        block_size,
        declined,
    })
}

fn io(e: std::io::Error) -> Error {
    Error::io(format!("write: {e}"), &e)
}

#[cfg(test)]
mod block_pool_tests {
    use super::{pool_give, pool_take, BlockPool, BLOCK_POOL_MAX, BLOCK_POOL_MAX_BLOCK};
    use std::sync::{Arc, Mutex};

    fn pool() -> BlockPool {
        Arc::new(Mutex::new(Vec::new()))
    }

    fn held(p: &BlockPool) -> usize {
        p.lock().unwrap().len()
    }

    /// The one property the archive's bytes depend on: a recycled buffer arrives **empty**,
    /// so the block that fills it is exactly the bytes the plan asked for. A buffer handed
    /// back with its old contents and a stale length would put another block's bytes in this
    /// one, and the only place that would show is a digest mismatch on extraction.
    #[test]
    fn a_recycled_buffer_arrives_empty() {
        let p = pool();
        let mut v = Vec::with_capacity(4096);
        v.extend_from_slice(&[0xAB; 4096]);
        pool_give(&p, v);
        assert_eq!(held(&p), 1);

        let got = pool_take(&p, 1024);
        assert_eq!(got.len(), 0, "a recycled buffer must be empty");
        assert!(got.capacity() >= 1024, "capacity must survive the recycle");
        // What a caller writes into it is all it holds.
        let mut got = got;
        got.extend_from_slice(&[0x11; 1024]);
        assert_eq!(got.len(), 1024);
        assert!(got.iter().all(|&b| b == 0x11));
        assert_eq!(held(&p), 0, "the buffer left the pool");
    }

    /// A block bigger than every pooled buffer gets its own, of at least the size asked for:
    /// the pool may not hand back something too small and rely on a later `reserve`.
    #[test]
    fn a_larger_block_does_not_take_a_smaller_buffer() {
        let p = pool();
        pool_give(&p, Vec::with_capacity(1024));
        let got = pool_take(&p, 64 << 10);
        assert!(
            got.capacity() >= 64 << 10,
            "capacity {} is short",
            got.capacity()
        );
    }

    /// The pool is bounded both in count and in per-buffer size, so a pack cannot pin the
    /// memory of its geometry in dead buffers: `ultra`'s 64 MiB blocks are never recycled,
    /// and the count is what blocks in flight can actually use.
    #[test]
    fn the_pool_is_bounded_in_count_and_in_size() {
        let p = pool();
        for _ in 0..BLOCK_POOL_MAX * 3 {
            pool_give(&p, Vec::with_capacity(4096));
        }
        assert_eq!(held(&p), BLOCK_POOL_MAX, "the count is capped");

        let oversized = Vec::with_capacity(BLOCK_POOL_MAX_BLOCK + 1);
        assert!(oversized.capacity() > BLOCK_POOL_MAX_BLOCK);
        let before = held(&p);
        pool_give(&p, oversized);
        assert_eq!(held(&p), before, "a block above the size cap is not kept");

        pool_give(&p, Vec::new());
        assert_eq!(held(&p), before, "an empty buffer is not kept");
    }
}

#[cfg(test)]
mod pool_tests {
    use super::per_block_bytes;
    use crate::codec::Profile;

    /// The pool budget is its own knob and cannot be unbounded.
    ///
    /// `--pool-memory` wins outright; without it a quarter of this machine's RAM, clamped
    /// to 4..16 GiB; and on a target that cannot report memory it is the caller's `--memory`
    /// figure - the previous behaviour, which is what keeps the fallback exact rather than a
    /// guess. The clamp matters in both directions: below 4 GiB a ratio lane's window would
    /// be narrower than the 4 blocks `max` already ran, and above 16 GiB every profile is
    /// thread-bound so the extra budget buys nothing
    /// (the earlier notes section 2).
    #[test]
    fn the_pool_budget_is_separate_and_bounded() {
        assert_eq!(super::pool_budget(1 << 30, Some(3 << 30)), 3 << 30);
        assert_eq!(
            super::pool_budget(1 << 30, Some(0)),
            1,
            "an explicit zero still leaves one byte, never a zero window"
        );
        let adaptive = super::pool_budget(1 << 30, None);
        match super::physical_memory() {
            Some(total) => assert_eq!(adaptive, (total / 4).clamp(4 << 30, 16 << 30)),
            None => assert_eq!(
                adaptive,
                1 << 30,
                "no figure from the machine: use --memory"
            ),
        }
        assert!(
            (4 << 30..=16 << 30).contains(&super::pool_budget(1 << 30, None))
                || super::physical_memory().is_none()
        );
    }

    /// The pool is `--memory / per_block` blocks in flight, so a charge that is too high
    /// runs fewer blocks than the machine has cores. At the 4 GiB default `balanced` must
    /// admit one block per worker at every geometry the profile itself can produce (2 MiB
    /// floor, 8 MiB profile).
    #[test]
    fn balanced_admits_a_block_per_worker() {
        let budget = 4usize << 30;
        for block in [2 << 20, 4 << 20, 6 << 20, 8 << 20] {
            let slots = budget / per_block_bytes(Profile::Balanced, block);
            assert!(
                slots >= 24,
                "a {block} B block leaves `balanced` {slots} slots in 4 GiB, fewer than 24 workers"
            );
        }
    }

    /// ... and a version series is the one shape that takes a 32 MiB block (`balanced` is
    /// otherwise capped at 8 MiB). The old 36 B/input byte put that at 3 slots; 8 is the
    /// floor that keeps a series pack from running two blocks at a time on a 24-core box.
    #[test]
    fn balanced_series_block_still_fills_part_of_the_pool() {
        let slots = (4usize << 30) / per_block_bytes(Profile::Balanced, 32 << 20);
        assert!(slots >= 8, "a 32 MiB block leaves {slots} slots, want >= 8");
    }

    /// The other direction: the charge has to *cover* what the block allocates or the
    /// budget is a fiction. The finder is `prev` + `prev_long` at one u32 per input byte
    /// each plus `head`/`head_long` capped at 2^22 and 2^21 entries (`src/lz/finder.rs:65-80`)
    /// - 8 B/input byte and 24.25 MiB fixed - and the block, its filtered copy and the two
    /// candidate payloads add up to 4 B more.
    #[test]
    fn balanced_charge_covers_the_finder_and_the_copies() {
        for block in [2 << 20, 8 << 20, 32 << 20] {
            let allocated = (24 << 20) + block * 8 + block * 4;
            let charged = per_block_bytes(Profile::Balanced, block);
            assert!(
                charged >= allocated,
                "a {block} B block is charged {charged} B for at least {allocated} B of allocation"
            );
        }
    }
}

#[cfg(test)]
mod emit_tests {
    use super::{emit_queue_depth, keeps_history, writer_thread, BlockPool, Job, Payload};
    use crate::codec::Profile;
    use std::fs;
    use std::io::BufWriter;
    use std::sync::mpsc::sync_channel;
    use std::sync::{Arc, Mutex};

    fn scratch(tag: &str) -> std::path::PathBuf {
        let base = std::env::current_dir()
            .unwrap_or_else(|_| std::path::PathBuf::from("."))
            .join(".tmp/tests");
        let _ = fs::create_dir_all(&base);
        base.join(format!("cat-{tag}-{}.bin", std::process::id()))
    }

    /// The one property the writer thread has: the bytes land in the order the emit loop
    /// queued them, and a block buffer goes back to the pool when the thread is its last
    /// owner.
    ///
    /// Both payload sizes are here on purpose: 4 KiB goes through the `BufWriter`, 300 KiB
    /// past `DIRECT_MIN` and straight at the file, which are two different code paths in
    /// `write_block_record`.
    #[test]
    fn the_thread_writes_in_order_and_gives_the_buffer_back() {
        let path = scratch("emit-order");
        let f = fs::File::create(&path).unwrap();
        // Deep enough for every job below: the thread is started after the sends, so a
        // queue that filled would block the sender and hang the test rather than test it.
        let (tx, rx) = sync_channel(4);
        let pool: BlockPool = Arc::new(Mutex::new(Vec::new()));
        let big = vec![b'B'; 300 << 10];
        tx.send(Job::Block {
            rec: b"HDR-A".to_vec(),
            payload: Payload::Coded(vec![b'A'; 4096]),
        })
        .unwrap();
        tx.send(Job::Bytes(b"PARITY".to_vec())).unwrap();
        // This one is a block buffer the window has already let go of, which is the case
        // the pool gets it back in.
        tx.send(Job::Block {
            rec: b"HDR-B".to_vec(),
            payload: Payload::Shared(Arc::new(big.clone())),
        })
        .unwrap();
        drop(tx);
        let w = writer_thread(BufWriter::new(f), rx, pool.clone()).expect("writer thread");
        drop(w);

        let mut want = Vec::new();
        want.extend_from_slice(b"HDR-A");
        want.extend_from_slice(&[b'A'; 4096]);
        want.extend_from_slice(b"PARITY");
        want.extend_from_slice(b"HDR-B");
        want.extend_from_slice(&big);
        let got = fs::read(&path).unwrap();
        let _ = fs::remove_file(&path);
        assert_eq!(
            got.len(),
            want.len(),
            "the thread wrote a different number of bytes"
        );
        assert!(
            got == want,
            "the thread wrote the jobs out of order or short"
        );

        let held = pool.lock().unwrap();
        assert_eq!(
            held.len(),
            1,
            "the recycled payload has to come back to the pool"
        );
        // It comes back with its bytes still in it and its capacity intact; the clear is
        // `pool_take`'s job, and that is the next assertion.
        assert!(
            held[0].capacity() >= 300 << 10,
            "the capacity has to survive"
        );
        drop(held);
        let got = super::pool_take(&pool, 1024);
        assert_eq!(got.len(), 0, "a buffer taken from the pool arrives empty");
        assert!(
            got.capacity() >= 300 << 10,
            "and keeps the capacity it was given back with"
        );
    }

    /// A buffer the window still holds is *not* the writer thread's to recycle: it writes
    /// the bytes and leaves the buffer alone, and the pool stays empty. This is the normal
    /// case for a window that is still encoding while the emit runs.
    #[test]
    fn a_shared_buffer_is_only_recycled_by_its_last_owner() {
        let path = scratch("emit-shared");
        let f = fs::File::create(&path).unwrap();
        let (tx, rx) = sync_channel(4);
        let pool: BlockPool = Arc::new(Mutex::new(Vec::new()));
        let shared = Arc::new(vec![b'C'; 8192]);
        tx.send(Job::Block {
            rec: b"HDR".to_vec(),
            payload: Payload::Shared(Arc::clone(&shared)),
        })
        .unwrap();
        drop(tx);
        writer_thread(BufWriter::new(f), rx, pool.clone()).expect("writer thread");
        assert_eq!(
            fs::read(&path).unwrap().len(),
            3 + 8192,
            "the bytes still went out"
        );
        assert_eq!(
            pool.lock().unwrap().len(),
            0,
            "the window still holds the buffer, so the thread must not recycle it"
        );
        drop(shared);
        let _ = fs::remove_file(&path);
    }

    /// A profile that keeps the raw block across windows cannot hand that buffer to a
    /// thread, so the policy has to refuse it by name rather than by luck.
    #[test]
    fn a_profile_that_keeps_history_is_never_queued() {
        assert!(keeps_history(Profile::Max, false));
        assert!(keeps_history(Profile::Mid, false));
        assert!(
            keeps_history(Profile::Fast, true),
            "a series plan makes `fast` keep it"
        );
        assert!(!keeps_history(Profile::Fast, false));
        for p in [Profile::Fastest, Profile::Balanced, Profile::Ultra] {
            assert!(!keeps_history(p, false), "{p:?} must not hold a block back");
        }
        for p in [Profile::Max, Profile::Mid] {
            assert_eq!(
                emit_queue_depth(None, true, true, 8, p, false, 4),
                None,
                "{p:?} keeps history, so its writes stay on the calling thread"
            );
        }
        assert_eq!(
            emit_queue_depth(None, true, true, 8, Profile::Fast, true, 4),
            None,
            "a series plan makes `fast` keep history too"
        );
    }

    #[test]
    fn the_policy_needs_a_file_and_work_to_run_behind() {
        let (p, w) = (Profile::Fastest, 4);
        assert_eq!(
            emit_queue_depth(None, false, true, 8, p, false, w),
            None,
            "stream sink"
        );
        // The third rule is the caller's "is there work to hide a write behind", and the
        // caller now answers it from the plan (more than one window) rather than from core
        // count - see `write_archive`. `false` still has to mean no thread.
        assert_eq!(
            emit_queue_depth(None, true, false, 8, p, false, w),
            None,
            "nothing to overlap"
        );
        assert_eq!(
            emit_queue_depth(None, true, true, 1, p, false, w),
            None,
            "one block"
        );
        assert_eq!(
            emit_queue_depth(Some(0), true, true, 8, p, false, w),
            None,
            "seam off"
        );
        assert_eq!(emit_queue_depth(None, true, true, 8, p, false, w), Some(w));
        // The seam can force it on for a measurement, and still not onto a stream.
        assert_eq!(
            emit_queue_depth(Some(1), true, false, 8, p, false, w),
            Some(w)
        );
        assert_eq!(emit_queue_depth(Some(1), false, true, 8, p, false, w), None);
    }
}

/// The window is one number with two jobs: keep the pool fed, and stay inside the memory
/// budget the plan charged. It is a pure function, so the pins below are exact rather than
/// statistical - the *speed* of a schedule is a measurement (see an earlier benchmark), but its
/// shape is not.
#[cfg(test)]
mod window_tests {
    use super::{speed_window, WINDOW_BLOCKS_PER_WORKER};

    /// The policy this replaced, so the two can be compared in one expression.
    fn shipped_window(threads: usize, by_memory: usize) -> usize {
        threads.saturating_mul(2).min(by_memory).max(1)
    }

    /// The whole point of the change only appears on an archive with more blocks than a
    /// narrow window holds: an archive that fits in the old window comes out on the same
    /// schedule it always did, which is what keeps every small corpus untouched.
    #[test]
    fn a_small_archive_keeps_the_window_it_had() {
        for threads in [1usize, 2, 4, 8, 24] {
            for blocks in [1usize, 2, 3, 5, 8, 12, 16] {
                let old = shipped_window(threads, 1024).min(blocks);
                let new = speed_window(threads, WINDOW_BLOCKS_PER_WORKER, 1024, blocks);
                if old >= blocks {
                    assert_eq!(new, blocks, "a {blocks}-block archive must stay one window");
                }
            }
        }
        // canterbury at `-T 8` at `fastest` is 3 blocks of 1 MiB: one window either way.
        assert_eq!(speed_window(8, 8, 1024, 3), speed_window(8, 2, 1024, 3));
    }

    /// On the corpus this round measured - one 200 MiB member, 200 blocks - the window is
    /// 16 blocks before and 64 after at `-T 8`, which is 13 scopes against 4.
    #[test]
    fn a_large_archive_is_fewer_windows() {
        let (threads, blocks) = (8usize, 200usize);
        let before = speed_window(threads, 2, 1024, blocks);
        let after = speed_window(threads, WINDOW_BLOCKS_PER_WORKER, 1024, blocks);
        assert_eq!(before, 16);
        assert_eq!(after, 64);
        assert_eq!(blocks.div_ceil(before), 13, "scopes before");
        assert_eq!(blocks.div_ceil(after), 4, "scopes after");
    }

    /// Three bounds, and never zero. The memory bound is `plan_pool`'s charge
    /// (`window x per_block <= pool_memory`), which is why a user who sets `--memory 64M`
    /// gets a narrow window rather than a promise the plan cannot keep.
    #[test]
    fn the_window_is_work_bounded_by_memory_then_by_the_archive() {
        assert_eq!(speed_window(24, 8, 10, 100_000), 10, "memory binds");
        assert_eq!(speed_window(24, 8, 100_000, 7), 7, "the archive binds");
        assert_eq!(speed_window(8, 8, 100_000, 100_000), 64, "-T x 8 binds");
        assert_eq!(
            speed_window(0, 8, 100_000, 100_000),
            1,
            "a zero thread count"
        );
        assert_eq!(
            speed_window(1, 8, 0, 0),
            1,
            "never zero, whatever it is handed"
        );
        assert_eq!(
            speed_window(8, 0, 1024, 200),
            8,
            "a multiplier of zero is one block"
        );
        // Monotone in the multiplier: a wider window is never narrower.
        for threads in [1usize, 3, 8, 24] {
            for blocks in [1usize, 17, 200, 4096] {
                let two = speed_window(threads, 2, 4096, blocks);
                let eight = speed_window(threads, 8, 4096, blocks);
                assert!(eight >= two, "{threads}/{blocks}: {eight} < {two}");
            }
        }
    }

    /// The memory promise, as a property: the raw block buffers alive at once are the
    /// window's plus the read-ahead's, and `by_memory` is the block count `plan_pool`
    /// charged the budget for. So `window + depth <= by_memory` is the whole of it - the
    /// formula the doc comment states, checked over the grid instead of argued.
    #[test]
    fn the_window_and_the_read_ahead_stay_inside_the_charged_block_count() {
        for threads in [1usize, 2, 4, 8, 12, 24, 64] {
            for by_memory in [1usize, 3, 16, 64, 1024] {
                for blocks in [1usize, 17, 200, 5000] {
                    let window = speed_window(threads, WINDOW_BLOCKS_PER_WORKER, by_memory, blocks);
                    let spare = by_memory.saturating_sub(window);
                    // The read-ahead's own rule, unchanged by this round
                    // (`write_archive`): `min(window, -T, spare)`.
                    let depth = window.min(threads.max(1)).min(spare);
                    assert!(
                        window + depth <= by_memory,
                        "{threads} threads, {by_memory} blocks charged, {blocks} blocks: \
                         window {window} + depth {depth} exceeds the charge"
                    );
                    assert!(window >= 1 && depth <= window);
                }
            }
        }
    }
}

#[cfg(test)]
mod prep_tests {
    use super::{prep_workers, PREP_MAX_WORKERS};

    /// The pre-pass width, and the seam that measures it, in one test on purpose: the seam is
    /// a process-wide variable and two tests in this file would race on it.
    ///
    /// `-T` is a floor for the pre-pass, not its width. The pass is syscall-bound (an `open`
    /// costs ~188 us on this host, a hash reads at 15 GB/s), so at `-T 1` it ran 87 ms
    /// against a 14 ms encoder on a 269-member tree. What this pins is the shape of the
    /// answer: never narrower than `-T` asked for, never wider than the smaller of the I/O
    /// cap and the machine's cores, never zero - and above the cap it follows `-T`, so a
    /// `-T 24` pack keeps the width it always had.
    #[test]
    fn the_prepass_width_is_a_floor_at_the_io_cap() {
        let old = std::env::var_os("CAT_PREP");
        std::env::remove_var("CAT_PREP");
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        let cap = PREP_MAX_WORKERS.min(cores).max(1);
        assert_eq!(prep_workers(1), cap, "one worker must still be a floor");
        assert_eq!(prep_workers(0), cap, "zero workers is still one worker");
        for t in 2..=cap {
            assert_eq!(
                prep_workers(t),
                cap,
                "-T {t} is below the cap and must not bind"
            );
        }
        assert_eq!(
            prep_workers(cap + 1),
            cap + 1,
            "above the cap the pass follows -T, so a wider pack is unchanged"
        );
        assert_eq!(prep_workers(64), 64, "-T 64 must keep its own width");

        // The seam: `0` is the old policy, `n` is exactly `n`. It is how both arms of the
        // measurement lived in one binary, so it may not quietly become the policy.
        std::env::set_var("CAT_PREP", "1");
        assert_eq!(prep_workers(1), 1);
        assert_eq!(prep_workers(8), 1, "CAT_PREP=1 pins one worker at any -T");
        std::env::set_var("CAT_PREP", "0");
        assert_eq!(prep_workers(1), 1, "the old policy at -T 1 is one worker");
        assert_eq!(prep_workers(8), 8, "the old policy at -T 8 is eight");
        std::env::set_var("CAT_PREP", "3");
        assert_eq!(prep_workers(8), 3);
        assert_eq!(prep_workers(1), 3);
        std::env::set_var("CAT_PREP", "not-a-number");
        assert_eq!(
            prep_workers(1),
            cap,
            "an unparseable seam is the shipped policy"
        );
        match old {
            Some(v) => std::env::set_var("CAT_PREP", v),
            None => std::env::remove_var("CAT_PREP"),
        }
    }
}

#[cfg(test)]
mod plan_tests {
    use super::thread_sized_block;
    use crate::codec::Profile;

    /// The floor in the plan used to be taken unconditionally, which put the block *below* the
    /// profile cap in the sliver `(cap x (target-1), cap x target)` - and added a block there,
    /// because `ceil(total / floor(total/target)) = target + 1`. enwik8 is in that sliver at
    /// `mid` on a 24-core machine, and the sliver cost +0.27 % of archive (writer.rs,
    /// `thread_sized_block`). This is the pin: the cap wins as soon as it yields `target`.
    #[test]
    fn mid_keeps_the_cap_when_the_cap_already_fills_the_pool() {
        // enwik8: one 100,000,000 B file. `mid` cap 8 MiB, 24 cores, 2 lanes -> target 12.
        let total = 100_000_000u64;
        let got = thread_sized_block(total, Profile::Mid, 24, 2 << 20);
        assert_eq!(
            got,
            8 << 20,
            "mid planned a {got} B block for enwik8; the 8 MiB cap already gives \
             ceil(100e6/8MiB) = 12 blocks, which is the target"
        );
        // ... and the planned count is the target, not one more with a 4-byte tail.
        assert_eq!(total.div_ceil(got as u64), 12, "block count at the cap");
    }

    /// The geometry must be a function of the *input* and the options, not of the box it
    /// runs on. `plan_threads()` used to read `available_parallelism()`, so a 16-core and a
    /// 24-core machine planned different blocks - and therefore wrote different archives -
    /// for every corpus in the `(cap x (target-1), cap x target)` band (`json` at `mid`:
    /// 3,027,850 B against 3,040,572 B, the earlier notes §4).
    ///
    /// Two pins, because either alone can pass by accident on a 24-core host: the width is
    /// the documented constant, and the width the plan uses is that constant rather than a
    /// probe.
    #[test]
    fn the_plan_width_is_a_constant_not_a_probe() {
        assert_eq!(
            super::PLAN_WIDTH,
            24,
            "the width every published row was measured at"
        );
        assert_eq!(
            super::plan_threads(),
            super::PLAN_WIDTH,
            "the plan followed the machine instead of the constant"
        );
        // ... and the geometry really reads it: 64 MiB at `mid` is below the cap's 8-block
        // reach for 12 lanes, so the plan shaves, and the number it shaves to is the one
        // LANES=12 implies. On a 16-core box the old probe would have kept the 8 MiB cap.
        let got = thread_sized_block(64 << 20, Profile::Mid, super::plan_threads(), 2 << 20);
        assert_eq!(
            got,
            (64u64 << 20) as usize / 12,
            "64 MiB at mid must plan 64 MiB / (24 lanes / 2) blocks"
        );
        assert_eq!(
            got,
            thread_sized_block(64 << 20, Profile::Mid, 24, 2 << 20),
            "the plan and the constant disagree"
        );
    }

    /// The same rule as a property, over every profile that has a cap and every width from a
    /// small machine to a large one: a block may only fall below `Profile::block_size()` where
    /// the cap genuinely cannot fill the pool (`ceil(total/cap) < width/lanes`), and never
    /// below the profile floor.
    #[test]
    fn the_plan_never_shaves_a_cap_that_already_fills_the_pool() {
        let floors = [
            (Profile::Fast, 1 << 20),
            (Profile::Balanced, 2 << 20),
            (Profile::Mid, 2 << 20),
            (Profile::Max, 8 << 20),
        ];
        for (profile, floor) in floors {
            let cap = profile.block_size();
            let lanes = if matches!(profile, Profile::Mid | Profile::Max) {
                2
            } else {
                1
            };
            for width in [2usize, 4, 8, 12, 16, 24, 32, 64] {
                let target = (width as u64 / lanes).max(1);
                // Sweep the two block-count boundaries and the middle of the range, in bytes.
                for k in [target, target + 1, target + 3] {
                    for total in [
                        (cap as u64) * k - 1,
                        (cap as u64) * k,
                        (cap as u64) * k + (cap as u64) / 2,
                    ] {
                        if total < 8 << 20 {
                            continue;
                        }
                        let got = thread_sized_block(total, profile, width, floor);
                        assert!(
                            got >= floor,
                            "{profile:?} width {width}: {got} B is below the {floor} B floor"
                        );
                        assert!(
                            got <= cap,
                            "{profile:?} width {width}: {got} B is above the {cap} B cap"
                        );
                        let blocks = total.div_ceil(got as u64);
                        assert!(
                            blocks >= target,
                            "{profile:?} width {width}: {blocks} blocks for {total} B, want {target}"
                        );
                        if total.div_ceil(cap as u64) >= target {
                            assert_eq!(
                                got, cap,
                                "{profile:?} width {width}: shaved {total} B to {got} B \
                                 while the cap gives the pool its {target} blocks"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod dup_probe_tests {
    use super::{similar_slices, DupProbe};

    #[test]
    fn a_copied_file_shows_up_and_self_repeats_do_not() {
        let mut probe = DupProbe::new();
        let a = b"abcdefghijklmnopqrstuvwx".repeat(200_000);
        probe.next_file();
        probe.feed(&a);
        assert_eq!(
            probe.cross_share_pm(),
            0,
            "a file repeating itself is not a copied file"
        );
        probe.next_file();
        probe.feed(&a);
        // Half of the input is the copy, so a fully duplicated input reads about
        // 500 per mille; the first copy of anything is always new data.
        assert!(
            probe.cross_share_pm() > 400,
            "a copied file must show up as cross-file repeats, got {}",
            probe.cross_share_pm()
        );
    }

    #[test]
    fn nearby_copies_are_not_counted_as_far() {
        let mut probe = DupProbe::new();
        let block = b"0123456789abcdefghijklmn".repeat(1000);
        probe.next_file();
        probe.feed(&block);
        probe.next_file();
        probe.feed(&block);
        assert_eq!(probe.cross_share_pm(), 0);
    }
    /// The series guard's statistic: an *edited, shifted* copy has to score as a copy,
    /// The series guard's statistic: an edited copy has to score as a copy, and two
    /// unrelated files of the same size as nothing.
    #[test]
    fn similarity_guard_sees_edited_copies_and_rejects_strangers() {
        let mut a = String::new();
        for i in 0..40_000u64 {
            a.push_str(&format!(
                "GET /api/v{} rid={:08x} lat={}ms",
                i,
                i.wrapping_mul(2_654_435_761),
                i % 997
            ));
            a.push('\n');
        }
        // The shape `versioned` has: every 40th line edited, and the edit is the same
        // length, so the bytes after it stay on the sampling grid.
        let mut b = String::new();
        for (i, line) in a.lines().enumerate() {
            if i % 40 == 0 {
                b.push_str(&line.replace("GET ", "PUT "));
            } else {
                b.push_str(line);
            }
            b.push('\n');
        }
        let mut c = String::new();
        for i in 0..40_000u64 {
            c.push_str(&format!("{:064x}", i.wrapping_mul(0x9e37_79b9_7f4a_7c15)));
            c.push('\n');
        }
        assert_eq!(a.len(), b.len(), "the edit must not shift the file");
        let edited = similar_slices(a.as_bytes(), b.as_bytes());
        let stranger = similar_slices(a.as_bytes(), c.as_bytes());
        assert!(
            edited >= 200,
            "an edited copy must score as one, got {edited} pm"
        );
        assert!(
            stranger < 200,
            "unrelated files must not, got {stranger} pm"
        );
    }
}

/// The header is written before the blocks, so the bits a block can only discover later
/// (`HISTORY`, `PQ`, the anchor's minor) are patched in afterwards. That patch used to
/// rebuild the feature word from `features::NONE`, which dropped the two bits that are
/// already known when the header goes out - `CDC` and `EXOTIC_PATHS` - and produced an
/// archive that used a chunk map while declaring nothing (`ultra --dedupe-chunks`). This
/// test drives the patch on a real file with every combination of late bits and reads the
/// header back, because the failure mode is invisible in the API: the archive still opens,
/// it just lies.
#[cfg(test)]
mod header_patch_tests {
    use super::*;
    use crate::archive::format::{features, Header, HEADER_BYTES};

    fn patched(
        declared: u32,
        declared_minor: u16,
        history: bool,
        pq: bool,
        anchor: bool,
    ) -> Header {
        patched_full(declared, declared_minor, history, pq, anchor, false)
    }

    fn patched_full(
        declared: u32,
        declared_minor: u16,
        history: bool,
        pq: bool,
        anchor: bool,
        bcj2: bool,
    ) -> Header {
        patched_full3(declared, declared_minor, history, pq, anchor, bcj2, false)
    }

    fn patched_full3(
        declared: u32,
        declared_minor: u16,
        history: bool,
        pq: bool,
        anchor: bool,
        bcj2: bool,
        bcj3: bool,
    ) -> Header {
        // The same writable scratch the integration tests use (`.tmp/tests`); the system
        // temp dir is not reliably writable in every sandbox this runs in.
        let base = std::env::current_dir()
            .unwrap_or_else(|_| std::path::PathBuf::from("."))
            .join(".tmp/tests");
        let _ = fs::create_dir_all(&base);
        // A per-call nonce as well as the arguments: two tests in this module that
        // patch the same shape in one process would otherwise share a filename, and
        // each of them ends by removing it - so the second one reads NotFound from a
        // file it had just written. The symptom was 5 failures in 20 parallel runs of
        // this group and 0 in a single-threaded run.
        static PATCH_NONCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nonce = PATCH_NONCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = base.join(format!(
            "cat-patch-{}-{}-{}-{}-{}-{}-{}-{}-{}.catzip",
            std::process::id(),
            nonce,
            declared,
            declared_minor,
            history as u8,
            pq as u8,
            anchor as u8,
            bcj2 as u8,
            bcj3 as u8
        ));
        let mut f = File::create(&path).unwrap();
        // What `create` writes first: the metadata region's decisions, before any block.
        let first = Header {
            major: format::VERSION_MAJOR,
            minor: declared_minor,
            required_features: declared,
            header_bytes: HEADER_BYTES as u32,
        };
        f.write_all(&first.encode()).unwrap();
        {
            let mut dw = DataWriter {
                out: Emit::Here(BufWriter::new(Sink::File(&mut f))),
                pos: HEADER_BYTES as u64,
                raw_digests: Vec::new(),
                series_plan: false,
                history_tail: Vec::new(),
                anchor_tail: None,
                block_pool: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
                used_history: history,
                used_pq: pq,
                used_anchor: anchor,
                used_coded_model: false,
                used_bcj2: bcj2,
                used_bcj3: bcj3,
                used_text: false,
                used_replay: false,
                used_fast_lz4: false,
                declared_features: declared,
                declared_minor,
                rec_group: None,
                parity: Vec::new(),
                group_bytes: 0,
                group_first: 0,
                group_count: 0,
                group_index: 0,
                blocks: Vec::new(),
                per_codec: [0; 5],
                tracker: None,
            };
            dw.patch_header_features().unwrap();
            dw.out.flush().unwrap();
        }
        let bytes = fs::read(&path).unwrap();
        let _ = fs::remove_file(&path);
        Header::parse(&bytes[..HEADER_BYTES]).unwrap()
    }

    /// Filter 9 is a block-time discovery: the header is written before the index exists,
    /// so a file has to be patched and a stream has to declare the capability up front.
    /// Without the bit a 1.9 reader would meet an id above its `FILTER_MAX` and report
    /// corruption on a sound archive, which is the one thing the feature word prevents.
    #[test]
    fn a_filter_nine_block_is_declared_and_raises_the_minor() {
        let h = patched_full(
            features::BLOCK_DIGESTS,
            format::VERSION_MINOR_BLOCK_DIGESTS,
            false,
            false,
            false,
            true,
        );
        assert_ne!(h.required_features & features::BCJ2, 0, "BCJ2 missing");
        // The patch never writes an older version than the one this build emits, so a
        // filter-9-only archive carries the 1.11 minor with the `BCJ2` bit and no `BCJ3`.
        assert_eq!(h.minor, format::VERSION_MINOR_BCJ3);
        assert_ne!(
            features::KNOWN & features::BCJ2,
            0,
            "KNOWN must accept the bit"
        );
        // And an archive with no filter-9 block keeps the word and the version it had.
        let plain = patched_full(
            features::BLOCK_DIGESTS,
            format::VERSION_MINOR_BLOCK_DIGESTS,
            false,
            false,
            false,
            false,
        );
        assert_eq!(plain.required_features & features::BCJ2, 0);
        assert_eq!(plain.minor, format::VERSION_MINOR_BLOCK_DIGESTS);
    }

    /// Filter 10 is the same kind of block-time discovery, one id further: the bit has to
    /// be patched in and the minor has to rise to 11, or a 1.10 reader meets an id above
    /// its own `FILTER_MAX` and calls a sound archive corrupt.
    #[test]
    fn a_filter_ten_block_is_declared_and_raises_the_minor() {
        let h = patched_full3(
            features::BLOCK_DIGESTS,
            format::VERSION_MINOR_BLOCK_DIGESTS,
            false,
            false,
            false,
            false,
            true,
        );
        assert_ne!(h.required_features & features::BCJ3, 0, "BCJ3 missing");
        assert_eq!(h.minor, format::VERSION_MINOR_BCJ3);
        assert_ne!(
            features::KNOWN & features::BCJ3,
            0,
            "KNOWN must accept the bit"
        );
        // And a block that took id 9 does not declare id 10.
        let nine = patched_full3(
            features::BLOCK_DIGESTS,
            format::VERSION_MINOR_BLOCK_DIGESTS,
            false,
            false,
            false,
            true,
            false,
        );
        assert_eq!(nine.required_features & features::BCJ3, 0);
        assert_eq!(nine.minor, format::VERSION_MINOR_BCJ3);
    }

    #[test]
    fn the_late_patch_keeps_the_bits_the_header_already_had() {
        // What the header says when a chunk map is written and a device-named member is
        // stored, both decided before the first block: minor 7 covers the map too.
        let declared = features::CDC | features::EXOTIC_PATHS;
        let minor = format::VERSION_MINOR_EXOTIC;
        for (history, pq, anchor) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
            (true, true, true),
        ] {
            let h = patched(declared, minor, history, pq, anchor);
            assert_eq!(
                h.required_features & declared,
                declared,
                "history={history} pq={pq} anchor={anchor} dropped a declared bit: {:#06x}",
                h.required_features
            );
            if history {
                assert_ne!(
                    h.required_features & features::HISTORY,
                    0,
                    "HISTORY missing"
                );
            }
            if pq {
                assert_ne!(h.required_features & features::PQ, 0, "PQ missing");
            }
            if anchor {
                assert!(
                    h.minor >= format::VERSION_MINOR_ANCHOR,
                    "the anchor flag needs minor 6, got {}",
                    h.minor
                );
            }
            // The metadata version is a floor, never a ceiling: the patch may raise the
            // minor, never lower it, or a 1.4 packed region would be read as a 1.3 one.
            assert!(
                h.minor >= minor,
                "the patch lowered the minor to {}",
                h.minor
            );
        }
    }

    /// No late bit means no rewrite, so an archive whose header is already right keeps the
    /// bytes it had. That is why archives written before this fix are unaffected by it.
    #[test]
    fn nothing_to_patch_leaves_the_header_alone() {
        let declared = features::CDC;
        let h = patched(declared, format::VERSION_MINOR_CDC, false, false, false);
        assert_eq!(h.required_features, declared);
        assert_eq!(h.minor, format::VERSION_MINOR_CDC);
    }

    /// The shape every archive written before this fix had: nothing declared up front, so
    /// the patch's rebuilt word and the carried word are the same value and the archive is
    /// byte-identical. This is the assertion that keeps "no archive byte changes" honest
    /// for every archive that was not already non-conforming.
    #[test]
    fn a_patch_with_nothing_declared_is_byte_identical_to_the_old_rebuild() {
        for (history, pq, anchor) in [
            (true, false, false),
            (false, true, false),
            (true, true, true),
        ] {
            let h = patched(0, format::VERSION_MINOR_META, history, pq, anchor);
            // Every archive this version writes declares the 1.9 digest bits and the 1.10
            // minor, so they are part of the rebuilt word even when nothing late was used:
            // the patch and a plain rebuild still have to agree byte for byte.
            let mut want = features::BLOCK_DIGESTS
                | features::DEDUP_BY_INDEX
                | features::LEAN_BLOCKS
                | features::SPAN_CONTINUATION;
            let mut want_minor = format::VERSION_MINOR_META.max(format::VERSION_MINOR_BCJ3);
            if history {
                want |= features::HISTORY;
                want_minor = want_minor.max(format::VERSION_MINOR_HISTORY);
            }
            if pq {
                want |= features::PQ;
                want_minor = want_minor.max(format::VERSION_MINOR_PQ);
            }
            if anchor {
                want_minor = want_minor.max(format::VERSION_MINOR_ANCHOR);
            }
            assert_eq!(
                h.required_features, want,
                "history={history} pq={pq} anchor={anchor}"
            );
            assert_eq!(
                h.minor, want_minor,
                "history={history} pq={pq} anchor={anchor}"
            );
        }
    }
}

#[cfg(test)]
mod trial_sizes_tests {
    use super::{ultra_trial_sizes, ULTRA_GEOMETRIES, ULTRA_TRIAL_MAX};

    /// The reason the rule exists: two candidates that both cut one block of the whole
    /// corpus write the same archive, so the trial runs one of them.
    ///
    /// The sizes are the scored corpora that the trial reaches (2.8-15.2 MB): at 8 MiB and
    /// below the 8 MiB candidate is the 64 MiB candidate, and above it all three can differ.
    #[test]
    fn a_candidate_that_cuts_one_block_is_never_packed_twice() {
        let big = ULTRA_GEOMETRIES[0];
        let mid = ULTRA_GEOMETRIES[1];
        let small = ULTRA_GEOMETRIES[ULTRA_GEOMETRIES.len() - 1];
        // Below the smallest candidate, and exactly at it: one candidate, the profile's own.
        assert_eq!(ultra_trial_sizes(2326, false), vec![big]);
        assert_eq!(ultra_trial_sizes(small as u64, false), vec![big]);
        // A byte above it: the 2 MiB arm can now differ, the 8 MiB one still cannot.
        assert_eq!(ultra_trial_sizes(small as u64 + 1, false), vec![big, small]);
        // canterbury 2,810,784 / tree 4,195,609 / csv 5,662,560 / versioned 6,934,716.
        for total in [2_810_784u64, 4_195_609, 5_662_560, 6_934_716] {
            assert_eq!(ultra_trial_sizes(total, false), vec![big, small], "{total}");
        }
        // enwik8 and silesia are exactly the middle candidate's block size.
        assert_eq!(ultra_trial_sizes(mid as u64, false), vec![big, small]);
        // media 10,678,530 and binaries 15,174,110 are above it, so all three arms differ.
        for total in [10_678_530u64, 15_174_110] {
            assert_eq!(
                ultra_trial_sizes(total, false),
                ULTRA_GEOMETRIES.to_vec(),
                "{total}"
            );
        }
        // Above the trial cap the profile keeps its own geometry alone.
        assert_eq!(ultra_trial_sizes(ULTRA_TRIAL_MAX + 1, false), vec![big]);
        assert_eq!(ultra_trial_sizes(292 << 20, false), vec![big]);
        // A version series is its own geometry, and the dedupe never touches it.
        assert_eq!(ultra_trial_sizes(6_934_716, true).len(), 1);
    }

    /// The invariant behind it: every candidate the trial still packs cuts a different
    /// number of blocks, so no pass can repeat another one's archive.
    #[test]
    fn every_packed_candidate_cuts_a_different_block_count() {
        let mut total = 0u64;
        while total <= (200 << 20) {
            for series in [false, true] {
                let sizes = ultra_trial_sizes(total, series);
                let counts: Vec<u64> = sizes
                    .iter()
                    .map(|&g| total.div_ceil(g as u64).max(1))
                    .collect();
                let mut sorted = counts.clone();
                sorted.sort_unstable();
                sorted.dedup();
                assert_eq!(
                    sorted.len(),
                    counts.len(),
                    "total {total} series {series}: candidates {sizes:?} cut {counts:?}"
                );
            }
            total += 1 << 20;
        }
    }
}

#[cfg(test)]
mod own_output_tests {
    use super::{
        is_own_output, own_outputs, root_name, OWN_OUTPUT_GEOMETRIES, SERIES_GEOMETRY,
        ULTRA_GEOMETRIES,
    };
    use std::path::{Path, PathBuf};

    /// Every name one run can create for a destination has to be in the family the
    /// member walk skips - the archive, the `.part` staging file, and *both* `ultra`
    /// geometry candidates. The candidate this pass is not writing is a file the
    /// sibling thread is still growing, so missing it does not just leak a temp into
    /// the archive: it makes the archive depend on how far that thread had got.
    #[test]
    fn the_whole_output_family_is_recognised() {
        let dest = std::env::temp_dir()
            .join(format!("cat-own-output-{}-probe", std::process::id()))
            .join("out.catzip");
        let outputs = own_outputs(&dest);
        let mut family = vec![dest.clone()];
        let mut part = dest.as_os_str().to_owned();
        part.push(".part");
        family.push(PathBuf::from(part));
        for size in ULTRA_GEOMETRIES {
            let mut geom = dest.as_os_str().to_owned();
            geom.push(format!(".geom{}", size >> 10));
            family.push(PathBuf::from(geom));
        }
        for member in &family {
            assert!(
                is_own_output(member, &outputs),
                "writer creates {} but the walk would store it",
                member.display()
            );
        }
        let dir = dest.parent().unwrap();
        for other in [
            "out.catzip.bak",
            "out.catzip.geom1",
            "other.catzip",
            "out.catzip.part2",
        ] {
            assert!(
                !is_own_output(&dir.join(other), &outputs),
                "{other} is a real member name and must not be skipped"
            );
        }
    }

    /// A member path arrives as `root.join(name)`, so it carries whatever spelling the
    /// caller typed for `root`. `Path` equality is component-wise, and a leading `CurDir`
    /// is a component, so `./d/out.catzip.part` and `d/out.catzip.part` compared *unequal* and
    /// the run archived its own staging file - and, on a second run, the previous archive,
    /// which grew the output without bound. Reproduced with
    /// `catzip compress ./d/out.catzip d`.
    #[test]
    fn a_leading_dot_does_not_defeat_the_skip() {
        let dot = Path::new("./somewhere/d");
        let outputs = own_outputs(&dot.join("out.catzip"));
        for member in [
            PathBuf::from("somewhere/d/out.catzip"),
            PathBuf::from("somewhere/d/out.catzip.part"),
            PathBuf::from("./somewhere/d/out.catzip.part"),
        ] {
            assert!(
                is_own_output(&member, &outputs),
                "{} is a file this run writes but the walk would store it",
                member.display()
            );
        }
        // The reverse spelling: the caller typed `d/out.catzip` while the input root was `./d`.
        let plain = own_outputs(Path::new("somewhere/d/out.catzip"));
        assert!(is_own_output(
            Path::new("./somewhere/d/out.catzip.part"),
            &plain
        ));
        // A sibling name is still a real member.
        assert!(!is_own_output(
            Path::new("./somewhere/d/out.catzip.bak"),
            &plain
        ));
    }

    /// The `..` half of the same defect: `..` is not a component `components()` folds, so
    /// `./../v/out.catzip.part` and `../v/out.catzip.part` are one file spelled two ways - which
    /// is exactly what `catzip compress ../v/out.catzip ./../v` hands the walk.
    #[test]
    fn a_parent_step_is_the_same_file() {
        let outputs = own_outputs(Path::new("../adv-probe/d/out.catzip"));
        for member in [
            "../adv-probe/d/out.catzip.part",
            "./../adv-probe/d/out.catzip.part",
            "../adv-probe/d/./out.catzip.geom8192",
        ] {
            assert!(
                is_own_output(Path::new(member), &outputs),
                "{member} resolves to the same file this run writes"
            );
        }
        assert!(!is_own_output(
            Path::new("../adv-probe/d/out.catzip.bak"),
            &outputs
        ));
    }

    /// Windows resolves `OUT.catzip` and `out.catzip` to one file, so a previous archive stored
    /// under a different case is still the file this run overwrites. `read_dir` reports the
    /// on-disk case, which need not be the case the caller typed.
    #[cfg(windows)]
    #[test]
    fn a_case_variant_is_the_same_file_on_windows() {
        let outputs = own_outputs(Path::new("d/out.catzip"));
        assert!(is_own_output(Path::new("d/OUT.catzip"), &outputs));
        assert!(is_own_output(Path::new("d/Out.catzip.Part"), &outputs));
        // Unix keeps the two apart, which is asserted by the same function returning
        // false there; on Windows anything else is a real member.
        assert!(!is_own_output(Path::new("d/out.catzip.bak"), &outputs));
    }

    /// Every temporary file `create_dual_geometry` can name has to be in the exclusion
    /// family, and the two lists used to disagree: the exclusion read
    /// [`ULTRA_GEOMETRIES`] while the version-series pass wrote `16 << 20`, so
    /// `catzip compress in/out.catzip in -p ultra` on a series stored `in/out.catzip.geom16384` -
    /// its own candidate - as a member.
    #[test]
    fn every_geometry_the_writer_names_is_in_the_exclusion_family() {
        for size in ULTRA_GEOMETRIES {
            assert!(OWN_OUTPUT_GEOMETRIES.contains(&size), "{size} is unnamed");
        }
        assert!(OWN_OUTPUT_GEOMETRIES.contains(&SERIES_GEOMETRY));
        let dest = std::env::temp_dir()
            .join(format!("cat-own-geom-{}-probe", std::process::id()))
            .join("out.catzip");
        let outputs = own_outputs(&dest);
        let mut named = dest.as_os_str().to_owned();
        named.push(format!(".geom{}", SERIES_GEOMETRY >> 10));
        assert!(
            is_own_output(&PathBuf::from(named), &outputs),
            "the version-series candidate is a file this run creates, so the walk must skip it"
        );
    }

    /// `.` and `..` point at a directory without naming it in the path, so the member
    /// name has to come from the filesystem. `.` is how you say "archive the tree I am
    /// standing in" (`tar cf x.tar .`) and it used to be refused outright.
    #[test]
    fn a_dot_path_is_named_after_the_directory_it_denotes() {
        let cwd = std::fs::canonicalize(".").unwrap();
        let here = cwd.file_name().unwrap().to_str().unwrap().to_string();
        assert_eq!(root_name(Path::new(".")).unwrap(), here);
        let up = cwd.parent().unwrap().file_name().unwrap().to_str().unwrap();
        assert_eq!(root_name(Path::new("..")).unwrap(), up);
    }

    /// A plain path keeps its own last component: every archive written before this
    /// existed was rooted at that name, so deriving it any other way would move bytes.
    #[test]
    fn an_ordinary_path_keeps_its_last_component() {
        assert_eq!(root_name(Path::new("a/b/c")).unwrap(), "c");
        assert_eq!(root_name(Path::new("a/b/c/")).unwrap(), "c");
    }
}
