// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! Every call into `catformat`, and the only file in either front-end that
//! knows the library exists.
//!
//! Two of these jobs are built around a limit of the library as it stands today
//! (the requests are filed in the earlier notes), and both limits are
//! worked around here rather than by widening the library:
//!
//! - **Add** goes through `create_stream`, so the archive is written into a sink
//!   this module owns: bytes written become progress, and the sink refuses to
//!   take another byte once the job is cancelled. The staging file is armed in
//!   the [`Cancel`], so a cancel unlinks it at once - the run cannot leave a
//!   partial archive behind, not even for a message loop turn.
//! - **Extract, Test** are split into chunks of members grouped by block, and
//!   the library is called once per chunk. Cancellation is therefore checked
//!   between chunks instead of only after the whole archive, and the chunk size
//!   adapts to the measured speed of the first chunk so a cancel lands inside
//!   the 100 ms the target asks for on the corpora in the earlier notes.
//!
//! Everything the library writes goes into a staging path first and is renamed
//! into place only after the last call returned `Ok`, which is what makes
//! "cancel leaves nothing" true for both directions.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use catformat::archive::Options;
use catformat::{Archive, EntryKind};

use crate::error::{self, Doing};
use crate::job::{
    self, AddReport, Cancel, Ctx, ExtractReport, Handle, Outcome, PreviewText, RepairReport, Sink,
    VerifyReport,
};
use crate::model::{ArchiveView, Row};
use crate::profile::ProfileChoice;

/// The prefix of every staging path this program creates. A path with this
/// prefix belongs to a cancelled or running CAT Manager job and never to the
/// user's data.
const STAGING_PREFIX: &str = ".catzip-manager-part";

/// Bytes a preview will decode before it refuses and says the member is large.
pub const PREVIEW_LIMIT: u64 = 8 << 20;

/// Per-block time the first extraction chunk aims at, used to size every later
/// chunk. 80 ms leaves room inside the 100 ms the target asks for.
const CHUNK_TARGET_SECS: f64 = 0.080;

// ---------------------------------------------------------------- open

/// Open an archive and build its listing.
pub fn open(path: PathBuf, sink: Sink, cancel: Cancel) -> Handle {
    job::spawn("Open", sink, cancel.clone(), move |ctx| {
        ctx.phase("Reading the archive directory");
        let opened = match crate::model::Opened::open(&path) {
            Ok(o) => o,
            Err(e) => return Outcome::Failed(error::describe(Doing::Open, &e)),
        };
        let view = opened.view;
        ctx.log(format!(
            "open {} -> {} rows",
            path.display(),
            view.rows.len()
        ));
        Outcome::Opened(Box::new(view))
    })
}

// ---------------------------------------------------------------- add

/// What the Add dialog decided. The Advanced switches are all here; the
/// front-end shows them only when it is asked to.
#[derive(Debug, Clone)]
pub struct AddOptions {
    pub profile: ProfileChoice,
    pub threads: usize,
    /// The encoder's budget. `memory` is a *decision gate* in the writer (see
    /// `Options::memory`), so this is the advanced "Memory" field and its
    /// default is the library's.
    pub memory: u64,
    /// The pool's budget; `None` is the library's automatic figure. This is the
    /// "Memory budgets (auto)" switch: it cannot move a byte.
    pub pool_memory: Option<u64>,
    pub dedupe: bool,
    pub words: bool,
    pub recovery: Option<u32>,
    /// Block size in bytes; `None` keeps the profile's geometry.
    pub block_size: Option<usize>,
}

impl Default for AddOptions {
    fn default() -> Self {
        AddOptions {
            profile: ProfileChoice::Balanced,
            threads: catformat::archive::default_threads(),
            memory: 4 << 30,
            pool_memory: None,
            dedupe: true,
            words: false,
            recovery: None,
            block_size: None,
        }
    }
}

impl AddOptions {
    fn to_library(&self) -> Options {
        Options {
            profile: self.profile.profile(),
            threads: self.threads.max(1),
            memory: self.memory.max(1 << 20),
            pool_memory: self.pool_memory,
            dedupe: self.dedupe,
            words: self.words,
            recovery: self.recovery,
            block_size: self.block_size,
            ..Options::default()
        }
    }
}

/// Create `dest` from `sources`.
pub fn add(
    dest: PathBuf,
    sources: Vec<PathBuf>,
    opts: AddOptions,
    sink: Sink,
    cancel: Cancel,
) -> Handle {
    job::spawn("Add", sink, cancel.clone(), move |ctx| {
        add_run(&dest, &sources, &opts, ctx)
    })
}

fn add_run(dest: &Path, sources: &[PathBuf], opts: &AddOptions, ctx: &Ctx) -> Outcome {
    if sources.is_empty() {
        return Outcome::Failed(error::core_error(
            Doing::Add,
            "Nothing was chosen to add.",
            "Pick a file or a folder first.",
        ));
    }
    ctx.phase(format!("Adding to {}", dest.display()));
    ctx.progress(0, None, "Counting the files to add");
    let (files, input_bytes) = match walk_totals(sources) {
        Ok(t) => t,
        Err(e) => {
            return Outcome::Failed(crate::error::JobError::new(
                "Cannot add to archive",
                format!("{}", e),
            ))
        }
    };
    if files == 0 {
        return Outcome::Failed(error::core_error(
            Doing::Add,
            "There is nothing to add: the selection holds no files.",
            "An empty folder still makes a valid archive; pick the folder itself, not its contents.",
        ));
    }
    if ctx.cancel.is_cancelled() {
        return Outcome::Cancelled;
    }

    // Staging: a sibling of the destination, so the rename is on one volume.
    let part = staging_file(dest);
    ctx.log(format!(
        "add: {} sources, {} files, {} bytes, profile {}, {} threads",
        sources.len(),
        files,
        input_bytes,
        opts.profile.label(),
        opts.threads
    ));

    let file = match open_staging(&part) {
        Ok(f) => f,
        Err(e) => {
            return Outcome::Failed(error::core_error(
                Doing::Add,
                format!("{} cannot be created: {e}", part.display()),
                "Choose another folder, or close the program that holds the file.",
            ))
        }
    };
    ctx.cancel.arm_file(&part);

    let estimate = ((input_bytes as f64) * opts.profile.expected_fraction()).max(4096.0) as u64;
    let mut sink_writer = Counting {
        inner: BufWriter::with_capacity(1 << 20, file),
        ctx,
        written: 0,
        estimate,
        next_report: 0,
        last: Instant::now(),
    };

    // The walk is over, so say what is being written: the bar then stays at zero
    // only for as long as the first block is actually being compressed.
    ctx.progress(
        0,
        Some(estimate),
        format!(
            "Compressing {} {}, {} of input",
            files,
            if files == 1 { "file" } else { "files" },
            crate::fmt::group(input_bytes)
        ),
    );

    let lib_opts = opts.to_library();
    let result = catformat::create_stream(&mut sink_writer, sources, &lib_opts);
    let written = sink_writer.written;
    let flushed = sink_writer.finish();

    if ctx.cancel.is_cancelled() {
        let _ = fs::remove_file(&part);
        ctx.cancel.disarm_file(&part);
        return Outcome::Cancelled;
    }
    let summary = match result {
        Ok(s) => s,
        Err(e) => {
            let _ = fs::remove_file(&part);
            ctx.cancel.disarm_file(&part);
            return Outcome::Failed(error::describe(Doing::Add, &e));
        }
    };
    if let Err(e) = flushed {
        let _ = fs::remove_file(&part);
        ctx.cancel.disarm_file(&part);
        return Outcome::Failed(error::core_error(
            Doing::Add,
            format!("The archive could not be written: {e}"),
            "The disk may be full.",
        ));
    }
    // Rename last: until this line the destination does not exist, so a failure
    // anywhere above leaves the folder exactly as it was.
    if let Err(e) = fs::rename(&part, dest) {
        let _ = fs::remove_file(&part);
        ctx.cancel.disarm_file(&part);
        return Outcome::Failed(error::core_error(
            Doing::Add,
            format!("{} cannot be replaced: {e}", dest.display()),
            "Close the program that holds that file, or choose another name.",
        ));
    }
    ctx.cancel.disarm_file(&part);
    ctx.progress(written, Some(written.max(1)), "Archive written");
    ctx.log(format!(
        "add: {} bytes in ({written} written), {} blocks, {:.2} s",
        summary.input_bytes, summary.blocks, summary.pack_seconds
    ));
    Outcome::Added(AddReport {
        archive: dest.to_path_buf(),
        entries: summary.entries,
        files: summary.files,
        dirs: summary.dirs,
        input_bytes: summary.input_bytes,
        archive_bytes: summary.archive_bytes,
        blocks: summary.blocks,
        seconds: summary.pack_seconds,
        declined: summary
            .declined
            .iter()
            .map(|(stage, why)| format!("{stage}: {why}"))
            .collect(),
    })
}

/// The staging writer: bytes written are progress, and a cancelled job cannot
/// write one more of them.
struct Counting<'a> {
    inner: BufWriter<File>,
    ctx: &'a Ctx,
    written: u64,
    estimate: u64,
    next_report: u64,
    last: Instant,
}

impl Counting<'_> {
    fn report(&mut self) {
        let est = self.estimate.max(self.written + 65_536);
        self.estimate = est;
        self.ctx.progress(
            self.written,
            Some(est),
            format!(
                "{} of about {} written",
                crate::fmt::group(self.written),
                crate::fmt::group(est)
            ),
        );
        // Report at most every 2 % of the estimate, and never more often than
        // every 100 ms. No timer: the clock is only read when a write happens.
        self.next_report = self.written + (est / 50).max(64 * 1024);
        self.last = Instant::now();
    }

    fn finish(mut self) -> io::Result<()> {
        self.inner.flush()?;
        let f = self.inner.into_inner().map_err(|e| e.into_error())?;
        f.sync_all()
    }
}

impl Write for Counting<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.ctx.cancel.is_cancelled() {
            // NOT `Interrupted`: `Write::write_all` retries that kind, and a
            // cancel that the writer politely retries is a busy loop. `Other`
            // aborts the run, which is what cancelling means.
            return Err(io::Error::new(io::ErrorKind::Other, "cancelled"));
        }
        let n = self.inner.write(buf)?;
        self.written += n as u64;
        if self.written >= self.next_report || self.last.elapsed().as_millis() >= 100 {
            self.report();
        }
        Ok(n)
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        if self.ctx.cancel.is_cancelled() {
            // NOT `Interrupted`: `Write::write_all` retries that kind, and a
            // cancel that the writer politely retries is a busy loop. `Other`
            // aborts the run, which is what cancelling means.
            return Err(io::Error::new(io::ErrorKind::Other, "cancelled"));
        }
        self.inner.write_all(buf)?;
        self.written += buf.len() as u64;
        if self.written >= self.next_report || self.last.elapsed().as_millis() >= 100 {
            self.report();
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn staging_file(dest: &Path) -> PathBuf {
    let name = dest
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "archive.catzip".to_string());
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    dest.with_file_name(format!(
        "{STAGING_PREFIX}-{}-{stamp}-{name}",
        std::process::id()
    ))
}

/// Open the staging file so that a cancel on another thread can unlink it while
/// this one holds it. On Windows that needs `FILE_SHARE_DELETE`; without it
/// `DeleteFile` fails and a cancel would have to wait for the compression.
fn open_staging(path: &Path) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        const FILE_SHARE_WRITE: u32 = 2;
        const FILE_SHARE_DELETE: u32 = 4;
        o.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
    }
    o.open(path)
}

/// File count and byte total of everything `sources` names, which is the
/// denominator the Add progress starts from.
fn walk_totals(sources: &[PathBuf]) -> io::Result<(usize, u64)> {
    let mut files = 0usize;
    let mut bytes = 0u64;
    let mut stack: Vec<PathBuf> = sources.to_vec();
    while let Some(p) = stack.pop() {
        let md = match fs::symlink_metadata(&p) {
            Ok(m) => m,
            // A source that vanished between the click and the walk is not an
            // error the person can act on; the add itself will report it.
            Err(_) => continue,
        };
        if md.is_dir() {
            for e in fs::read_dir(&p)? {
                stack.push(e?.path());
            }
        } else {
            files += 1;
            bytes += md.len();
        }
    }
    Ok((files, bytes))
}

// ---------------------------------------------------------------- extract

/// What to do with a member whose file already exists in the target folder.
/// The prompt that decides this happens in the front-end, before any work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Overwrite {
    Overwrite,
    SkipExisting,
}

/// A target that already exists, and the member behind it.
#[derive(Debug, Clone)]
pub struct Conflict {
    pub member: String,
    pub target: PathBuf,
}

/// What an extraction would do, computed from the listing with no I/O beyond a
/// `metadata` per member. The front-end asks the overwrite question from this.
#[derive(Debug, Clone, Default)]
pub struct ExtractPlan {
    pub files: usize,
    pub bytes: u64,
    pub conflicts: Vec<Conflict>,
}

#[derive(Debug, Clone)]
pub struct ExtractOptions {
    pub threads: usize,
    pub overwrite: Overwrite,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        ExtractOptions {
            threads: catformat::archive::default_threads(),
            overwrite: Overwrite::Overwrite,
        }
    }
}

/// What extracting `members` into `dest` would collide with.
pub fn plan_extract(view: &ArchiveView, dest: &Path, members: &[String]) -> ExtractPlan {
    let mut plan = ExtractPlan::default();
    for row in selected_rows(view, members) {
        if !row.is_file() {
            continue;
        }
        plan.files += 1;
        plan.bytes += row.size.unwrap_or(0);
        let target = dest.join(&row.name);
        if target.exists() {
            plan.conflicts.push(Conflict {
                member: row.name.clone(),
                target,
            });
        }
    }
    plan
}

/// The rows `members` names, or every row when the list is empty.
///
/// A directory in the archive stands for its whole subtree, which is what a person
/// who selected the folder means: naming `many/f00` extracts every
/// `many/f00/...` member under it, and the folder row itself carries no bytes.
fn selected_rows<'a>(view: &'a ArchiveView, members: &'a [String]) -> Vec<&'a Row> {
    if members.is_empty() {
        return view.rows.iter().collect();
    }
    let wanted: std::collections::HashSet<&str> = members.iter().map(|s| s.as_str()).collect();
    let mut chosen: Vec<&Row> = view
        .rows
        .iter()
        .filter(|r| wanted.contains(r.name.as_str()))
        .collect();
    let mut dirs: Vec<String> = chosen
        .iter()
        .filter(|r| !r.is_file())
        .map(|r| format!("{}/", r.name.trim_end_matches('/')))
        .collect();
    dirs.sort();
    dirs.dedup();
    if !dirs.is_empty() {
        for r in &view.rows {
            if r.is_file()
                && dirs.iter().any(|d| r.name.starts_with(d.as_str()))
                && !wanted.contains(r.name.as_str())
            {
                chosen.push(r);
            }
        }
    }
    chosen
}

/// Extract `members` (all when empty) from `archive` into `dest`.
pub fn extract(
    archive: PathBuf,
    dest: PathBuf,
    members: Vec<String>,
    opts: ExtractOptions,
    sink: Sink,
    cancel: Cancel,
) -> Handle {
    job::spawn("Extract", sink, cancel.clone(), move |ctx| {
        extract_run(&archive, &dest, &members, &opts, false, ctx)
    })
}

/// Extract beside the archive: `Extract here`.
pub fn extract_here(
    archive: PathBuf,
    members: Vec<String>,
    opts: ExtractOptions,
    sink: Sink,
    cancel: Cancel,
) -> Handle {
    let dest = archive
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    extract(archive, dest, members, opts, sink, cancel)
}

/// Test: decode every block and compare it with the index, writing nothing the
/// person asked for.
pub fn test(archive: PathBuf, threads: usize, sink: Sink, cancel: Cancel) -> Handle {
    job::spawn("Test", sink, cancel.clone(), move |ctx| {
        let opts = ExtractOptions {
            threads,
            overwrite: Overwrite::Overwrite,
        };
        // `verify_only` writes nothing at all - the library only decodes and
        // compares - so Test needs no scratch directory, created or removed.
        let dest = std::env::temp_dir();
        extract_run(&archive, &dest, &[], &opts, true, ctx)
    })
}

fn extract_run(
    archive_path: &Path,
    dest: &Path,
    members: &[String],
    opts: &ExtractOptions,
    verify_only: bool,
    ctx: &Ctx,
) -> Outcome {
    let doing = if verify_only {
        Doing::Verify
    } else {
        Doing::Extract
    };
    ctx.phase(if verify_only {
        "Testing the archive"
    } else {
        "Extracting"
    });
    let archive = match Archive::open(archive_path) {
        Ok(a) => a,
        Err(e) => return Outcome::Failed(error::describe(Doing::Open, &e)),
    };
    let view = ArchiveView::build(archive_path, &archive);
    let mut rows: Vec<Row> = selected_rows(&view, members).into_iter().cloned().collect();
    if rows.is_empty() && !verify_only {
        return Outcome::Failed(error::core_error(
            Doing::Extract,
            "Nothing was selected.",
            "Select the members to extract, or use Extract to... for the whole archive.",
        ));
    }
    // Overwrite policy is decided here, before anything is created.
    if !verify_only && opts.overwrite == Overwrite::SkipExisting {
        rows.retain(|r| !dest.join(&r.name).exists());
        if rows.is_empty() {
            ctx.log("extract: every selected member already exists; nothing to do");
            return Outcome::Extracted(ExtractReport {
                dest: dest.to_path_buf(),
                ..Default::default()
            });
        }
    }
    let total_bytes: u64 = rows
        .iter()
        .filter(|r| r.is_file())
        .map(|r| r.size.unwrap_or(0))
        .sum();
    let total_files = rows.iter().filter(|r| r.is_file()).count();
    if ctx.cancel.is_cancelled() {
        return Outcome::Cancelled;
    }

    // The staging tree lives inside the destination so every move is a rename.
    // A verify run writes nothing, so it stages nothing either.
    let staging = if verify_only {
        dest.to_path_buf()
    } else {
        dest.join(format!(
            "{STAGING_PREFIX}-dir-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0)
        ))
    };
    if !verify_only {
        if let Err(e) = fs::create_dir_all(&staging) {
            return Outcome::Failed(error::core_error(
                doing,
                format!("{} cannot be created: {e}", dest.display()),
                "Choose a folder you can write to.",
            ));
        }
        ctx.cancel.arm_dir(&staging);
    }

    // Every early exit must leave the destination exactly as it was.
    macro_rules! discard_staging {
        () => {
            if !verify_only {
                crate::job::remove_tree(&staging);
                ctx.cancel.disarm_dir(&staging);
            }
        };
    }

    let started = Instant::now();
    let mut done_bytes = 0u64;
    let mut done_files = 0usize;
    let mut blocks = 0usize;
    let mut blocks_per_chunk = 1usize;
    let mut done_rows = 0usize;
    // One block per chunk to begin with: the first chunk measures what a block
    // costs on this machine and every later chunk is sized from it.
    let mut queue = chunk_by_block(&rows, blocks_per_chunk);
    if queue.is_empty() {
        // An archive with no members still has a directory to verify.
        queue.push(Vec::new());
    }
    ctx.progress(0, Some(total_bytes.max(1)), "Starting");

    let mut idx = 0usize;
    while idx < queue.len() {
        if ctx.cancel.is_cancelled() {
            discard_staging!();
            return Outcome::Cancelled;
        }
        let chunk = std::mem::take(&mut queue[idx]);
        let names: Vec<String> = chunk.iter().map(|r| r.name.clone()).collect();
        let chunk_blocks = blocks_of(&chunk);
        let chunk_started = Instant::now();
        if let Err(e) = archive.extract(&staging, &names, opts.threads.max(1), verify_only) {
            discard_staging!();
            // A cancel removes the staging tree under the library's feet, so the
            // error it reports is a symptom of the cancel: the run was stopped on
            // purpose and says so rather than blaming the archive.
            if ctx.cancel.is_cancelled() {
                return Outcome::Cancelled;
            }
            return Outcome::Failed(error::describe(doing, &e));
        }
        blocks += chunk_blocks;
        for row in &chunk {
            if row.is_file() {
                done_bytes += row.size.unwrap_or(0);
                done_files += 1;
            }
        }
        done_rows += chunk.len();
        ctx.progress(
            done_bytes.min(total_bytes.max(1)),
            Some(total_bytes.max(1)),
            format!(
                "{} of {} files, {} of {} bytes",
                done_files,
                total_files,
                crate::fmt::group(done_bytes),
                crate::fmt::group(total_bytes)
            ),
        );
        idx += 1;
        if done_rows < rows.len() {
            // Size the next chunk from the time this one took, so a cancel lands
            // inside CHUNK_TARGET_SECS whatever the profile or the machine is.
            if idx == 1 && chunk_blocks > 0 {
                let per_block =
                    (chunk_started.elapsed().as_secs_f64() / chunk_blocks as f64).max(1e-6);
                blocks_per_chunk = ((CHUNK_TARGET_SECS / per_block).ceil() as usize).clamp(1, 512);
                queue = chunk_by_block(&rows[done_rows..], blocks_per_chunk);
                idx = 0;
            }
        }
    }

    let elapsed = started.elapsed().as_secs_f64();
    if ctx.cancel.is_cancelled() {
        discard_staging!();
        return Outcome::Cancelled;
    }
    if !verify_only {
        if let Err(e) = move_tree(&staging, dest, opts.overwrite == Overwrite::Overwrite) {
            discard_staging!();
            // The person's cancel removes the staging tree, so this move can fail
            // because the work was stopped on purpose. Say so.
            if ctx.cancel.is_cancelled() {
                return Outcome::Cancelled;
            }
            return Outcome::Failed(error::core_error(
                doing,
                format!("The extracted files cannot be moved into place: {e}"),
                "The destination may be read-only, or a file there may be open.",
            ));
        }
    }
    discard_staging!();
    ctx.log(format!(
        "extract: {done_files} files, {done_bytes} bytes, {blocks} blocks, {elapsed:.2} s"
    ));
    Outcome::Extracted(ExtractReport {
        dest: dest.to_path_buf(),
        files: done_files,
        dirs: rows.iter().filter(|r| r.is_dir()).count(),
        bytes: done_bytes,
        blocks,
        seconds: elapsed,
        verify_only,
    })
}

/// Split `rows` into runs covering at most `blocks_per_chunk` blocks. Members of
/// one block always land in the same run, so no block is decoded twice because of
/// a boundary.
fn chunk_by_block(rows: &[Row], blocks_per_chunk: usize) -> Vec<Vec<Row>> {
    let per = blocks_per_chunk.max(1) as u64;
    let mut out: Vec<Vec<Row>> = Vec::new();
    let mut cur: Vec<Row> = Vec::new();
    let mut base: Option<u64> = None;
    for r in rows {
        match base {
            Some(b) if r.first_block >= b + per => {
                out.push(std::mem::take(&mut cur));
                base = Some(r.first_block);
            }
            None => base = Some(r.first_block),
            _ => {}
        }
        cur.push(r.clone());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// How many distinct blocks this run's members start in, which bounds the work
/// the library does for it.
fn blocks_of(chunk: &[Row]) -> usize {
    let mut seen: Option<u64> = None;
    let mut n = 0usize;
    for r in chunk {
        if seen != Some(r.first_block) {
            seen = Some(r.first_block);
            n += 1;
        }
    }
    n
}

/// Move everything `from` holds into `to`, preserving the relative layout.
fn move_tree(from: &Path, to: &Path, overwrite: bool) -> io::Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let src = entry.path();
        let dst = to.join(entry.file_name());
        let md = fs::symlink_metadata(&src)?;
        if md.is_dir() {
            move_tree(&src, &dst, overwrite)?;
        } else {
            if dst.exists() {
                if !overwrite {
                    continue;
                }
                fs::remove_file(&dst)?;
            }
            fs::rename(&src, &dst)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- verify stored

/// Hash the stored payloads and compare them with the block digests.
pub fn verify_stored(archive: PathBuf, threads: usize, sink: Sink, cancel: Cancel) -> Handle {
    job::spawn("Verify", sink, cancel.clone(), move |ctx| {
        ctx.phase("Hashing stored payloads");
        // No denominator: the library hashes every block in one call and reports
        // the count afterwards. The dialog shows the phase and the elapsed time
        // rather than a bar that would have to invent a total.
        ctx.progress(0, None, "Reading every stored block");
        let a = match Archive::open(&archive) {
            Ok(a) => a,
            Err(e) => return Outcome::Failed(error::describe(Doing::Open, &e)),
        };
        if ctx.cancel.is_cancelled() {
            return Outcome::Cancelled;
        }
        match a.verify_stored(threads.max(1)) {
            Ok(r) => {
                ctx.log(format!(
                    "verify stored: {} blocks, {} payload bytes, {:.2} s",
                    r.blocks, r.payload_bytes, r.seconds
                ));
                Outcome::Verified(VerifyReport {
                    stored_only: true,
                    blocks: r.blocks,
                    bytes: r.payload_bytes,
                    seconds: r.seconds,
                })
            }
            Err(e) => Outcome::Failed(error::describe(Doing::Verify, &e)),
        }
    })
}

// ---------------------------------------------------------------- repair

/// Rebuild the damaged blocks that carry parity into a new archive.
pub fn repair(archive: PathBuf, out: PathBuf, sink: Sink, cancel: Cancel) -> Handle {
    job::spawn("Repair", sink, cancel.clone(), move |ctx| {
        ctx.phase("Repairing into a new archive");
        ctx.progress(0, None, "Reading block digests");
        let a = match Archive::open(&archive) {
            Ok(a) => a,
            Err(e) => return Outcome::Failed(error::describe(Doing::Open, &e)),
        };
        if ctx.cancel.is_cancelled() {
            return Outcome::Cancelled;
        }
        ctx.cancel.arm_file(&out);
        match a.repair(&out) {
            Ok(r) => {
                ctx.cancel.disarm_file(&out);
                ctx.log(format!(
                    "repair: {} damaged, {} fixed, {} unfixable, {} parity bytes, {:.2} s",
                    r.damaged.len(),
                    r.fixed.len(),
                    r.unfixable.len(),
                    r.parity_bytes,
                    r.seconds
                ));
                Outcome::Repaired(RepairReport {
                    out,
                    damaged: r.damaged.len(),
                    fixed: r.fixed.len(),
                    unfixable: r.unfixable.len(),
                    parity_bytes: r.parity_bytes,
                    verified: r.verified,
                    seconds: r.seconds,
                })
            }
            Err(e) => {
                if ctx.cancel.is_cancelled() {
                    let _ = fs::remove_file(&out);
                    Outcome::Cancelled
                } else {
                    let _ = fs::remove_file(&out);
                    Outcome::Failed(error::describe(Doing::Repair, &e))
                }
            }
        }
    })
}

// ---------------------------------------------------------------- preview

/// Decode one member for the View window, up to `limit` bytes.
pub fn preview(archive: PathBuf, member: String, limit: u64, sink: Sink, cancel: Cancel) -> Handle {
    job::spawn("View", sink, cancel.clone(), move |ctx| {
        ctx.phase(format!("Reading {member}"));
        let a = match Archive::open(&archive) {
            Ok(a) => a,
            Err(e) => return Outcome::Failed(error::describe(Doing::Open, &e)),
        };
        let index = match a
            .select(std::slice::from_ref(&member))
            .into_iter()
            .find(|&i| a.entries()[i].kind == EntryKind::File)
        {
            Some(i) => i,
            None => {
                return Outcome::Failed(error::core_error(
                    Doing::Preview,
                    format!("{member} is not a file in this archive."),
                    "Pick a member from the list.",
                ))
            }
        };
        let size = a.entries()[index].size;
        if size > limit {
            return Outcome::Preview(PreviewText {
                member,
                size,
                text: String::new(),
                binary: false,
                truncated: true,
                limit,
            });
        }
        let mut bytes: Vec<u8> = Vec::with_capacity(size as usize);
        if ctx.cancel.is_cancelled() {
            return Outcome::Cancelled;
        }
        match a.extract_to(&member, &mut bytes) {
            Ok(_) => {
                let binary = bytes.iter().take(8192).any(|&b| b == 0);
                let text = if binary {
                    String::new()
                } else {
                    String::from_utf8_lossy(&bytes).to_string()
                };
                Outcome::Preview(PreviewText {
                    member,
                    size,
                    text,
                    binary,
                    truncated: false,
                    limit,
                })
            }
            Err(e) => Outcome::Failed(error::describe(Doing::Preview, &e)),
        }
    })
}

// ---------------------------------------------------------------- info

/// Everything about the container that is not a column: blocks, codecs, the
/// recovery map, the feature word.
pub fn info(archive: PathBuf, sink: Sink, cancel: Cancel) -> Handle {
    job::spawn("Info", sink, cancel.clone(), move |ctx| {
        ctx.phase("Reading the archive index");
        let a = match Archive::open(&archive) {
            Ok(a) => a,
            Err(e) => return Outcome::Failed(error::describe(Doing::Open, &e)),
        };
        let view = ArchiveView::build(&archive, &a);
        let mut codecs = std::collections::BTreeMap::<u8, (usize, u64)>::new();
        for b in &a.index().blocks {
            let e = codecs.entry(b.codec).or_insert((0, 0));
            e.0 += 1;
            e.1 += b.stored_len as u64;
        }
        let mut s = String::new();
        s.push_str(&format!("Archive: {}\n", archive.display()));
        s.push_str(&format!(
            "Format: CAT {}.{}   features 0x{:08x}\n",
            a.version().0,
            a.version().1,
            a.features()
        ));
        s.push_str(&format!(
            "Members: {} ({} files, {} folders, {} links)\n",
            view.rows.len(),
            view.files,
            view.dirs,
            view.links
        ));
        s.push_str(&format!(
            "Size: {} bytes   packed: {} bytes   saved: {}\n",
            crate::fmt::group(view.size_bytes),
            crate::fmt::group(view.packed_bytes),
            view.ratio_text()
        ));
        s.push_str(&format!(
            "File on disk: {} bytes   blocks: {}\n",
            crate::fmt::group(view.archive_bytes),
            view.blocks
        ));
        if !codecs.is_empty() {
            s.push_str("\nBlocks by codec:\n");
            for (codec, (n, bytes)) in &codecs {
                s.push_str(&format!(
                    "  codec {codec}: {n} blocks, {} bytes\n",
                    crate::fmt::group(*bytes)
                ));
            }
        }
        match a.recovery_map() {
            Ok(groups) if !groups.is_empty() => {
                s.push_str(&format!("\nRecovery: {} group(s)\n", groups.len()));
                for g in &groups {
                    s.push_str(&format!(
                        "  blocks {}..{} ({}), parity {} bytes\n",
                        g.first_block,
                        g.first_block as u64 + g.count as u64,
                        g.count,
                        crate::fmt::group(g.parity.len() as u64)
                    ));
                }
            }
            Ok(_) => s.push_str("\nRecovery: none (no parity records)\n"),
            Err(e) => s.push_str(&format!("\nRecovery: unreadable ({e})\n")),
        }
        Outcome::Info(s)
    })
}

// ---------------------------------------------------------------- find

/// Members whose name matches `pattern` (`*` and `?`, case-insensitive).
pub fn find(archive: PathBuf, pattern: String, sink: Sink, cancel: Cancel) -> Handle {
    job::spawn("Find", sink, cancel.clone(), move |ctx| {
        ctx.phase(format!("Finding {pattern}"));
        let a = match Archive::open(&archive) {
            Ok(a) => a,
            Err(e) => return Outcome::Failed(error::describe(Doing::Open, &e)),
        };
        let hits: Vec<String> = a
            .entries()
            .iter()
            .filter(|e| wildcard_match(&pattern, &e.path))
            .map(|e| e.path.clone())
            .collect();
        ctx.log(format!("find {pattern}: {} matches", hits.len()));
        Outcome::Found(hits)
    })
}

/// `*` and `?` over a name, case-insensitively, iterative so a hostile pattern
/// cannot blow the stack.
pub fn wildcard_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let n: Vec<char> = name.to_lowercase().chars().collect();
    let (mut pi, mut ni) = (0usize, 0usize);
    let (mut star, mut resume) = (None::<usize>, 0usize);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            resume = ni;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            resume += 1;
            ni = resume;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards_do_what_a_person_expects() {
        assert!(wildcard_match("*.rs", "src/main.rs"));
        assert!(wildcard_match("SRC/*.RS", "src/lib.rs"));
        assert!(wildcard_match("a?c", "abc"));
        assert!(!wildcard_match("a?c", "ac"));
        assert!(wildcard_match("*", "anything"));
        assert!(wildcard_match("*x*", "axbxc"));
        assert!(!wildcard_match("*.rs", "main.txt"));
        assert!(wildcard_match("src/*", "src/a/b"));
    }

    fn r(name: &str, size: u64, block: u64) -> Row {
        Row {
            index: 0,
            name: name.into(),
            kind: EntryKind::File,
            size: Some(size),
            packed: Some(1),
            packed_is_estimate: false,
            mtime: 0,
            first_block: block,
        }
    }

    #[test]
    fn chunks_keep_a_blocks_members_together() {
        let rows = vec![r("a", 10, 0), r("b", 10, 0), r("c", 10, 1), r("d", 10, 5)];
        let one = chunk_by_block(&rows, 1);
        assert_eq!(one.len(), 3, "blocks 0, 1 and 5 are three chunks");
        assert_eq!(one[0].len(), 2, "both members of block 0 stay together");
        let four = chunk_by_block(&rows, 4);
        assert_eq!(four.len(), 2, "blocks 0..4 and 5..");
        assert_eq!(blocks_of(&rows[..2]), 1);
        assert_eq!(blocks_of(&rows), 3);
    }

    #[test]
    fn staging_names_are_siblings_and_marked() {
        let dest = Path::new("/tmp/out.catzip");
        let part = staging_file(dest);
        assert_eq!(part.parent(), dest.parent());
        assert!(part
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with(STAGING_PREFIX));
        assert!(part
            .file_name()
            .unwrap()
            .to_string_lossy()
            .ends_with("out.catzip"));
    }

    #[test]
    fn the_library_options_carry_every_switch() {
        let o = AddOptions {
            profile: ProfileChoice::Max,
            threads: 3,
            memory: 1 << 30,
            pool_memory: Some(2 << 30),
            dedupe: false,
            words: true,
            recovery: Some(8),
            block_size: Some(1 << 20),
        };
        let l = o.to_library();
        assert_eq!(l.profile, catformat::Profile::Max);
        assert_eq!(l.threads, 3);
        assert_eq!(l.memory, 1 << 30);
        assert_eq!(l.pool_memory, Some(2 << 30));
        assert!(!l.dedupe);
        assert!(l.words);
        assert_eq!(l.recovery, Some(8));
        assert_eq!(l.block_size, Some(1 << 20));
        // The gate cannot be zero or negative.
        let o2 = AddOptions {
            threads: 0,
            memory: 0,
            ..AddOptions::default()
        };
        assert_eq!(o2.to_library().threads, 1);
        assert!(o2.to_library().memory >= 1 << 20);
    }
}
