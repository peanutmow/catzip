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
use crate::codec::{self, Profile};
use crate::error::{Error, Result};
use crate::varint::write_varint;
use crate::xxh64::Xxh64;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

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
    pub memory: u64,
    pub dedupe: bool,
    /// `Some(0)` means store only; the CLI maps other levels to a profile.
    pub level: Option<u32>,
    /// Blocks per recovery group. `Some(n)` writes one XOR parity record per n
    /// blocks, so any single 16 KiB shard of that group can be rebuilt by
    /// `Archive::repair`. The record is a skippable one, so an archive carrying
    /// parity is still an ordinary v1.0 archive to every other reader.
    pub recovery: Option<u32>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            profile: Profile::Balanced,
            block_size: None,
            blocks: None,
            threads: std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .min(16),
            memory: 4 << 30,
            dedupe: true,
            level: None,
            recovery: None,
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
}

struct Scanned {
    disk: PathBuf,
    stored: String,
    kind: EntryKind,
    size: u64,
    mode: u32,
    mtime: i64,
    link: String,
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

fn walk(root: &Path, stored: String, out: &mut Vec<Scanned>, skip: &Path) -> Result<()> {
    let md = fs::symlink_metadata(root)
        .map_err(|e| Error::Io(format!("stat {}: {e}", root.display())))?;
    let ft = md.file_type();
    if ft.is_symlink() {
        let target = fs::read_link(root)
            .map_err(|e| Error::Io(format!("readlink {}: {e}", root.display())))?;
        let link = target
            .to_str()
            .ok_or(Error::InvalidInput("symlink target is not UTF-8"))?
            .to_string();
        out.push(Scanned {
            disk: root.to_path_buf(),
            stored,
            kind: EntryKind::Symlink,
            size: 0,
            mode: mode_of(&md),
            mtime: mtime_of(&md),
            link,
        });
        return Ok(());
    }
    if ft.is_dir() {
        out.push(Scanned {
            disk: root.to_path_buf(),
            stored: stored.clone(),
            kind: EntryKind::Dir,
            size: 0,
            mode: mode_of(&md),
            mtime: mtime_of(&md),
            link: String::new(),
        });
        let mut items: Vec<(String, PathBuf)> = Vec::new();
        for item in fs::read_dir(root)
            .map_err(|e| Error::Io(format!("read_dir {}: {e}", root.display())))?
        {
            let item = item.map_err(|e| Error::Io(format!("read_dir: {e}")))?;
            let name = item
                .file_name()
                .into_string()
                .map_err(|_| Error::InvalidInput("file name is not UTF-8"))?;
            items.push((name, item.path()));
        }
        items.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, path) in items {
            if path == skip {
                continue;
            }
            let child_stored = format!("{stored}/{name}");
            walk(&path, child_stored, out, skip)?;
        }
        return Ok(());
    }
    if !ft.is_file() {
        return Err(Error::InvalidInput(
            "unsupported file type (device or socket)",
        ));
    }
    out.push(Scanned {
        disk: root.to_path_buf(),
        stored,
        kind: EntryKind::File,
        size: md.len(),
        mode: mode_of(&md),
        mtime: mtime_of(&md),
        link: String::new(),
    });
    Ok(())
}

fn hash_file(path: &Path) -> Result<u64> {
    hash_file_probed(path, None)
}

/// Hash a file, optionally feeding at most `take` bytes of it into the shape
/// probe. The digest always covers the whole file.
fn hash_file_probed(path: &Path, probe: Option<(&mut DupProbe, u64)>) -> Result<u64> {
    let mut f = File::open(path).map_err(|e| Error::Io(format!("open {}: {e}", path.display())))?;
    let mut h = Xxh64::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut probe = probe;
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| Error::Io(format!("read {}: {e}", path.display())))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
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

/// Read up to `cap` bytes of the files that will be encoded and report how much
/// of it repeats at a distance of at least 4 MiB.

fn encode_window(
    blocks: &[(u32, Vec<u8>)],
    first_index: u32,
    profile: Profile,
    threads: usize,
    tail: Option<&[u8]>,
) -> Vec<codec::Encoded> {
    let n = blocks.len();
    if n == 0 {
        return Vec::new();
    }
    // The history of block i is the raw content of block i-1: inside the window
    // that is the previous item, and for the first item it is the last block of
    // the previous window. Only the max lane is allowed to spend it.
    let history_for = |i: usize| -> Option<(u32, &[u8])> {
        if !matches!(profile, Profile::Max | Profile::Mid | Profile::Ultra) {
            return None;
        }
        if i == 0 {
            return tail
                .filter(|t| !t.is_empty())
                .and_then(|t| first_index.checked_sub(1).map(|id| (id, t)));
        }
        Some((first_index + i as u32 - 1, blocks[i - 1].1.as_slice()))
    };
    if threads <= 1 || n == 1 {
        return blocks
            .iter()
            .enumerate()
            .map(|(i, (_, b))| codec::encode_with_history(b, profile, history_for(i)))
            .collect();
    }
    let next = AtomicUsize::new(0);
    let slots: Mutex<Vec<Option<codec::Encoded>>> = Mutex::new((0..n).map(|_| None).collect());
    std::thread::scope(|s| {
        for _ in 0..threads.min(n) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= n {
                    break;
                }
                let enc = codec::encode_with_history(&blocks[i].1, profile, history_for(i));
                slots.lock().unwrap()[i] = Some(enc);
            });
        }
    });
    slots
        .into_inner()
        .unwrap()
        .into_iter()
        .map(|o| o.unwrap())
        .collect()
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

impl Write for Sink<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Sink::File(f) => f.write(buf),
            Sink::Stream(w) => w.write(buf),
        }
    }
    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        match self {
            Sink::File(f) => f.write_all(buf),
            Sink::Stream(w) => w.write_all(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Sink::File(f) => f.flush(),
            Sink::Stream(w) => w.flush(),
        }
    }
}

struct DataWriter<'a> {
    w: BufWriter<Sink<'a>>,
    pos: u64,
    blocks: Vec<BlockDesc>,
    per_codec: [usize; 5],
    /// Raw bytes of the last block written, the history candidate for the first
    /// block of the next window.
    history_tail: Vec<u8>,
    /// True once any block referenced its predecessor, so the header has to
    /// declare the feature.
    used_history: bool,
    /// A block went out as codec 4, so the header must name the `PQ` feature.
    used_pq: bool,
    /// Recovery group size, if parity is being written.
    rec_group: Option<u32>,
    /// One parity shard: every 16 KiB shard of the group XORed together.
    parity: Vec<u8>,
    /// Payload bytes seen in the current group, for shard alignment.
    group_bytes: u64,
    group_first: u32,
    group_count: u32,
    group_index: u32,
}

impl<'a> DataWriter<'a> {
    /// Rewrite the header so it declares the history feature, once any block has
    /// actually used one. The header is written before the blocks (metadata comes
    /// first), so the bit can only be set afterwards; the write is at offset 0 and
    /// the file is seekable, and the header checksum is recomputed.
    fn patch_header_features(&mut self) -> Result<()> {
        if !self.used_history && !self.used_pq {
            return Ok(());
        }
        let mut required = features::NONE;
        // Never drop the metadata version while adding a feature bit.
        let mut minor = format::VERSION_MINOR_COMPACT;
        if self.used_history {
            required |= features::HISTORY;
            minor = minor.max(format::VERSION_MINOR_HISTORY);
        }
        if self.used_pq {
            required |= features::PQ;
            minor = minor.max(format::VERSION_MINOR_PQ);
        }
        self.w.flush().map_err(io)?;
        let header = format::Header {
            major: format::VERSION_MAJOR,
            minor,
            required_features: required,
            header_bytes: format::HEADER_BYTES as u32,
        };
        let end = self.pos;
        match self.w.get_mut() {
            Sink::File(f) => {
                f.seek(SeekFrom::Start(0))
                    .map_err(|e| Error::Io(format!("seek: {e}")))?;
                f.write_all(&header.encode()).map_err(io)?;
                f.seek(SeekFrom::Start(end))
                    .map_err(|e| Error::Io(format!("seek: {e}")))?;
            }
            // A stream declared them already, because it had to.
            Sink::Stream(_) => {}
        }
        Ok(())
    }

    /// XOR one block payload into this group's parity shard, and close the group
    /// when it holds enough blocks.
    ///
    /// The group's payloads are treated as one stream chopped into [`REC_SHARD`]
    /// byte shards, all XORed into a single 16 KiB line. That keeps the cost one
    /// shard per group whatever the blocks weigh, instead of one whole block -
    /// stored payloads vary a lot in size, and padding parity to the largest one
    /// is what makes a whole-block scheme expensive on small archives.
    fn parity_add(&mut self, payload: &[u8]) -> Result<()> {
        let group = match self.rec_group {
            Some(n) => n,
            None => return Ok(()),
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
        if self.group_count >= group {
            self.write_parity()?;
        }
        Ok(())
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
        self.w.write_all(&rec).map_err(io)?;
        self.pos += rec.len() as u64;
        self.group_index += 1;
        self.group_count = 0;
        self.group_bytes = 0;
        self.parity.clear();
        Ok(())
    }

    fn flush_window(&mut self, pending: &mut Vec<(u32, Vec<u8>)>, opts: &Options, threads: usize) -> Result<()> {
        if pending.is_empty() {
            return Ok(());
        }
        let items = std::mem::take(pending);
        let first_index = self.blocks.len() as u32;
        let tail = if self.history_tail.is_empty() {
            None
        } else {
            Some(self.history_tail.as_slice())
        };
        let encoded = encode_window(&items, first_index, opts.profile, threads, tail);
        for ((raw_len, raw), enc) in items.into_iter().zip(encoded.into_iter()) {
            self.history_tail = if matches!(opts.profile, Profile::Max | Profile::Mid | Profile::Ultra) {
                raw
            } else {
                Vec::new()
            };
            let stored_len = enc.payload.len() as u32;
            let index = self.blocks.len() as u32;
            let h = format::BlockHeader {
                block_index: index,
                raw_len,
                stored_len,
                codec: enc.codec,
                filter: enc.filter,
                flags: if enc.history {
                    format::BLOCK_FLAG_HISTORY
                } else {
                    0
                },
                stored_digest: codec::stored_digest(&enc.payload),
            };
            let hb = h.encode();
            let mut rec = Vec::with_capacity(1 + 10 + 32);
            format::record_header(kinds::BLOCK, hb.len() + enc.payload.len(), &mut rec);
            let header_off = self.pos + rec.len() as u64;
            rec.extend_from_slice(&hb);
            rec.extend_from_slice(&enc.payload);
            self.w.write_all(&rec).map_err(io)?;
            self.parity_add(&enc.payload)?;
            self.blocks.push(BlockDesc {
                record_offset: header_off,
                raw_len,
                stored_len,
                codec: enc.codec,
                filter: enc.filter,
            });
            self.pos += rec.len() as u64;
            self.per_codec[enc.codec as usize] += 1;
            if enc.history {
                self.used_history = true;
            }
            if enc.codec == crate::codec::CODEC_PQ {
                self.used_pq = true;
            }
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

/// Create `archive` from `inputs`. Returns what was written and how long it took.
pub fn create(archive: &Path, inputs: &[PathBuf], opts: &Options) -> Result<Summary> {
    let mut f = File::create(archive)
        .map_err(|e| Error::Io(format!("create {}: {e}", archive.display())))?;
    write_archive(Sink::File(&mut f), Some(archive), inputs, opts)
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
    write_archive(Sink::Stream(Box::new(out)), None, inputs, opts)
}

fn write_archive(
    sink: Sink<'_>,
    archive: Option<&Path>,
    inputs: &[PathBuf],
    opts: &Options,
) -> Result<Summary> {
    let t0 = Instant::now();
    if inputs.is_empty() {
        return Err(Error::InvalidInput("no input paths"));
    }
    let streaming = archive.is_none();
    let archive_abs = match archive {
        Some(p) if p.exists() => fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()),
        Some(p) => p.to_path_buf(),
        // Nothing was created, so nothing in the input tree can be the output.
        None => PathBuf::new(),
    };

    let mut scanned: Vec<Scanned> = Vec::new();
    for input in inputs {
        let name = input
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or(Error::InvalidInput("input path has no file name component"))?
            .to_string();
        walk(input, name, &mut scanned, &archive_abs)?;
    }

    // Normalize and reject duplicates early: two members with one name would make
    // extraction order-dependent.
    let mut seen: HashMap<String, usize> = HashMap::new();
    for (i, s) in scanned.iter_mut().enumerate() {
        s.stored = pathsafe::normalize_stored(&s.stored)?;
        if seen.insert(s.stored.clone(), i).is_some() {
            return Err(Error::InvalidInput("duplicate member path"));
        }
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
    let want_probe = opts.block_size.is_none()
        && opts.blocks.is_none()
        && opts.level.is_none()
        && matches!(opts.profile, Profile::Max | Profile::Mid | Profile::Ultra);
    let mut file_digests: Vec<u64> = vec![0u64; scanned.len()];
    // The digest pass reads every input byte before any block is encoded. It is
    // one hash per file with no shared state, so it shards cleanly - and it is the
    // whole cost of a `fast` pack on a tree of small files. The probe path below
    // stays serial on purpose: `DupProbe` sees files in order and its rolling
    // state decides per-file blocks and series detection, so reordering it would
    // change ratios.
    if !want_probe && scanned.len() > 1 {
        let n = opts.threads.max(1).min(scanned.len());
        let chunk = scanned.len().div_ceil(n).max(1);
        let err: Mutex<Option<Error>> = Mutex::new(None);
        std::thread::scope(|s| {
            for (dchunk, schunk) in file_digests
                .chunks_mut(chunk)
                .zip(scanned.chunks(chunk))
            {
                let err = &err;
                s.spawn(move || {
                    for (d, sf) in dchunk.iter_mut().zip(schunk.iter()) {
                        if sf.kind != EntryKind::File {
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
        if let Some(e) = err.into_inner().unwrap() {
            return Err(e);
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
                let take = (budget as usize).min(s.size as usize).max(1);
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
    let (most_copied_pm, mixed_content) = most_copied_pm;

    // A version series is several large files of exactly the same size, and at
    // least one of them mostly copying an earlier file. Same size says "fixed-size
    // snapshot of one document" (a CSV dump, a table, a disk image); the coverage
    // guard keeps two unrelated equal-sized blobs from qualifying. Both halves are
    // free: the sizes are already known, the coverage comes out of the hash pass.
    let mut big_sizes: HashMap<u64, u32> = HashMap::new();
    for s in &scanned {
        if s.kind == EntryKind::File && s.size >= 4 << 20 {
            *big_sizes.entry(s.size).or_insert(0) += 1;
        }
    }
    let series_len = big_sizes.values().copied().max().unwrap_or(0);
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
    let auto_block = !matches!(opts.block_size, Some(_))
        && opts.blocks.is_none()
        && opts.level.is_none();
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
    let speed_floor = match opts.profile {
        Profile::Fast => 1 << 20,
        Profile::Balanced => 2 << 20,
        Profile::Mid | Profile::Max => 8 << 20,
        _ => usize::MAX,
    };
    let thread_sized = if auto_block && speed_floor != usize::MAX {
        let target = (opts.threads.max(1) as u64).max(1);
        ((total_bytes / target) as usize).max(speed_floor)
    } else {
        usize::MAX
    };
    let block_size = match opts.blocks {
        // `--blocks N`: the smallest block that still yields N of them.
        Some(n) if n > 0 => {
            let n = n as u64;
            ((total_bytes + n - 1) / n).max(1) as usize
        }
        _ => opts
            .block_size
            .unwrap_or_else(|| match opts.level {
                Some(0) => 4 << 20,
                Some(1..=3) => 1 << 20,
                Some(8..=9) => 8 << 20,
                _ => opts.profile.block_size().min(thread_sized),
            }),
    }
    .clamp(64 << 10, format::MAX_BLOCK_RAW as usize);

    // ---- plan -------------------------------------------------------------
    let mut entries: Vec<Entry> = Vec::with_capacity(scanned.len());
    let mut digests: Vec<u64> = Vec::with_capacity(scanned.len());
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
    let per_file = mixed_content
        && scanned.len() <= 64
        && opts.block_size.is_none()
        && opts.blocks.is_none()
        && opts.level.is_none()
        && matches!(opts.profile, Profile::Max | Profile::Mid | Profile::Ultra);
    let large_align =
        version_series && opts.block_size.is_none() && opts.blocks.is_none() && opts.level.is_none();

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
        };
        let mut digest = 0u64;
        let align = per_file || (large_align && s.size >= 4 << 20);
        if s.kind == EntryKind::File {
            digest = file_digests[entries.len()];
            if s.size > 0 {
                if opts.dedupe {
                    if let Some(&prev) = dedupe_map.get(&(s.size, digest)) {
                        let p = &entries[prev];
                        e.first_block = p.first_block;
                        e.first_offset = p.first_offset;
                        e.dedup = true;
                        dedup_saved += s.size;
                    } else {
                        dedupe_map.insert((s.size, digest), entries.len());
                        allocate(&mut e, s.size, &mut block_raw, &mut cur, block_size, align);
                    }
                } else {
                    allocate(&mut e, s.size, &mut block_raw, &mut cur, block_size, align);
                }
            }
        }
        e.digest = digest;
        digests.push(digest);
        entries.push(e);
    }
    if cur > 0 {
        block_raw.push(cur as u32);
    }

    // ---- metadata ---------------------------------------------------------
    let mut w = BufWriter::with_capacity(1 << 20, sink);
    // A stream declares now what a file can patch later (see `create_stream`).
    let (head_minor, head_features) = if streaming {
        let mut feats = features::NONE;
        // 1.3: the metadata uses the front-coded entry record below, so the minor
        // version has to say so even for a stream that cannot be patched later.
        let mut minor = format::VERSION_MINOR_COMPACT;
        if matches!(opts.profile, Profile::Max | Profile::Mid | Profile::Ultra) {
            feats |= features::HISTORY;
            minor = minor.max(format::VERSION_MINOR_HISTORY);
        }
        if matches!(opts.profile, Profile::Ultra) {
            feats |= features::PQ;
            minor = minor.max(format::VERSION_MINOR_PQ);
        }
        (minor, feats)
    } else {
        (format::VERSION_MINOR_COMPACT, features::NONE)
    };
    let header = format::Header {
        major: format::VERSION_MAJOR,
        minor: head_minor,
        required_features: head_features,
        header_bytes: format::HEADER_BYTES as u32,
    };
    w.write_all(&header.encode()).map_err(io)?;
    let meta_off = format::HEADER_BYTES as u64;
    let mut meta = Vec::new();
    // Front-coded against the predecessor: adjacent entries share a directory and
    // usually a timestamp. On a 1723-file corpus the old fixed-width mtime and mode
    // alone were 22 KB of a 2.77 MB archive.
    let mut prev_path = String::new();
    let mut prev_mtime = 0i64;
    for e in &entries {
        let mut body = Vec::new();
        e.encode_compact(&mut body, &prev_path, prev_mtime);
        format::record_header(kinds::ENTRY_COMPACT, body.len(), &mut meta);
        meta.extend_from_slice(&body);
        prev_path.clear();
        prev_path.push_str(&e.path);
        prev_mtime = e.mtime;
    }
    let mut end = Vec::new();
    write_varint(&mut end, entries.len() as u64);
    // The metadata has no per-record checksum, so one digest over the whole
    // region is what makes a flipped path or length fail at open instead of at
    // extraction. It covers every byte before this record.
    end.extend_from_slice(&crate::xxh64::xxh64(&meta).to_le_bytes());
    format::record_header(kinds::META_END, end.len(), &mut meta);
    meta.extend_from_slice(&end);
    w.write_all(&meta).map_err(io)?;
    let meta_len = meta.len() as u64;
    let pos = meta_off + meta_len;

    // ---- data -------------------------------------------------------------
    let threads = opts.threads.max(1);
    // Bytes of encoder state per input byte, measured by the engines: the LZ
    // finder's tables dominate (the original engine: 34 B/input byte at level >= 8), and CM adds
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
    let per_block: usize = match opts.profile {
        Profile::Fast => block_size * 4 + (1 << 20),
        Profile::Balanced => block_size * 36 + (1 << 20),
        // `Ultra` pays the CM lane's charge here and the PAQ lane's per block, only for
        // the blocks that will actually run it (`codec::pq_block_memory`, below). Charging
        // 512 MiB to every block of the profile instead would size this window at one and
        // run silesia - where the lane never fires - 37 % slower for an identical archive.
        Profile::Ultra | Profile::Max | Profile::Mid => (136 << 20) + block_size * 2,
    };
    let by_memory = (opts.memory as usize / per_block.max(1)).max(1);
    let window = threads.saturating_mul(2).min(by_memory).max(1);

    let mut dw = DataWriter {
        w,
        pos,
        history_tail: Vec::new(),
        used_history: false,
        used_pq: false,
        rec_group: opts.recovery,
        parity: Vec::new(),
        group_bytes: 0,
        group_first: 0,
        group_count: 0,
        group_index: 0,
        blocks: Vec::with_capacity(block_raw.len()),
        per_codec: [0; 5],
    };
    let mut pending: Vec<(u32, Vec<u8>)> = Vec::with_capacity(window);
    // What the blocks already in `pending` will allocate, so the budget below bounds real
    // memory rather than an average: the PAQ lane's 512 MiB per prose block is charged to
    // the blocks that will use it and to nothing else.
    let mut pending_mem: u64 = 0;
    let mut buf: Vec<u8> = Vec::with_capacity(block_size);
    let mut block_id = 0usize;
    let mut chunk = vec![0u8; 1 << 20];

    for (idx, s) in scanned.iter().enumerate() {
        let e = &entries[idx];
        if s.kind != EntryKind::File || e.dedup || e.size == 0 {
            continue;
        }
        let mut fh = File::open(&s.disk)
            .map_err(|err| Error::Io(format!("open {}: {err}", s.disk.display())))?;
        let mut hasher = Xxh64::new();
        loop {
            let n = fh
                .read(&mut chunk)
                .map_err(|err| Error::Io(format!("read {}: {err}", s.disk.display())))?;
            if n == 0 {
                break;
            }
            hasher.update(&chunk[..n]);
            let mut part = &chunk[..n];
            while !part.is_empty() {
                let target = block_raw[block_id] as usize;
                let space = target - buf.len();
                let take = space.min(part.len());
                buf.extend_from_slice(&part[..take]);
                part = &part[take..];
                if buf.len() == target {
                    let mut estimate = per_block as u64;
                    let pq = crate::codec::pq_block_memory(opts.profile, target);
                    if pq > 0 && crate::codec::prose_like(&buf) {
                        estimate = pq + (target as u64) * 3;
                    }
                    if !pending.is_empty()
                        && (pending_mem + estimate > opts.memory || pending.len() >= window)
                    {
                        dw.flush_window(&mut pending, opts, threads)?;
                        pending_mem = 0;
                    }
                    pending.push((target as u32, std::mem::take(&mut buf)));
                    pending_mem += estimate;
                    buf.reserve(block_size);
                    block_id += 1;
                }
            }
        }
        if hasher.digest() != e.digest {
            return Err(Error::Io(format!(
                "{} changed while packing (digest mismatch)",
                s.disk.display()
            )));
        }
    }
    dw.flush_window(&mut pending, opts, threads)?;
    dw.patch_header_features()?;
    if !buf.is_empty() || block_id != block_raw.len() {
        return Err(Error::Io(
            "internal: block plan and data pass disagree".into(),
        ));
    }

    // ---- index ------------------------------------------------------------
    dw.write_parity()?;
    let per_codec = dw.per_codec;
    let blocks_written = dw.blocks;
    let mut w = dw.w;
    let index = Index {
        blocks: blocks_written,
        digests,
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
    let archive_bytes = match archive {
        Some(p) => fs::metadata(p)
            .map_err(|e| Error::Io(format!("stat archive: {e}")))?
            .len(),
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
    })
}

fn io(e: std::io::Error) -> Error {
    Error::Io(format!("write: {e}"))
}

#[cfg(test)]
mod dup_probe_tests {
    use super::DupProbe;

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
}
