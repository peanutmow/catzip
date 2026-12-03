//! Archive reader: list from metadata, verify from the index, extract block by
//! block without ever materializing a second copy of the archive.
//!
//! Every block is checked (header CRC, block index, stored XXH64) *before* the
//! decoder is allowed to run, and every entry is checked against its content
//! digest at the end. A damaged archive never yields silently wrong bytes.

use crate::archive::entry::{Entry, EntryKind};
use crate::archive::format::{self, kinds};
use crate::archive::index::Index;
use crate::archive::pathsafe;
use crate::codec;
use crate::error::{Error, Result};
use crate::xxh64::Xxh64;
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// How many blocks a single history chain may span. A chain is always walked one
/// block at a time, so this only bounds the work a forged archive can ask for.
const MAX_HISTORY_CHAIN: usize = 1 << 16;

/// Decoder memory budget for blocks in flight, in bytes.
///
/// A CM block declares its own table size (up to 2^27 counters, 256 MiB), so a
/// 24-thread extraction of 32 MiB blocks would ask for 6 GiB if it decoded one block
/// per thread. Concurrency is capped by declared memory instead of by threads alone.
const DECODE_BUDGET: u64 = 2 << 30;

/// The budget in effect for one call: the default unless the caller raised it.
/// Only extraction can raise it, because only the caller knows how much memory the
/// machine has.
#[derive(Debug, Clone, Copy)]
pub struct DecodeBudget(pub u64);

impl Default for DecodeBudget {
    fn default() -> Self {
        DecodeBudget(DECODE_BUDGET)
    }
}
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

pub struct Archive {
    path: PathBuf,
    /// Decoder memory the caller allows in flight. `cat extract --memory` raises
    /// it; the default keeps a 24-thread extraction of 256 MiB `ultra` blocks from
    /// asking for 6 GiB.
    budget: DecodeBudget,
    header: format::Header,
    footer: format::Footer,
    index: Index,
    entries: Vec<Entry>,
    /// Prefix sums of raw block lengths.
    starts: Vec<u64>,
}

/// What [`Archive::verify_stored`] checked. Deliberately reports no entries or
/// bytes of content: nothing was decoded, so nothing about the content was proved.
#[derive(Debug, Default, Clone)]
pub struct StoredReport {
    pub blocks: usize,
    /// Payload bytes hashed (the compressed side of the archive).
    pub payload_bytes: u64,
    pub seconds: f64,
}

/// One XOR parity group, as the recovery record describes it.
#[derive(Debug, Clone)]
pub struct RecoveryGroup {
    /// Index of the first block this group covers.
    pub first_block: u32,
    /// How many consecutive blocks it covers.
    pub count: u32,
    /// XOR of their stored payloads, zero-padded to the longest.
    pub parity: Vec<u8>,
}

/// What [`Archive::repair`] found and did.
#[derive(Debug, Default, Clone)]
pub struct RepairReport {
    /// Block indices whose stored payload failed its digest.
    pub damaged: Vec<usize>,
    /// Blocks rebuilt from parity.
    pub fixed: Vec<usize>,
    /// Blocks that no group can rebuild: no parity, or two bad blocks in one group.
    pub unfixable: Vec<usize>,
    /// Parity bytes carried by the archive.
    pub parity_bytes: u64,
    /// The repaired archive was reopened and every stored digest checked.
    pub verified: bool,
    pub seconds: f64,
}

/// Remembers which directories this extraction has already created, so a tree of
/// thousands of files pays for its hundred directories and not once per file.
#[derive(Default)]
struct DirCache {
    made: std::collections::HashSet<PathBuf>,
}

impl DirCache {
    fn ensure(&mut self, path: &Path) -> Result<()> {
        if self.made.contains(path) {
            return Ok(());
        }
        fs::create_dir_all(path).map_err(|e| Error::Io(format!("mkdir: {e}")))?;
        self.made.insert(path.to_path_buf());
        Ok(())
    }
}

#[derive(Debug, Default, Clone)]
pub struct ExtractReport {
    pub entries: usize,
    pub files: usize,
    pub dirs: usize,
    pub symlinks: usize,
    pub bytes: u64,
    pub blocks_decoded: usize,
    pub blocks_read: usize,
    pub seconds: f64,
    pub verified: bool,
    /// Blocks that were stored because they were incompressible.
    pub stored_blocks: usize,
}

impl Archive {
    pub fn open(path: &Path) -> Result<Self> {
        let mut f = File::open(path)
            .map_err(|e| Error::Io(format!("open {}: {e}", path.display())))?;
        let len = f
            .metadata()
            .map_err(|e| Error::Io(format!("stat {}: {e}", path.display())))?
            .len();
        if len < (format::HEADER_BYTES + format::FOOTER_BYTES) as u64 {
            return Err(Error::Truncated);
        }
        let mut hb = [0u8; format::HEADER_BYTES];
        f.read_exact(&mut hb).map_err(|_| Error::Truncated)?;
        let header = format::Header::parse(&hb)?;

        f.seek(SeekFrom::End(-(format::FOOTER_BYTES as i64)))
            .map_err(|e| Error::Io(format!("seek: {e}")))?;
        let mut fb = [0u8; format::FOOTER_BYTES];
        f.read_exact(&mut fb).map_err(|_| Error::Truncated)?;
        let footer = format::Footer::parse(&fb)?;
        if footer.total_len != len {
            return Err(Error::Corrupt("archive length does not match footer"));
        }
        if footer.meta_len > format::MAX_META_BYTES || footer.index_len > format::MAX_INDEX_BYTES {
            return Err(Error::Corrupt("metadata or index too large"));
        }
        let end_meta = footer
            .meta_off
            .checked_add(footer.meta_len)
            .ok_or(Error::Corrupt("metadata span overflow"))?;
        let end_index = footer
            .index_off
            .checked_add(footer.index_len)
            .ok_or(Error::Corrupt("index span overflow"))?;
        if end_meta > len || end_index > len || footer.meta_off < format::HEADER_BYTES as u64 {
            return Err(Error::Corrupt("metadata or index outside the file"));
        }
        if header.minor > format::VERSION_MINOR_COMPACT {
            // A newer minor version may add skippable records; only an unknown
            // required feature (checked in Header::parse) is fatal.
        }

        // index record
        f.seek(SeekFrom::Start(footer.index_off))
            .map_err(|e| Error::Io(format!("seek: {e}")))?;
        let mut ib = vec![0u8; footer.index_len as usize];
        f.read_exact(&mut ib).map_err(|_| Error::Truncated)?;
        let mut q = 0usize;
        let (kind, rlen, rstart) = format::record_at(&ib, &mut q)?;
        if kind != kinds::INDEX {
            return Err(Error::Corrupt("index record has the wrong kind"));
        }
        let index = Index::decode(&ib[rstart..rstart + rlen])?;
        if index.digests.len() as u64 != footer.entry_count {
            return Err(Error::Corrupt("index digest count does not match footer"));
        }
        if index.blocks.len() as u64 != footer.block_count {
            return Err(Error::Corrupt("index block count does not match footer"));
        }

        // metadata
        f.seek(SeekFrom::Start(footer.meta_off))
            .map_err(|e| Error::Io(format!("seek: {e}")))?;
        let mut mb = vec![0u8; footer.meta_len as usize];
        f.read_exact(&mut mb).map_err(|_| Error::Truncated)?;
        let mut entries: Vec<Entry> = Vec::new();
        // 1.3 entries are coded against their predecessor, so the walk carries it.
        let mut prev_path = String::new();
        let mut prev_mtime = 0i64;
        let mut pos = 0usize;
        let mut saw_end = false;
        while pos < mb.len() {
            let meta_record_start = pos;
            let (kind, len, start) = format::record_at(&mb, &mut pos)?;
            match kind {
                kinds::ENTRY => {
                    let e = Entry::decode(&mb[start..start + len])?;
                    prev_path.clear();
                    prev_path.push_str(&e.path);
                    prev_mtime = e.mtime;
                    entries.push(e);
                }
                kinds::ENTRY_COMPACT => {
                    let e = Entry::decode_compact(&mb[start..start + len], &prev_path, prev_mtime)?;
                    prev_path.clear();
                    prev_path.push_str(&e.path);
                    prev_mtime = e.mtime;
                    entries.push(e);
                }
                kinds::META_END => {
                    let mut q = start;
                    let count = crate::varint::read_varint(&mb, &mut q)?;
                    if count != footer.entry_count {
                        return Err(Error::Corrupt("metadata end count mismatch"));
                    }
                    let want = u64::from_le_bytes(
                        mb.get(q..q + 8).ok_or(Error::Truncated)?.try_into().unwrap(),
                    );
                    if crate::xxh64::xxh64(&mb[..meta_record_start]) != want {
                        return Err(Error::Corrupt("metadata checksum mismatch"));
                    }
                    saw_end = true;
                    break;
                }
                k if k >= 0x80 => { /* skippable */ }
                _ => return Err(Error::Unsupported("unknown required metadata record")),
            }
        }
        if !saw_end {
            return Err(Error::Corrupt("metadata has no end record"));
        }
        if entries.len() as u64 != footer.entry_count {
            return Err(Error::Corrupt("metadata entry count does not match footer"));
        }
        if entries.len() as u64 > format::MAX_ENTRIES {
            return Err(Error::Corrupt("too many entries"));
        }
        let starts = index.block_starts();
        for (i, e) in entries.iter_mut().enumerate() {
            pathsafe::validate_for_extract(&e.path)?;
            e.digest = index.digests[i];
            if e.kind == EntryKind::File && e.size > 0 {
                if e.first_block >= index.blocks.len() as u64 {
                    return Err(Error::Corrupt("entry points past the last block"));
                }
                let start = starts
                    .get(e.first_block as usize)
                    .copied()
                    .ok_or(Error::Corrupt("entry block out of range"))?;
                start
                    .checked_add(e.first_offset)
                    .and_then(|s| s.checked_add(e.size))
                    .ok_or(Error::Corrupt("entry span overflow"))?;
            }
        }
        let total_raw = *starts.last().unwrap_or(&0);
        for e in &entries {
            if e.kind == EntryKind::File && e.size > 0 {
                let s = starts[e.first_block as usize] + e.first_offset;
                if s + e.size > total_raw {
                    return Err(Error::Corrupt("entry extends past the data area"));
                }
            }
        }

        Ok(Archive {
            path: path.to_path_buf(),
            budget: DecodeBudget::default(),
            header,
            footer,
            index,
            entries,
            starts,
        })
    }

    /// Allow `bytes` of decoder memory in flight while extracting. Raises the
    /// number of blocks decoded at once on a machine with the RAM to hold them;
    /// lowering it bounds extraction memory instead.
    pub fn set_decode_budget(&mut self, bytes: u64) {
        self.budget = DecodeBudget(bytes.max(1 << 20));
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn index(&self) -> &Index {
        &self.index
    }

    pub fn version(&self) -> (u16, u16) {
        (self.header.major, self.header.minor)
    }

    pub fn features(&self) -> u32 {
        self.header.required_features
    }

    /// Does this block decode against its predecessor as history? Reads the block
    /// header, so it costs one seek per call and is meant for `info` and tests.
    pub fn block_uses_history(&self, block: usize) -> Result<bool> {
        let mut f = File::open(&self.path)
            .map_err(|e| Error::Io(format!("open {}: {e}", self.path.display())))?;
        let h = self.block_header_at(&mut f, block)?;
        Ok(h.flags & format::BLOCK_FLAG_HISTORY != 0)
    }

    pub fn footer(&self) -> &format::Footer {
        &self.footer
    }

    /// Entries matching a user selection: exact path, or a directory prefix when
    /// the selector ends with `/` (or names a directory in the archive).
    pub fn select(&self, selectors: &[String]) -> Vec<usize> {
        if selectors.is_empty() {
            return (0..self.entries.len()).collect();
        }
        let mut out = Vec::new();
        for (i, e) in self.entries.iter().enumerate() {
            for s in selectors {
                let s = s.trim_start_matches("./");
                let as_dir = s.ends_with('/');
                let s = s.trim_end_matches('/');
                if e.path == s || e.path.starts_with(&format!("{s}/")) {
                    if as_dir || e.path == s || !e.path.starts_with(&format!("{s}/")) {
                        out.push(i);
                        break;
                    }
                    // selector names a directory: prefix match is intended
                    out.push(i);
                    break;
                }
            }
        }
        out
    }

    /// Parse one block header and verify it against the index. Leaves the file at
    /// the payload.
    fn block_header_at(&self, f: &mut File, block: usize) -> Result<format::BlockHeader> {
        let d = self
            .index
            .blocks
            .get(block)
            .ok_or(Error::Corrupt("block index out of range"))?;
        f.seek(SeekFrom::Start(d.record_offset))
            .map_err(|e| Error::Io(format!("seek: {e}")))?;
        let mut hb = [0u8; format::BLOCK_HEADER_BYTES];
        f.read_exact(&mut hb).map_err(|_| Error::Truncated)?;
        let h = format::BlockHeader::parse(&hb)?;
        if h.block_index as usize != block {
            return Err(Error::Corrupt("block index does not match its position"));
        }
        if h.stored_len != d.stored_len || h.raw_len != d.raw_len {
            return Err(Error::Corrupt("block header disagrees with the index"));
        }
        Ok(h)
    }

    /// Read and decode the payload of `h`, which must follow `h` in the file.
    fn decode_payload(
        &self,
        f: &mut File,
        h: &format::BlockHeader,
        dict: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let mut payload = vec![0u8; h.stored_len as usize];
        f.read_exact(&mut payload).map_err(|_| Error::Truncated)?;
        if codec::stored_digest(&payload) != h.stored_digest {
            return Err(Error::Corrupt("block payload checksum mismatch"));
        }
        let mut out = Vec::with_capacity(h.raw_len as usize);
        codec::decode_with_dict(h.codec, h.filter, &payload, &mut out, h.raw_len as usize, dict)?;
        Ok(out)
    }

    /// Read and decode one independent block. A block that carries a history
    /// prefix is an error here; only [`Self::read_blocks_parallel`] knows how to
    /// resolve the predecessor.
    fn read_block(&self, f: &mut File, block: usize) -> Result<Vec<u8>> {
        let h = self.block_header_at(f, block)?;
        self.decode_payload(f, &h, None)
    }

    /// Decode a sorted run of blocks in one forward pass.
    ///
    /// Each block's history is its predecessor, so a run is a chain and the pass is
    /// serial by construction: block `k` costs one decode, not `k + 1`. `wanted`
    /// must be sorted and deduplicated; the walk starts at the nearest ancestor
    /// without a history prefix so the chain is anchored.
    fn decode_chain(
        &self,
        f: &mut File,
        wanted: &[usize],
    ) -> Result<std::collections::HashMap<usize, Vec<u8>>> {
        let mut decoded = std::collections::HashMap::with_capacity(wanted.len());
        if wanted.is_empty() {
            return Ok(decoded);
        }
        let mut first = wanted[0];
        let mut steps = 0usize;
        while first > 0 {
            let h = self.block_header_at(f, first)?;
            if h.flags & format::BLOCK_FLAG_HISTORY == 0 {
                break;
            }
            first -= 1;
            steps += 1;
            if steps > MAX_HISTORY_CHAIN {
                return Err(Error::Unsupported("history chain too long"));
            }
        }
        let last = wanted[wanted.len() - 1];
        let mut prev: Option<Vec<u8>> = None;
        for cur in first..=last {
            let h = self.block_header_at(f, cur)?;
            let dict = if h.flags & format::BLOCK_FLAG_HISTORY != 0 {
                if cur == 0 {
                    return Err(Error::Corrupt("first block cannot use history"));
                }
                match prev.as_deref() {
                    Some(d) => Some(d),
                    None => return Err(Error::Corrupt("missing history block")),
                }
            } else {
                None
            };
            let raw = self.decode_payload(f, &h, dict)?;
            if wanted.binary_search(&cur).is_ok() {
                decoded.insert(cur, raw.clone());
            }
            prev = Some(raw);
        }
        Ok(decoded)
    }

    fn read_blocks_parallel(
        &self,
        wanted: &[usize],
        threads: usize,
        budget: u64,
    ) -> Result<Vec<Vec<u8>>> {
        let n = wanted.len();
        if n == 0 {
            return Ok(Vec::new());
        }
        // Any block with a history prefix puts its neighbours in the same decode
        // chain, so that case walks the run in order instead of in parallel.
        let mut f = File::open(&self.path)
            .map_err(|e| Error::Io(format!("open {}: {e}", self.path.display())))?;
        let mut chained = false;
        for &b in wanted {
            let h = self.block_header_at(&mut f, b)?;
            if h.flags & format::BLOCK_FLAG_HISTORY != 0 {
                chained = true;
                break;
            }
        }
        // How many blocks may be decoded at once: the thread count, capped by what
        // their declared decoder memory fits into the budget. A CM payload carries
        // its own table size, and the ceiling is 256 MiB, so the thread count alone
        // would let a crafted archive ask for gigabytes.
        let mut worst_mem: u64 = 0;
        for &b in wanted {
            let h = self.block_header_at(&mut f, b)?;
            if h.codec == crate::codec::CODEC_CM || h.codec == crate::codec::CODEC_PQ {
                let mut prefix = [0u8; 12];
                let n = f.read(&mut prefix).map_err(|_| Error::Truncated)?;
                let declared = if h.codec == crate::codec::CODEC_PQ {
                    crate::pq::declared_memory(&prefix[..n])
                } else {
                    crate::cm::declared_memory(&prefix[..n])
                };
                worst_mem = worst_mem.max(declared);
            }
        }
        let budget_slots = (budget / worst_mem.max(1)) as usize;
        let words = budget_slots.max(1);
        if chained {
            let mut order: Vec<usize> = wanted.to_vec();
            order.sort_unstable();
            order.dedup();
            let decoded = self.decode_chain(&mut f, &order)?;
            let mut out = Vec::with_capacity(n);
            for &b in wanted {
                out.push(
                    decoded
                        .get(&b)
                        .cloned()
                        .ok_or(Error::Corrupt("block not decoded"))?,
                );
            }
            return Ok(out);
        }
        let mut out: Vec<Option<Vec<u8>>> = (0..n).map(|_| None).collect();
        let threads = threads.max(1).min(n).min(words);
        if threads == 1 {
            for (i, &b) in wanted.iter().enumerate() {
                out[i] = Some(self.read_block(&mut f, b)?);
            }
        } else {
            let next = AtomicUsize::new(0);
            let slots: Mutex<Vec<Option<Vec<u8>>>> = Mutex::new(out);
            let err: Mutex<Option<Error>> = Mutex::new(None);
            std::thread::scope(|s| {
                for _ in 0..threads {
                    s.spawn(|| {
                        let mut f = match File::open(&self.path) {
                            Ok(f) => f,
                            Err(e) => {
                                *err.lock().unwrap() = Some(Error::Io(format!("open: {e}")));
                                return;
                            }
                        };
                        loop {
                            let i = next.fetch_add(1, Ordering::Relaxed);
                            if i >= n {
                                break;
                            }
                            match self.read_block(&mut f, wanted[i]) {
                                Ok(v) => slots.lock().unwrap()[i] = Some(v),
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
            out = slots.into_inner().unwrap();
        }
        Ok(out.into_iter().map(|o| o.unwrap()).collect())
    }

    /// Verify every block's stored payload against its header digest, without
    /// decoding anything.
    ///
    /// This proves the archive is intact *on disk* at hash speed: the payload is
    /// hashed and compared with `stored_digest`, which is written over exactly
    /// those bytes. It does not prove that the codec can reproduce the content,
    /// which is what [`Self::extract`] with `verify_only` does. On a CM block the
    /// difference is roughly three orders of magnitude, because decoding runs at
    /// under a megabyte per second and hashing at gigabytes per second.
    ///
    /// Blocks are disjoint byte ranges, so they verify in parallel; each worker
    /// opens its own handle and pulls the next block index off an atomic.
    pub fn verify_stored(&self, threads: usize) -> Result<StoredReport> {
        let t0 = Instant::now();
        let n = self.index.blocks.len();
        let mut report = StoredReport {
            blocks: n,
            ..Default::default()
        };
        if n == 0 {
            report.seconds = t0.elapsed().as_secs_f64();
            return Ok(report);
        }
        let threads = threads.max(1).min(n);
        let next = AtomicUsize::new(0);
        let bytes = AtomicUsize::new(0);
        let err: Mutex<Option<Error>> = Mutex::new(None);
        let body = || {
            let mut f = match File::open(&self.path) {
                Ok(f) => f,
                Err(e) => {
                    *err.lock().unwrap() = Some(Error::Io(format!("open: {e}")));
                    return;
                }
            };
            let mut buf: Vec<u8> = Vec::new();
            loop {
                if err.lock().unwrap().is_some() {
                    return;
                }
                let b = next.fetch_add(1, Ordering::Relaxed);
                if b >= n {
                    return;
                }
                let d = &self.index.blocks[b];
                let checked = (|| -> Result<usize> {
                    f.seek(SeekFrom::Start(d.record_offset))
                        .map_err(|e| Error::Io(format!("seek: {e}")))?;
                    let mut hb = [0u8; format::BLOCK_HEADER_BYTES];
                    f.read_exact(&mut hb).map_err(|_| Error::Truncated)?;
                    let h = format::BlockHeader::parse(&hb)?;
                    if h.block_index as usize != b {
                        return Err(Error::Corrupt("block index does not match its position"));
                    }
                    if h.stored_len != d.stored_len || h.raw_len != d.raw_len {
                        return Err(Error::Corrupt("block header disagrees with the index"));
                    }
                    buf.clear();
                    buf.resize(h.stored_len as usize, 0);
                    f.read_exact(&mut buf).map_err(|_| Error::Truncated)?;
                    if codec::stored_digest(&buf) != h.stored_digest {
                        return Err(Error::Corrupt("block payload checksum mismatch"));
                    }
                    Ok(buf.len())
                })();
                match checked {
                    Ok(len) => {
                        bytes.fetch_add(len, Ordering::Relaxed);
                    }
                    Err(e) => {
                        *err.lock().unwrap() = Some(e);
                        return;
                    }
                }
            }
        };
        if threads == 1 {
            body();
        } else {
            std::thread::scope(|s| {
                for _ in 0..threads {
                    s.spawn(body);
                }
            });
        }
        if let Some(e) = err.into_inner().unwrap() {
            return Err(e);
        }
        report.payload_bytes = bytes.load(Ordering::Relaxed) as u64;
        report.seconds = t0.elapsed().as_secs_f64();
        Ok(report)
    }

    /// Every block whose stored payload does not match its header digest.
    ///
    /// Unlike [`Archive::verify_stored`] this does not stop at the first fault: a
    /// repair needs the whole list, because one XOR parity rebuilds one block and
    /// the caller has to know when a group has two.
    pub fn check_blocks(&self) -> Result<Vec<usize>> {
        let mut bad = Vec::new();
        let mut f = File::open(&self.path).map_err(|e| Error::Io(format!("open: {e}")))?;
        let mut buf: Vec<u8> = Vec::new();
        for (b, d) in self.index.blocks.iter().enumerate() {
            let ok = (|| -> Result<bool> {
                f.seek(SeekFrom::Start(d.record_offset))
                    .map_err(|e| Error::Io(format!("seek: {e}")))?;
                let mut hb = [0u8; format::BLOCK_HEADER_BYTES];
                f.read_exact(&mut hb).map_err(|_| Error::Truncated)?;
                let h = format::BlockHeader::parse(&hb)?;
                if h.stored_len != d.stored_len || h.raw_len != d.raw_len {
                    return Ok(false);
                }
                buf.clear();
                buf.resize(h.stored_len as usize, 0);
                f.read_exact(&mut buf).map_err(|_| Error::Truncated)?;
                Ok(codec::stored_digest(&buf) == h.stored_digest)
            })();
            match ok {
                Ok(true) => {}
                Ok(false) => bad.push(b),
                // A truncated or unparsable block is damaged too, not a hard error.
                Err(_) => bad.push(b),
            }
        }
        Ok(bad)
    }

    /// The parity groups the writer left behind, oldest first.
    ///
    /// Each group is one XOR record over a run of blocks, written as a skippable
    /// record so a reader that does not know about recovery simply steps over it.
    /// Reading is a forward walk of the record region between the metadata and the
    /// index, so it costs one pass over a few bytes per block, not a pass over the
    /// archive.
    pub fn recovery_map(&self) -> Result<Vec<RecoveryGroup>> {
        let start = self.footer.meta_off + self.footer.meta_len;
        let end = self.footer.index_off;
        if end <= start {
            return Ok(Vec::new());
        }
        let mut f = File::open(&self.path).map_err(|e| Error::Io(format!("open: {e}")))?;
        f.seek(SeekFrom::Start(start))
            .map_err(|e| Error::Io(format!("seek: {e}")))?;
        let mut r = io::BufReader::with_capacity(1 << 16, f);
        let mut groups = Vec::new();
        let mut at = start;
        while at + 2 <= end {
            let kind = match read_u8(&mut r)? {
                Some(k) => k,
                None => break,
            };
            let len = match read_varint_stream(&mut r)? {
                Some(v) => v as usize,
                None => return Err(Error::Truncated),
            };
            at += 1 + varint_len(len as u64) + len as u64;
            if at > end {
                return Err(Error::Corrupt("record runs past the block region"));
            }
            if kind != kinds::SKIP {
                io::copy(&mut (&mut r).take(len as u64), &mut io::sink())
                    .map_err(|e| Error::Io(format!("skip: {e}")))?;
                continue;
            }
            let mut body = vec![0u8; len];
            r.read_exact(&mut body).map_err(|_| Error::Truncated)?;
            if let Some(group) = parse_recovery(&body)? {
                groups.push(group);
            }
        }
        Ok(groups)
    }

    /// Rebuild blocks whose stored payload fails its digest, from the parity group
    /// that covers them, and write the repaired archive to `out`.
    ///
    /// Only one damaged block per group can be rebuilt - a single XOR parity has
    /// that one degree of freedom - so a group with two bad blocks is reported and
    /// left alone rather than written out wrong. Nothing is written when the
    /// archive is already sound; the caller gets an empty report instead.
    pub fn repair(&self, out: &Path) -> Result<RepairReport> {
        let t0 = Instant::now();
        let n = self.index.blocks.len();
        let mut report = RepairReport::default();
        let mut f = File::open(&self.path).map_err(|e| Error::Io(format!("open: {e}")))?;
        let mut hdr: Vec<Option<format::BlockHeader>> = Vec::with_capacity(n);
        let mut payloads: Vec<Option<Vec<u8>>> = Vec::with_capacity(n);
        // Readable is not the same as sound: a damaged block still has bytes to
        // splice a rebuilt shard into, but its group cannot be trusted.
        let mut intact: Vec<bool> = Vec::with_capacity(n);
        for b in 0..n {
            let d = &self.index.blocks[b];
            let read = (|| -> Result<(format::BlockHeader, Vec<u8>)> {
                f.seek(SeekFrom::Start(d.record_offset))
                    .map_err(|e| Error::Io(format!("seek: {e}")))?;
                let mut hb = [0u8; format::BLOCK_HEADER_BYTES];
                f.read_exact(&mut hb).map_err(|_| Error::Truncated)?;
                let h = format::BlockHeader::parse(&hb)?;
                if h.stored_len != d.stored_len || h.raw_len != d.raw_len {
                    return Err(Error::Corrupt("block header disagrees with the index"));
                }
                let mut buf = vec![0u8; h.stored_len as usize];
                f.read_exact(&mut buf).map_err(|_| Error::Truncated)?;
                Ok((h, buf))
            })();
            match read {
                Ok((h, buf)) if codec::stored_digest(&buf) == h.stored_digest => {
                    hdr.push(Some(h));
                    payloads.push(Some(buf));
                    intact.push(true);
                }
                Ok((h, buf)) => {
                    // Keep the bytes: a repair splices the rebuilt shard into them,
                    // and every shard it does not touch is assumed to be intact.
                    report.damaged.push(b);
                    hdr.push(Some(h));
                    payloads.push(Some(buf));
                    intact.push(false);
                }
                Err(_) => {
                    report.damaged.push(b);
                    hdr.push(None);
                    payloads.push(None);
                    intact.push(false);
                }
            }
        }
        if report.damaged.is_empty() {
            report.seconds = t0.elapsed().as_secs_f64();
            return Ok(report);
        }
        let groups = self.recovery_map()?;
        report.parity_bytes = groups.iter().map(|g| g.parity.len() as u64).sum();
        // Rebuild each damaged block from its group: the parity line rebuilds one
        // shard, so each shard the block touches is a candidate, and the one that
        // makes the block's digest match is the damaged one.
        let shard = crate::archive::writer::REC_SHARD;
        let mut rebuilt: Vec<(usize, Vec<u8>)> = Vec::new();
        for &b in &report.damaged {
            let group = groups
                .iter()
                .find(|g| b >= g.first_block as usize && b < (g.first_block + g.count) as usize);
            let group = match group {
                Some(g) => g,
                None => {
                    report.unfixable.push(b);
                    continue;
                }
            };
            let lo = group.first_block as usize;
            let hi = lo + group.count as usize;
            // Any other damaged block in this group takes the parity with it: one
            // line has one degree of freedom.
            if (lo..hi).any(|i| i != b && !intact[i]) {
                report.unfixable.push(b);
                continue;
            }
            // Where every block sits in the group's concatenated payload stream.
            let mut starts: Vec<u64> = Vec::with_capacity(hi - lo);
            let mut at = 0u64;
            for i in lo..hi {
                starts.push(at);
                at += self.index.blocks[i].stored_len as u64;
            }
            let total = at;
            let sb = starts[b - lo];
            let blen = self.index.blocks[b].stored_len as usize;
            if blen == 0 {
                report.unfixable.push(b);
                continue;
            }
            let first_shard = (sb / shard as u64) as usize;
            let last_shard = ((sb + blen as u64 - 1) / shard as u64) as usize;
            let mut acc: Vec<u8> = Vec::new();
            let mut fixed_bytes: Option<Vec<u8>> = None;
            for j in first_shard..=last_shard {
                let w0 = j as u64 * shard as u64;
                let w1 = ((j as u64 + 1) * shard as u64).min(total);
                let wlen = (w1 - w0) as usize;
                if wlen == 0 || wlen > group.parity.len() {
                    continue;
                }
                acc.clear();
                acc.extend_from_slice(&group.parity[..wlen]);
                // The parity line is one XOR of every byte of the group at its
                // position inside a shard, so rebuilding shard `j` means XORing
                // back everything that is *not* in it - other blocks, and the
                // damaged block's own bytes in its other shards, which are sound.
                for i in lo..hi {
                    let p = payloads[i].as_ref().unwrap();
                    let bs = starts[i - lo];
                    for (k, byte) in p.iter().enumerate() {
                        let t = bs + k as u64;
                        if t >= w0 && t < w1 {
                            continue;
                        }
                        let q = (t % shard as u64) as usize;
                        if q < acc.len() {
                            acc[q] ^= byte;
                        }
                    }
                }
                // Splice the rebuilt shard into a copy of the damaged payload and
                // let the block's own digest say whether this was the bad shard.
                let mut cand = payloads[b].as_ref().unwrap().clone();
                let o0 = sb.max(w0);
                let o1 = (sb + blen as u64).min(w1);
                for t in o0..o1 {
                    cand[(t as usize) - sb as usize] = acc[(t - w0) as usize];
                }
                let ok = match &hdr[b] {
                    Some(h) => codec::stored_digest(&cand) == h.stored_digest,
                    None => true,
                };
                if ok {
                    fixed_bytes = Some(cand);
                    break;
                }
            }
            match fixed_bytes {
                Some(bytes) => rebuilt.push((b, bytes)),
                None => report.unfixable.push(b),
            }
        }
        if rebuilt.is_empty() {
            report.seconds = t0.elapsed().as_secs_f64();
            return Ok(report);
        }
        // Copy, then patch only the damaged payloads. Every other byte of the
        // archive - including its index and footer - is carried over untouched,
        // because a repair cannot change a length.
        fs::copy(&self.path, out).map_err(|e| Error::Io(format!("copy: {e}")))?;
        {
            let mut w = File::options()
                .write(true)
                .open(out)
                .map_err(|e| Error::Io(format!("open {out:?}: {e}")))?;
            for (b, bytes) in &rebuilt {
                let at = self.index.blocks[*b].record_offset + format::BLOCK_HEADER_BYTES as u64;
                w.seek(SeekFrom::Start(at))
                    .map_err(|e| Error::Io(format!("seek: {e}")))?;
                w.write_all(bytes).map_err(|e| Error::Io(format!("write: {e}")))?;
                report.fixed.push(*b);
            }
        }
        // Prove the result: reopening re-reads the footer, and the stored digests
        // say whether every payload - repaired or not - is now what it claims.
        let check = Archive::open(out)?;
        check.verify_stored(1)?;
        report.verified = true;
        report.seconds = t0.elapsed().as_secs_f64();
        Ok(report)
    }

    /// Extract (or, with `verify_only`, only verify) the selected entries.
    pub fn extract(
        &self,
        outdir: &Path,
        selectors: &[String],
        threads: usize,
        verify_only: bool,
    ) -> Result<ExtractReport> {
        let t0 = Instant::now();
        let selected = self.select(selectors);
        let mut report = ExtractReport {
            entries: selected.len(),
            ..Default::default()
        };
        if !verify_only {
            fs::create_dir_all(outdir)
                .map_err(|e| Error::Io(format!("create {}: {e}", outdir.display())))?;
        }
        // One `create_dir_all` per member is a syscall plus a path walk per entry,
        // and on a tree of thousands of files the same handful of directories is
        // asked for thousands of times. Measured on the smallfiles corpus (1554
        // files, 156 directories): 1.37 s uncached, 1.00 s cached.
        let mut dirs_made = DirCache::default();

        // Directories first (sorted so parents exist before children).
        let mut dirs: Vec<usize> = selected
            .iter()
            .copied()
            .filter(|&i| self.entries[i].kind == EntryKind::Dir)
            .collect();
        dirs.sort_by_key(|&i| self.entries[i].path.len());
        for i in dirs {
            if verify_only {
                continue;
            }
            let e = &self.entries[i];
            let dest = pathsafe::destination(outdir, &e.path)?;
            dirs_made.ensure(&dest)?;
            report.dirs += 1;
        }

        // Symlinks.
        for &i in &selected {
            let e = &self.entries[i];
            if e.kind != EntryKind::Symlink || verify_only {
                continue;
            }
            let dest = pathsafe::destination(outdir, &e.path)?;
            if let Some(parent) = dest.parent() {
                dirs_made.ensure(parent)?;
            }
            if dest.symlink_metadata().is_ok() {
                let _ = fs::remove_file(&dest);
            }
            make_symlink(&e.link, &dest)?;
            report.symlinks += 1;
        }

        // Files: compute their slices into blocks.
        struct Slice {
            entry: usize,
            file_off: u64,
            block_off: u64,
            len: u64,
        }
        let mut per_block: BTreeMap<usize, Vec<Slice>> = BTreeMap::new();
        let mut files: Vec<usize> = Vec::new();
        let mut hashers: HashMap<usize, Xxh64> = HashMap::new();

        for &i in &selected {
            let e = &self.entries[i];
            if e.kind != EntryKind::File {
                continue;
            }
            files.push(i);
            hashers.insert(i, Xxh64::new());
            report.files += 1;
            report.bytes += e.size;
            if e.size == 0 {
                continue;
            }
            let start = self.starts[e.first_block as usize] + e.first_offset;
            let end = start + e.size;
            let mut b = e.first_block as usize;
            while b < self.starts.len() - 1 && self.starts[b] < end {
                let bstart = self.starts[b];
                let bend = self.starts[b + 1];
                let a = start.max(bstart);
                let z = end.min(bend);
                if a < z {
                    per_block.entry(b).or_default().push(Slice {
                        entry: i,
                        file_off: a - start,
                        block_off: a - bstart,
                        len: z - a,
                    });
                }
                b += 1;
            }
        }

        // Decode in windows, then write from every core.
        //
        // Files are sharded across workers by entry index, so a worker owns a
        // disjoint set of files and writes their slices in archive order - which is
        // also file-offset order, so a handle's position still only advances and no
        // cross-thread ordering is needed. Before this, decode was parallel and every
        // write was serial: extracting the 1554-file `smallfiles` corpus took 2.17 s
        // at -T 1 and 2.34 s at -T 24 - the workers finished decoding almost
        // immediately and then queued behind one thread doing create/open/write/close
        // per file.
        struct Shard {
            hashers: HashMap<usize, Xxh64>,
            cached: HashMap<usize, (File, u64)>,
        }
        let nshards = threads.max(1).min(files.len().max(1));
        // Open handles per worker. Bounded so 24 workers cannot hold 100k files open;
        // an evicted file is reopened when its next slice arrives.
        let cache_cap = (4096 / nshards).max(64);
        let mut shards: Vec<Shard> = (0..nshards)
            .map(|_| Shard {
                hashers: HashMap::new(),
                cached: HashMap::new(),
            })
            .collect();
        for &i in &files {
            shards[i % nshards].hashers.insert(i, Xxh64::new());
        }
        if !verify_only {
            // Create the files up front, sharded the same way: a file is emptied even
            // when its bytes arrive later, and doing it here keeps the writer simple.
            let mut err: Option<Error> = None;
            std::thread::scope(|s| {
                let mut hs = Vec::new();
                for (w, shard) in shards.iter_mut().enumerate() {
                    let entries = &self.entries;
                    hs.push(s.spawn(move || -> Result<()> {
                        for (i, e) in entries.iter().enumerate() {
                            if i % nshards != w
                                || e.kind != EntryKind::File
                                || !shard.hashers.contains_key(&i)
                            {
                                continue;
                            }
                            let dest = pathsafe::destination(outdir, &e.path)?;
                            if let Some(parent) = dest.parent() {
                                fs::create_dir_all(parent)
                                    .map_err(|err| Error::Io(format!("mkdir: {err}")))?;
                            }
                            let fh = File::create(&dest)
                                .map_err(|err| Error::Io(format!("create: {err}")))?;
                            fh.set_len(e.size)
                                .map_err(|err| Error::Io(format!("set_len: {err}")))?;
                            // Keep the handle: a 1554-file tree otherwise pays two
                            // opens per file (one to create, one to write), which made
                            // single-threaded extraction 42 % slower than the serial
                            // version it replaced even while the parallel one won.
                            if shard.cached.len() < cache_cap {
                                shard.cached.insert(i, (fh, 0));
                            }
                        }
                        Ok(())
                    }));
                }
                for h in hs {
                    if let Err(e) = h.join().unwrap() {
                        err = Some(e);
                    }
                }
            });
            if let Some(e) = err {
                return Err(e);
            }
        }

        let wanted: Vec<usize> = per_block.keys().copied().collect();
        let window = threads.max(1) * 2;
        let mut idx = 0usize;
        while idx < wanted.len() {
            let chunk: Vec<usize> = wanted[idx..(idx + window).min(wanted.len())].to_vec();
            let raw = self.read_blocks_parallel(&chunk, threads, self.budget.0)?;
            for &k in &chunk {
                let desc = &self.index.blocks[k];
                report.blocks_decoded += 1;
                if desc.codec == codec::CODEC_STORE {
                    report.stored_blocks += 1;
                }
            }
            let mut err: Option<Error> = None;
            std::thread::scope(|s| {
                let mut hs = Vec::new();
                for (w, shard) in shards.iter_mut().enumerate() {
                    let chunk = &chunk;
                    let raw = &raw;
                    let per_block = &per_block;
                    hs.push(s.spawn(move || -> Result<()> {
                        for (k, block) in chunk.iter().copied().zip(raw.iter()) {
                            let slices = match per_block.get(&k) {
                                Some(v) => v,
                                None => continue,
                            };
                            for sl in slices {
                                if sl.entry % nshards != w {
                                    continue;
                                }
                                let a = sl.block_off as usize;
                                let z = a + sl.len as usize;
                                if z > block.len() {
                                    return Err(Error::Corrupt("slice outside decoded block"));
                                }
                                if let Some(h) = shard.hashers.get_mut(&sl.entry) {
                                    h.update(&block[a..z]);
                                }
                                if verify_only {
                                    continue;
                                }
                                // Reuse the open handle only when the slice continues
                                // exactly where the last one stopped; otherwise open and
                                // seek. Archive order is file-offset order, so the common
                                // case is a plain append.
                                let mut f = match shard.cached.remove(&sl.entry) {
                                    Some((f, pos)) if pos == sl.file_off => f,
                                    _ => {
                                        let e = &self.entries[sl.entry];
                                        let dest = pathsafe::destination(outdir, &e.path)?;
                                        OpenOptions::new()
                                            .write(true)
                                            .open(&dest)
                                            .map_err(|err| {
                                                Error::Io(format!(
                                                    "open {}: {err}",
                                                    dest.display()
                                                ))
                                            })?
                                    }
                                };
                                if sl.file_off != 0 {
                                    f.seek(SeekFrom::Start(sl.file_off))
                                        .map_err(|err| Error::Io(format!("seek: {err}")))?;
                                }
                                f.write_all(&block[a..z])
                                    .map_err(|err| Error::Io(format!("write: {err}")))?;
                                shard
                                    .cached
                                    .insert(sl.entry, (f, sl.file_off + sl.len));
                            }
                        }
                        // Handles are bounded: a 100k-file tree cannot exhaust the
                        // process limit, and a file that no longer fits is reopened
                        // when its next slice arrives.
                        if shard.cached.len() > cache_cap {
                            shard.cached.clear();
                        }
                        Ok(())
                    }));
                }
                for h in hs {
                    if let Err(e) = h.join().unwrap() {
                        err = Some(e);
                    }
                }
            });
            if let Some(e) = err {
                return Err(e);
            }
            idx += window;
        }

        // Verify every file's content digest.
        for shard in &shards {
            for (&i, h) in &shard.hashers {
                if h.digest() != self.entries[i].digest {
                    return Err(Error::Corrupt("entry content digest mismatch"));
                }
            }
        }

        report.verified = true;
        report.seconds = t0.elapsed().as_secs_f64();
        Ok(report)
    }

    /// Write one member's bytes to `sink` (stdout), decoding only its blocks.
    pub fn extract_to<W: Write>(&self, selector: &str, sink: &mut W) -> Result<u64> {
        let sel = vec![selector.to_string()];
        let idx = self
            .select(&sel)
            .into_iter()
            .find(|&i| self.entries[i].kind == EntryKind::File)
            .ok_or_else(|| Error::InvalidInput("no such member"))?;
        let e = &self.entries[idx];
        if e.size == 0 {
            return Ok(0);
        }
        let start = self.starts[e.first_block as usize] + e.first_offset;
        let end = start + e.size;
        let mut b = e.first_block as usize;
        let mut need = Vec::new();
        while b < self.starts.len() - 1 && self.starts[b] < end {
            need.push(b);
            b += 1;
        }
        let mut written = 0u64;
        let mut h = Xxh64::new();
        for (k, raw) in need
            .iter()
            .copied()
            .zip(self.read_blocks_parallel(&need, 1, DECODE_BUDGET)?.into_iter())
        {
            let bstart = self.starts[k];
            let bend = self.starts[k + 1];
            let a = start.max(bstart);
            let z = end.min(bend);
            if a < z {
                let s = (a - bstart) as usize;
                let l = (z - a) as usize;
                sink.write_all(&raw[s..s + l])
                    .map_err(|err| Error::Io(format!("write: {err}")))?;
                h.update(&raw[s..s + l]);
                written += l as u64;
            }
        }
        if h.digest() != e.digest {
            return Err(Error::Corrupt("member digest mismatch"));
        }
        Ok(written)
    }
}

#[cfg(unix)]
fn make_symlink(target: &str, dest: &Path) -> Result<()> {
    std::os::unix::fs::symlink(target, dest)
        .map_err(|e| Error::Io(format!("symlink {}: {e}", dest.display())))
}

#[cfg(windows)]
fn make_symlink(target: &str, dest: &Path) -> Result<()> {
    // Windows needs Developer Mode or a privilege; report it instead of silently
    // writing a regular file with the link text.
    std::os::windows::fs::symlink_file(target, dest)
        .map_err(|e| Error::Io(format!("symlink {}: {e} (needs Developer Mode)", dest.display())))
}

/// Read one byte, or `None` at a clean end of file.
fn read_u8<R: io::Read>(r: &mut R) -> Result<Option<u8>> {
    let mut b = [0u8; 1];
    match r.read(&mut b) {
        Ok(0) => Ok(None),
        Ok(_) => Ok(Some(b[0])),
        Err(e) => Err(Error::Io(format!("read: {e}"))),
    }
}

/// Read a varint from a stream, or `None` when the stream ends before it starts.
fn read_varint_stream<R: io::Read>(r: &mut R) -> Result<Option<u64>> {
    let mut shift = 0u32;
    let mut out = 0u64;
    loop {
        let b = match read_u8(r)? {
            Some(b) => b,
            None if shift == 0 => return Ok(None),
            None => return Err(Error::Truncated),
        };
        out |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok(Some(out));
        }
        shift += 7;
        if shift > 63 {
            return Err(Error::Corrupt("varint is too long"));
        }
    }
}

fn varint_len(mut v: u64) -> u64 {
    let mut n = 1;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

/// Parse a skippable record body as a recovery record, or `None` if it is some
/// other skippable record that this version does not know about.
fn parse_recovery(body: &[u8]) -> Result<Option<RecoveryGroup>> {
    if body.len() < 24 || &body[0..4] != b"CRSH" {
        return Ok(None);
    }
    let crc = u32::from_le_bytes([body[20], body[21], body[22], body[23]]);
    if crate::crc32::crc32c(&body[0..20]) != crc {
        return Err(Error::Corrupt("recovery record checksum mismatch"));
    }
    let first_block = u32::from_le_bytes([body[8], body[9], body[10], body[11]]);
    let count = u32::from_le_bytes([body[12], body[13], body[14], body[15]]);
    let parity_len = u32::from_le_bytes([body[16], body[17], body[18], body[19]]) as usize;
    if body.len() < 24 + parity_len {
        return Err(Error::Corrupt("recovery record is shorter than its parity"));
    }
    Ok(Some(RecoveryGroup {
        first_block,
        count,
        parity: body[24..24 + parity_len].to_vec(),
    }))
}
