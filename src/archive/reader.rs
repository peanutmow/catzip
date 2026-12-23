// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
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
use crate::archive::progress::{Progress, ProgressCallback};
use crate::archive::take_staging;
use crate::codec;
use crate::error::{Error, Result};
use crate::xxh64::Xxh64;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::fs::{self, File};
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
///
/// The figure has to be a *multiple of the largest worker*, or the cap silently
/// becomes "one block at a time" and `-T` does nothing. Two workers size it:
///
/// * a PAQ (`ultra`) block at 2^29 slots declares 1.04 GiB (`pq::declared_bytes`),
///   so the old 2 GiB bought **one** worker - 2 GiB / 1.04 GiB floors to 1 - and
///   `ultra` extraction was single-threaded at every `-T` (measured: 0.45 MB/s
///   single-threaded, the same at `-T 24`);
/// * a CM block at 2^26 counters declares 391 MiB, so the same 2 GiB bought five.
///
/// 8 GiB is six PAQ workers (a 2^29 block declares 1.17 GiB once `pq::declared_bytes`
/// charges the state map and the working buffers at their real size) and twenty-one CM
/// workers (520 MiB each). 2 GiB bought one PAQ worker and three CM workers, which is
/// why a 24-thread extraction of a multi-block `ultra` archive ran one block at a time.
/// A machine that cannot spare that much passes `--memory`, which lowers the ceiling for
/// this call and nothing else; the arithmetic in `decode_slots` is the whole policy.
const DECODE_BUDGET: u64 = 8 << 30;

/// Chunks the extract walk keeps a cheap-decode archive split into, at least.
///
/// The walk overlaps the decode of chunk N+1 with the write of chunk N, so one chunk is
/// the case where the pipeline degenerates: decode everything, then write everything.
/// Three rather than two, because with two the second chunk's decode has to finish before
/// the first chunk's write is over for anything more to happen - three keeps decode
/// running across both writes.
const MIN_CHUNKS: usize = 3;

/// Blocks that may decode at once: the budget divided by the declared memory of the
/// largest worker in the chunk, never zero.
///
/// Pure, and separate, because the whole concurrency policy is this one division and
/// it is what silently pinned the PAQ lane to one worker (`decode_slots(2 GiB,
/// 1.04 GiB) == 1`).
fn decode_slots(budget: u64, worst_mem: u64) -> usize {
    ((budget / worst_mem.max(1)) as usize).max(1)
}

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
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

pub struct Archive {
    path: PathBuf,
    /// Decoder memory the caller allows in flight. `catzip extract --memory` raises
    /// it; the default keeps a 24-thread extraction of 256 MiB `ultra` blocks from
    /// asking for 6 GiB.
    budget: DecodeBudget,
    header: format::Header,
    footer: format::Footer,
    index: Index,
    entries: Vec<Entry>,
    /// Prefix sums of raw block lengths.
    starts: Vec<u64>,
    /// The chunk map, when the archive was written with `--dedupe-chunks`. The stored
    /// blocks then hold the unique chunks, and every entry's byte range indexes the
    /// *logical* stream that this map rebuilds.
    cdc: Option<CdcMap>,
    /// Where each member starts in the stored stream when a chunk map is present;
    /// empty otherwise, where the entry carries its own span.
    logical: Vec<u64>,
}

/// The largest chunk that is *not* worth a thread of its own when there is one worker.
///
/// One mebibyte, and the comparison below is `<=`, which is the boundary this constant was
/// measured at and the one place the shipped rule was wrong. An earlier sweep measured 256 KiB
/// blocks losing to the calling-thread path on every corpus (21/21 on four, 13/13 on
/// `random`, 11/11 on `binaries`), 512 KiB level with the control control, and 1 MiB winning
/// by 16 % - so 1 MiB was deliberately left on the threaded side.
///
/// That 16 % does not reproduce. It was measured with `a measurement probe`'s arms in a fixed
/// order, and the control control of the same run prices the last arm's advantage at 7.8 %
/// (`t1probe floor` says the spawn itself is 74 us, so 8 spawns of a five-block corpus
/// cannot be worth 16 %). With the order rotated by rep (`--rotate`) the same comparison
/// on the same corpus and geometry reads 1.0891 in serial's favour with 3/15 wins against
/// a control of 1.0556 - a wash, and inside the control. On the 64 MiB and 211 MB archives
/// at 1 MiB blocks it is a wash on a quiet box (99.840 against 99.923 ms on one member of
/// 64 MiB; 148.4 against 152.6 ms on 64 members of it) and a 1.4-1.8x **loss** on a busy
/// one (serial 14/15 and 15/15 wins). A boundary whose pay is zero and whose cost is
/// unbounded under load belongs on the serial side: this gate exists so that one worker
/// does not pay for a pipeline it cannot use.
///
/// What it still keeps is the case this constant was really for: a chunk *bigger* than
/// this - a `-b 4M` archive, or a ratio lane's block - still hands off at one worker,
/// because there the overlap has four times the bytes to pay for two spawns.
const PIPE_MIN_CHUNK: u64 = 1 << 20;

/// Whether a chunk of `chunk_bytes` is big enough to hand to another thread.
///
/// The pipeline in [`Archive::extract_staged`] overlaps the decode of the next chunk
/// with the write of this one, which is a win whenever the two halves are long enough to
/// hide the thread that carries one of them. With one worker decoding one shard they are
/// not: nothing is parallelised that was not already, and what is paid is two thread
/// creations per block. The threshold is per chunk and not per profile, so a small
/// archive at any `-T` takes the same path the measurement supports, and a wide one is
/// untouched: two workers or more always pipelined, because the shard threads there are
/// the parallelism and not a handoff.
fn handoff_pays(threads: usize, nshards: usize, chunk_bytes: u64) -> bool {
    !(threads <= 1 && nshards == 1 && chunk_bytes <= PIPE_MIN_CHUNK)
}

impl Archive {
    /// True when the archive's integrity is per **block** over decoded bytes (1.9).
    ///
    /// Such an archive carries no per-member digest table, so a member's bytes are proved
    /// once, by the block that holds them, *before* they are written; the member-level
    /// checks in `extract` are the older mechanism and are skipped rather than compared
    /// against a zero.
    pub fn block_digests(&self) -> bool {
        self.index.layout == crate::archive::index::DigestLayout::PerBlock
    }

    /// True when the archive carries a chunk map, so extraction walks members against a
    /// cache of decoded blocks ([`Archive::extract_chunked`]) rather than walking blocks.
    ///
    /// The two walks are different code and the path rules are asserted on both, so a test
    /// fixture has to be able to say which one it will take - the same reason
    /// [`Archive::block_digests`] is public. Read from the metadata region, which is where
    /// `open` found it.
    pub fn has_chunk_map(&self) -> bool {
        self.cdc.is_some()
    }

    /// The width of a block header on disk: 12 in a 1.9 archive (`LEAN_BLOCKS`), 32 before.
    ///
    /// Public because a tool that walks the data region - a sweep, an attribution, a repair
    /// script - needs the same number the reader uses, and deriving it from the version
    /// twice is how the two drift apart.
    pub fn block_header_len(&self) -> u64 {
        if self.header.required_features & format::features::LEAN_BLOCKS != 0 {
            format::LEAN_BLOCK_HEADER_BYTES as u64
        } else {
            format::BLOCK_HEADER_BYTES as u64
        }
    }
}

/// The chunk map of a 1.5 archive: how to rebuild the logical stream from the stored
/// unique chunks.
#[derive(Debug, Clone, Default)]
pub struct CdcMap {
    /// Length of the logical stream every entry indexes.
    pub logical_len: u64,
    /// Where each unique chunk lives inside the unique stream.
    pub table: Vec<crate::cdc::ChunkRef>,
    /// The chunk behind each stretch of the logical stream, in order.
    pub ids: Vec<u32>,
    /// Where each id starts in the logical stream; one longer than `ids`.
    starts: Vec<u64>,
}

impl CdcMap {
    /// Build the prefix sums, or refuse a map whose ids do not name chunks.
    ///
    /// `table[id]` used to be indexed directly, safe only because `cdc::decode_map`
    /// happened to validate first; a reader must not depend on a sibling having done
    /// the check.
    fn new(logical_len: u64, table: Vec<crate::cdc::ChunkRef>, ids: Vec<u32>) -> Result<Self> {
        let mut starts = Vec::with_capacity(ids.len() + 1);
        let mut at = 0u64;
        starts.push(0);
        for &id in &ids {
            let len = table
                .get(id as usize)
                .ok_or(Error::Corrupt("chunk id outside the table"))?
                .len as u64;
            at = at
                .checked_add(len)
                .ok_or(Error::Corrupt("chunk map length overflows"))?;
            starts.push(at);
        }
        Ok(Self {
            logical_len,
            table,
            ids,
            starts,
        })
    }

    /// Split `[start, end)` of the logical stream into runs of the unique stream:
    /// `(unique_offset, len)`, in order, covering exactly the requested range.
    fn runs(&self, start: u64, end: u64, out: &mut Vec<(u64, u64)>) {
        out.clear();
        if start >= end || self.ids.is_empty() {
            return;
        }
        let mut i = self.starts.partition_point(|&s| s <= start).saturating_sub(1);
        while i < self.ids.len() && self.starts[i] < end {
            let cs = self.starts[i];
            let ce = self.starts[i + 1];
            let a = start.max(cs);
            let z = end.min(ce);
            if a < z {
                let c = self.table[self.ids[i] as usize];
                out.push((c.offset + (a - cs), z - a));
            }
            i += 1;
        }
    }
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

/// Find the redundant directory record (`--meta-copy`), if the archive has one.
///
/// It lives inside the metadata region as a *skippable* record, so a reader that
/// does not know it walks past it; a reader that wants it gets the plain records of
/// the whole region in one body.
fn find_meta_copy(region: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    while pos < region.len() {
        let (kind, len, start) = format::record_at(region, &mut pos).ok()?;
        if kind == format::kinds::META_COPY {
            return region.get(start..start + len).map(|b| b.to_vec());
        }
    }
    None
}

/// One run of a member's bytes as they sit inside one decoded block.
#[derive(Debug, Clone, Copy)]
struct Span {
    block: usize,
    block_off: u64,
    len: u64,
    /// Offset within the member where this run starts.
    file_off: u64,
}

/// Decoded blocks kept for reuse while extracting an archive with a chunk map.
///
/// Bounded in **bytes** by the share of the decoder budget that is left once every
/// worker's own live block is paid for. The limit used to be `budget / 2` with a 4 MiB
/// floor and no charge at all for the workers, so a chunk-mapped archive held one decoded
/// block per thread *plus* a cached one. Measured on the fixture in
/// `a regression test`:
/// 237.9 MiB live at `--memory 128M -T 8` on 64 MiB blocks.
#[derive(Default)]
struct BlockCache {
    map: HashMap<usize, Arc<Vec<u8>>>,
    order: VecDeque<usize>,
    bytes: usize,
    budget: usize,
    /// Blocks actually decoded, and how many of those were stored verbatim.
    ///
    /// `decodes` counts every block this cache was handed, which - after the chain fill
    /// above - is every block the extraction decoded, chain predecessors included. It is
    /// what `report.blocks_decoded` carries on this path.
    decodes: usize,
    stored: usize,
    /// Bytes decoded so far, and the most this call may decode.
    work: u64,
    limit: u64,
    /// One lock per block, so two workers that want the same block decode it once
    /// instead of racing - while two workers that want *different* blocks still
    /// decode in parallel.
    slots: HashMap<usize, Arc<Mutex<()>>>,
}

impl BlockCache {
    /// `limit` is the bytes this cache may hold, derived by the caller from the decoder
    /// budget minus what the workers hold. It is not floored here: a floor would be the
    /// cache overruling the budget it was handed, which is the defect this replaced.
    ///
    /// `work_limit` is a different promise: the *total* bytes this call may decode. A map
    /// whose runs alternate between more blocks than the cache holds decodes a whole block
    /// per run, so a 20 KB archive can ask for hours of CM work - bounded in memory, which
    /// is what the budget was for, and unbounded in time, which is a hang. The cap is
    /// derived from the archive's own size by [`Archive::decode_work_cap`].
    fn new(limit: usize, work_limit: u64) -> Self {
        Self {
            budget: limit,
            limit: work_limit,
            ..Default::default()
        }
    }


    /// The lock that serializes this block's decode.
    fn slot(&mut self, block: usize) -> Arc<Mutex<()>> {
        self.slots.entry(block).or_default().clone()
    }

    fn get(&self, block: usize) -> Option<Arc<Vec<u8>>> {
        self.map.get(&block).cloned()
    }

    fn put(&mut self, block: usize, bytes: Arc<Vec<u8>>, stored: bool) -> Result<()> {
        self.decodes += 1;
        self.work = self.work.saturating_add(bytes.len() as u64);
        if self.work > self.limit {
            // Refused *before* the block is filed: the next run would decode another
            // block and reach the same verdict more slowly. Named as `Unsupported`
            // because the archive is well formed and this reader will not spend the
            // time; exit code 3, not "corrupt".
            return Err(Error::Unsupported(
                "chunk map asks for more block decode than this archive is worth;                  extract it with a larger --memory so the blocks fit in the cache",
            ));
        }
        if stored {
            self.stored += 1;
        }
        // Evict oldest-first while the block does not fit, and **keep the last one**: a
        // member whose runs jump around one 64 MiB block asks for that block once per run,
        // so a cache that refuses to hold a block bigger than its share re-decodes it
        // thousands of times. Measured: a 120 MiB chunk-mapped archive that extracted in
        // seconds under the old half-budget cache did not finish in two minutes once the
        // oversized block was refused instead of kept. One block is the working set; the
        // limit governs everything beyond it, which is what the shard count pays for
        // (`extract_chunked` reserves one block before it reserves a worker).
        while self.bytes + bytes.len() > self.budget {
            match self.order.pop_front() {
                Some(old) => {
                    if let Some(v) = self.map.remove(&old) {
                        self.bytes -= v.len();
                    }
                }
                None => break,
            }
        }
        if self.map.insert(block, bytes.clone()).is_none() {
            self.order.push_back(block);
            self.bytes += bytes.len();
        }
        Ok(())
    }
}

/// The chunk map, when the metadata region carries one (format 1.5).
fn find_cdc_map(region: &[u8]) -> Result<Option<CdcMap>> {
    let mut pos = 0usize;
    while pos < region.len() {
        let (kind, len, start) = format::record_at(region, &mut pos)?;
        if kind == format::kinds::CDC_MAP {
            let body = region
                .get(start..start + len)
                .ok_or(Error::Corrupt("chunk map record"))?;
            let (logical_len, table, ids) = crate::cdc::decode_map(body)?;
            let map = CdcMap::new(logical_len, table, ids)?;
            if map.starts.last().copied().unwrap_or(0) != logical_len {
                return Err(Error::Corrupt("chunk map does not add up to its length"));
            }
            return Ok(Some(map));
        }
    }
    Ok(None)
}

/// Every chunk record must lie inside the decoded block stream, `[0, total_raw)`.
///
/// The map's own checks bound the *lengths*: `CdcMap::new` refuses an id outside the table
/// and `find_cdc_map` refuses a map whose lengths do not add up to its declared logical
/// length. Neither says where a chunk *is*. `CdcMap::runs` then adds the position inside the
/// chunk to `ChunkRef::offset` and `spans` adds a run's length to the run's start, both
/// unchecked, both on values the archive wrote: a record whose end does not fit is a panic
/// under `overflow-checks` and a wrapped, meaningless offset in the release build. Nothing
/// this writer emits can produce one - chunks tile the unique stream from zero - so refusing
/// here narrows the accepted set to exactly what a writer can express.
fn check_chunk_offsets(map: &CdcMap, total_raw: u64) -> Result<()> {
    for c in &map.table {
        let end = c
            .offset
            .checked_add(c.len as u64)
            .ok_or(Error::Corrupt("chunk record overflows the decoded stream"))?;
        if end > total_raw {
            return Err(Error::Corrupt(
                "chunk record lies outside the decoded stream (the format specification §8)",
            ));
        }
    }
    Ok(())
}

/// Every block's 32-byte header plus its stored payload must lie inside the data
/// region, `[data_start, data_end)`.
///
/// `record_offset` names the first byte of the block header; the payload follows it
/// (`decode_payload`) and its length is the index's own `stored_len`, checked here
/// against the same region. Before this, `record_offset` was trusted: a crafted
/// index whose XXH64 was recomputed could send a seek to `u64::MAX`, into the
/// metadata, or into the index itself, and the only thing between it and a decode
/// was a 32-byte header CRC at whatever happened to be there.
fn check_block_offsets(
    index: &Index,
    data_start: u64,
    data_end: u64,
    header_len: u64,
) -> Result<()> {
    for d in &index.blocks {
        let header_end = d
            .record_offset
            .checked_add(header_len)
            .ok_or(Error::Corrupt("block record offset overflows the file"))?;
        let record_end = header_end
            .checked_add(d.stored_len as u64)
            .ok_or(Error::Corrupt("block record length overflows the file"))?;
        if d.record_offset < data_start || record_end > data_end {
            return Err(Error::Corrupt("block record lies outside the data region"));
        }
    }
    Ok(())
}

/// Name the block an error is about (`the format specification` §5.5, §9).
///
/// A 1.9 archive proves its content per *block*, so a damaged block is the failure a reader
/// reports most often - and "corrupt compressed stream: block content digest mismatch" on an
/// archive of four hundred blocks leaves the reader to hexdump the whole data region to find
/// the one block that disagrees. Every error raised while a block's header or payload is
/// read goes through here, so the message says which block it was. `Unsupported`,
/// `LengthMismatch` and `Truncated` keep their own shapes and exit statuses; this only adds
/// the block to an error that is already about one.
fn about_block(block: usize, e: Error) -> Error {
    match e {
        Error::Corrupt(what) => Error::Block {
            index: block as u64,
            what,
        },
        other => other,
    }
}

/// The transformed length a block declared, and how many bytes of its stored payload the
/// declaration takes: `(length, skip)`, or `None` when the block declares nothing.
///
/// `BLOCK_FLAG_TRANSFORM_LEN` (the format specification §5): a block that sets bit2 begins its **stored**
/// bytes - the bytes `stored_len` counts and the stored digest covers - with an unsigned
/// LEB128 varint holding the length its payload is transformed to, i.e. what the codec
/// produces before the inverse filter maps it back onto `raw_len`. The varint is
/// [`crate::varint::read_varint`]'s, so it is canonical-form only and reports `Truncated`
/// when the stored bytes run out inside it; nothing here re-implements it.
///
/// The declared length is bounded by [`format::MAX_BLOCK_RAW`] before any decoder sizes a
/// buffer from it. It is *not* compared against `stored_len`: a filter that expands - a
/// deflate stream of a compressible block - legitimately declares more bytes than it stores,
/// and the codec's own length check is what proves the claim.
fn declared_transform_len(
    h: &format::BlockHeader,
    stored: &[u8],
) -> Result<Option<(usize, usize)>> {
    if h.flags & format::BLOCK_FLAG_TRANSFORM_LEN == 0 {
        return Ok(None);
    }
    let mut skip = 0usize;
    let len = crate::varint::read_varint(stored, &mut skip)?;
    if len > format::MAX_BLOCK_RAW as u64 {
        return Err(Error::Corrupt("block transformed length out of range"));
    }
    Ok(Some((len as usize, skip)))
}

/// Every byte of `[data_start, data_end)` must be a block record the index names, or
/// a record the reader is allowed to skip.
///
/// `check_block_offsets` bounds each block inside the region, but a region can still
/// carry bytes no record explains - before the first block, after the last, or in a
/// hole between two - and those bytes were read by nobody except `recovery_map`,
/// which only `repair` calls. One archive was `ok` to `list`, `test`, `extract` and
/// `info` and "record runs past the block region" to `repair`; the format specification §2 allows
/// nothing between the regions but records, so the verdict has to be decided once,
/// here, where every command sees it.
///
/// A hole is legal only when skippable records fill it, which is what `--recovery`
/// writes between blocks. The walk reads one record header (kind plus varint) per
/// record and steps over the payload, so on an archive without parity it is one
/// eleven-byte read per block and nothing else.
fn check_data_tiling(
    f: &mut File,
    index: &Index,
    data_start: u64,
    data_end: u64,
    header_len: u64,
) -> Result<()> {
    let mut at = data_start;
    let mut next = 0usize;
    while at < data_end {
        f.seek(SeekFrom::Start(at))
            .map_err(|e| Error::io(format!("seek: {e}"), &e))?;
        // Longest record header: one kind byte plus a ten-byte varint.
        let want = ((data_end - at).min(11)) as usize;
        let mut hdr = [0u8; 11];
        f.read_exact(&mut hdr[..want]).map_err(|_| Error::Truncated)?;
        let kind = hdr[0];
        let mut p = 1usize;
        let len = crate::varint::read_varint(&hdr[..want], &mut p)?;
        match kind {
            kinds::BLOCK => {
                let d = index.blocks.get(next).ok_or(Error::Corrupt(
                    "the data region holds more block records than the index names",
                ))?;
                // The index names the block *header* (`BlockDesc`), which sits after this
                // record's own framing, not the record itself.
                if d.record_offset != at + p as u64 {
                    return Err(Error::Corrupt(
                        "a block record is not where the index says it is",
                    ));
                }
                if len != header_len + d.stored_len as u64 {
                    return Err(Error::Corrupt(
                        "block record length disagrees with the index",
                    ));
                }
                next += 1;
            }
            k if k >= kinds::SKIP => {}
            _ => {
                return Err(Error::Corrupt(
                    "unexplained bytes in the data region: no record starts here",
                ))
            }
        }
        at = at
            .checked_add(p as u64)
            .and_then(|v| v.checked_add(len))
            .ok_or(Error::Corrupt("record length overflows the data region"))?;
        if at > data_end {
            return Err(Error::Corrupt("record runs past the data region"));
        }
    }
    if next != index.blocks.len() {
        return Err(Error::Corrupt(
            "the index names more blocks than the data region holds",
        ));
    }
    Ok(())
}

/// Unpack a `META_PACK` region (format 1.4); anything else is returned as-is.
fn unpack_meta_pack(mb: Vec<u8>) -> Result<Vec<u8>> {
    if mb.first() != Some(&format::kinds::META_PACK) {
        return Ok(mb);
    }
    let mut q = 0usize;
    let (kind, len, start) = format::record_at(&mb, &mut q)?;
    if kind != format::kinds::META_PACK {
        return Err(Error::Corrupt("packed metadata record"));
    }
    let body = mb
        .get(start..start + len)
        .ok_or(Error::Corrupt("packed metadata length"))?;
    let codec_id = *body.first().ok_or(Error::Truncated)?;
    let mut bp = 1usize;
    let raw_len = crate::varint::read_varint(body, &mut bp)?;
    if raw_len > format::MAX_META_BYTES || raw_len > (1 << 30) {
        return Err(Error::Corrupt("packed metadata declares too much"));
    }
    // The declared length above is a *ceiling*, not a measurement: nothing has been
    // decoded yet, so reserving it is how a 157-byte archive made `open` ask the
    // allocator for one gigabyte before failing with `LengthMismatch`. The decoder
    // appends what it actually produces and errors when the payload runs out, so the
    // buffer grows with the real output and `expected_len` still enforces the declared
    // size exactly.
    let mut inner = Vec::new();
    crate::codec::decode(
        codec_id,
        crate::codec::FILTER_NONE,
        &body[bp..],
        &mut inner,
        raw_len as usize,
    )?;
    Ok(inner)
}

/// Walk a metadata region into entries, verifying the region digest at `META_END`.
/// Walk a metadata region into entries.
///
/// `expected` is the entry count an *outside* structure claims (`Some`) or `None` when
/// the caller has to take the region's own count - which is what a 1.8 archive does,
/// because its digest table holds one slot per file and so no longer implies the entry
/// count. `META_END` carries the count under the region digest either way, so nothing
/// is taken on trust: the returned count is covered by the same XXH64 that covers every
/// path in the region.
/// Where the chain's next continuation starts: the end of the member just read.
///
/// `first_offset + size` is arithmetic on two varints the archive chose. Both are unbounded in
/// the compact record and `size` is unbounded in the full one, so a record can state a pair
/// whose sum does not fit: a plain `+` then panics in a build with overflow checks on (which is
/// what `cargo test` runs) and *wraps* in the release build, handing the next continuation an
/// end that lies before the member it continues - the one thing an unsigned delta cannot
/// express (`the format specification` §4, `a regression test`). Refusing is what the surrounding
/// record parsers already do for the same field pair.
fn chain_end(e: &Entry) -> Result<crate::archive::entry::PrevSpan> {
    let end = e
        .first_offset
        .checked_add(e.size)
        .ok_or(Error::Corrupt("entry span overflow"))?;
    Ok(crate::archive::entry::PrevSpan::new(e.first_block, end))
}

fn walk_metadata(
    mb: &[u8],
    expected: Option<u64>,
    dedup_by_index: bool,
) -> Result<(Vec<Entry>, u64)> {
    let mut entries: Vec<Entry> = Vec::new();
    // 1.3 entries are coded against their predecessor, so the walk carries it.
    let mut prev_path = String::new();
    let mut prev_mtime = 0i64;
    // The member whose span the next record may continue (1.9): a file with content that
    // carries its own span, exactly the chain the writer coded against.
    //
    // "The previous member with a span of its own" is a claim about the *stream*, not about
    // the record kind, so both record forms update it. It used to be set by the compact form
    // only, which meant a 1.0-1.8 ENTRY between two continuations was invisible to it: the
    // next continuation then continued a member that was no longer the one before it, and
    // served that member's bytes under its own name - an overlap the format does not
    // describe and the reader did not refuse.
    let mut prev_span: Option<crate::archive::entry::PrevSpan> = None;
    let mut pos = 0usize;
    let mut saw_end = false;
    while pos < mb.len() {
        let meta_record_start = pos;
        let (kind, len, start) = format::record_at(mb, &mut pos)?;
        match kind {
            kinds::ENTRY => {
                let e = Entry::decode(&mb[start..start + len])?;
                prev_path.clear();
                prev_path.push_str(&e.path);
                prev_mtime = e.mtime;
                // The full record states its span outright, and it is now the member a
                // following continuation continues (`the format specification` §4). A directory, a symlink,
                // an empty file and a copy have no span of their own and leave the chain
                // where it was, exactly as the compact form does.
                if e.kind == EntryKind::File && !e.dedup && e.size > 0 {
                    prev_span = Some(chain_end(&e)?);
                }
                entries.push(e);
            }
            kinds::ENTRY_COMPACT => {
                let e = Entry::decode_compact(
                    &mb[start..start + len],
                    &prev_path,
                    prev_mtime,
                    dedup_by_index,
                    prev_span,
                )?;
                prev_path.clear();
                prev_path.push_str(&e.path);
                prev_mtime = e.mtime;
                if e.kind == EntryKind::File && !e.dedup && e.size > 0 {
                    prev_span = Some(chain_end(&e)?);
                }
                entries.push(e);
            }
            kinds::META_END => {
                let mut q = start;
                let count = crate::varint::read_varint(mb, &mut q)?;
                if let Some(want) = expected {
                    if count != want {
                        return Err(Error::Corrupt("metadata end count mismatch"));
                    }
                }
                // The region states its own entry count, and it is inside the digest
                // below, so it can be checked against the records it just described.
                if count != entries.len() as u64 {
                    return Err(Error::Corrupt(
                        "metadata end count does not match its records",
                    ));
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
            // The chunk map is read separately, by `find_cdc_map`; it has to be
            // inside the region the end-digest covers, so it is not skippable.
            kinds::CDC_MAP => {}
            k if k >= 0x80 => { /* skippable */ }
            _ => return Err(Error::Unsupported("unknown required metadata record")),
        }
    }
    if !saw_end {
        return Err(Error::Corrupt("metadata has no end record"));
    }
    let count = entries.len() as u64;
    Ok((entries, count))
}

/// Give every `dedup` entry of a 1.9 archive the span of the entry it reuses.
///
/// Before 1.9 a dedup entry carried a copy of that span, and a reader that wanted to know
/// *which* member it was a copy of had to find it by `(size, content digest)` - a lookup
/// that only worked because the index also carried a digest per member. The entry now names
/// the original by index, which is the claim `the format specification` §4 I6 actually makes, and this is
/// where it is turned into the span every later path (`spans`, the chunk-map walk, the
/// zero-length rule) already understands.
///
/// The checks are those of I6, made on the two entries rather than on a digest: an earlier
/// *file* entry with the same `size`, and an original that is not itself a copy (a chain
/// would make the claim transitive and a loop unrepresentable).
fn resolve_dedup_spans(entries: &mut [Entry]) -> Result<()> {
    for i in 0..entries.len() {
        let Some(original) = entries[i].dedup_original else {
            continue;
        };
        if !entries[i].dedup {
            return Err(Error::Corrupt("dedup original on a member that is not a copy"));
        }
        let original = original as usize;
        if original >= i {
            return Err(Error::Corrupt("dedup original does not precede the member"));
        }
        let (head, tail) = entries.split_at_mut(i);
        let (o, me) = (&head[original], &mut tail[0]);
        if o.kind != EntryKind::File || o.dedup || o.size != me.size {
            return Err(Error::Corrupt(
                "dedup entry does not reuse an earlier file member of the same size",
            ));
        }
        me.first_block = o.first_block;
        me.first_offset = o.first_offset;
    }
    Ok(())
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

#[derive(Debug, Default, Clone)]
pub struct ExtractReport {
    pub entries: usize,
    pub files: usize,
    pub dirs: usize,
    pub symlinks: usize,
    pub bytes: u64,
    pub blocks_decoded: usize,
    pub blocks_read: usize,
    /// Payload bytes this call decoded.
    ///
    /// On the paths that decode through a block cache - every archive with a chunk map,
    /// and `extract_to` (what `--stdout` calls) - the count is what the run actually
    /// spent: every re-decode a map forces, and every history predecessor decoded on the
    /// way, because they all pass through that cache. The block-by-block path counts the
    /// blocks it asked for.
    ///
    /// This is the number the memory budget does not bound. A chunk map whose runs
    /// alternate between more blocks than the cache holds decodes a whole block per run,
    /// so a well-formed archive a few hundred kilobytes long can ask for hours of CM work;
    /// `decoded_bytes` against the archive's own size is how that shows up, and what
    /// `decode_work_cap` refuses past.
    pub decoded_bytes: u64,
    pub seconds: f64,
    pub verified: bool,
    /// Blocks that were stored because they were incompressible.
    pub stored_blocks: usize,
}

/// A reusable read buffer for one worker's block payloads.
///
/// `vec![0u8; stored_len]` per block pays a fresh allocation plus a full zero-fill
/// of every stored byte, and `read_exact` then overwrites all of it. Growing a
/// retained buffer once per worker removes both; the digests are unaffected, so
/// nothing about an archive or a decode changes.
///
/// Above [`PAYLOAD_SCRATCH_MAX`] the bytes are not retained: a 64 MiB `ultra` block
/// (or a crafted `stored_len`) would otherwise pin that much per worker for the rest
/// of the run, and those blocks decode at a megabyte per second or two, where the
/// zero-fill is invisible.
struct PayloadScratch {
    buf: Vec<u8>,
    spill: Vec<u8>,
}

const PAYLOAD_SCRATCH_MAX: usize = 8 << 20;

/// One decode worker's archive handle and payload buffer, kept for a whole extraction.
///
/// `read_blocks_parallel` used to open the archive and allocate a scratch buffer
/// inside every worker of every call, and the extract pipeline calls it once per
/// chunk. At 1 MiB blocks that is two or three calls and nothing; at 64 KiB blocks a
/// 63 MB archive is 1000 blocks, 24 of them per chunk, so the same 2 ms read was paying
/// 42 x 24 `CreateFile` calls and 42 x 24 fresh payload buffers. Neither the handle nor
/// the buffer depends on the chunk, so they are opened once and lent out per chunk -
/// only one chunk decodes at a time, which is what makes a mutex enough.
///
/// `head` is the same argument one level further in. The pool fixed the *workers'*
/// handles and left the call's own `File::open` at the top of `read_blocks_parallel`
/// standing, so a chunk still cost one `CreateFile` for the header scan it runs before
/// it can decide anything - and a chunk can be a single 64 KiB block, which is why
/// extract time tracks the block count and not the byte count. There is nothing
/// chunk-specific about that handle either: it is opened here, used under the same
/// mutex the chunks already serialise on, and never exists twice.
struct DecodePool {
    head: File,
    /// Rented to the per-chunk scope on the archives that have no crew. Empty when a
    /// crew owns the handles instead, so no extraction opens the same set twice.
    slots: Vec<(File, PayloadScratch)>,
}

impl DecodePool {
    fn open(path: &Path, n: usize) -> Result<Self> {
        let open = || -> Result<File> {
            File::open(path).map_err(|e| Error::io(format!("open {}: {e}", path.display()), &e))
        };
        let head = open()?;
        let mut slots = Vec::with_capacity(n);
        for _ in 0..n {
            slots.push((open()?, PayloadScratch::new()));
        }
        Ok(DecodePool { head, slots })
    }
}

/// One chunk's worth of work for the decode crew: the blocks to decode and the
/// destinations they decode into.
///
/// Exactly what the nested `thread::scope` in `read_blocks_parallel` used to capture by
/// reference, made owned so it can cross a channel instead of a thread's start. The claim
/// order and the slot protocol are unchanged: a worker takes the next index off `next`,
/// takes that block's buffer *out* of `slots` to decode into it and puts it back, so the
/// two lock acquisitions per block are the same two the scoped version already took.
struct ChunkWork {
    headers: Vec<(u64, format::BlockHeader)>,
    slots: Mutex<Vec<Option<Block>>>,
    next: AtomicUsize,
    /// `true` once any worker has failed, so the others stop claiming without taking the
    /// error mutex to ask - one relaxed load per block instead of one lock per block,
    /// which is what keeps a 64 KiB-block chunk from paying 24 lock acquisitions on the
    /// same word.
    failed: AtomicBool,
    err: Mutex<Option<Error>>,
}

impl ChunkWork {
    /// Decode every block this worker can claim, into the buffers the caller lent.
    fn run(&self, archive: &Archive, f: &mut File, scratch: &mut PayloadScratch, header_len: u64) {
        loop {
            if self.failed.load(Ordering::Relaxed) {
                return;
            }
            let i = self.next.fetch_add(1, Ordering::Relaxed);
            if i >= self.headers.len() {
                return;
            }
            let (off, h) = &self.headers[i];
            let mut dst = match self.slots.lock().unwrap()[i].take() {
                Some(b) => b,
                None => continue,
            };
            let res = f
                .seek(SeekFrom::Start(*off + header_len))
                .map_err(|e| Error::io(format!("seek: {e}"), &e))
                .and_then(|_| {
                    archive
                        .decode_payload_into(f, h, None, scratch, &mut dst)
                        .map_err(|e| about_block(h.block_index as usize, e))
                });
            match res {
                Ok(()) => self.slots.lock().unwrap()[i] = Some(dst),
                Err(e) => {
                    *self.err.lock().unwrap() = Some(e);
                    self.failed.store(true, Ordering::Relaxed);
                    return;
                }
            }
        }
    }
}

/// The dispatcher's half of the crew: one job queue per worker and one completion queue.
struct CrewLink {
    jobs: Vec<std::sync::mpsc::Sender<std::sync::Arc<ChunkWork>>>,
    done: std::sync::mpsc::Receiver<usize>,
}

/// The block-decode workers, created **once** for the whole extraction and reused by
/// every chunk.
///
/// What this replaces is a nested `std::thread::scope` *per chunk*: `-T` threads created
/// and joined for every chunk of the walk, so a 200 MB member at 1 MiB blocks spawned
/// 191 OS threads at `-T 8` (24 chunks x 8) to decode 191 blocks. Creating a thread is
/// not free and the creations are serial in the coordinator, which is also one of the
/// workers, so the price sat on the critical path of every chunk. The crew is `-T`
/// threads for the whole run: the same 200 MB member at `-T 8` creates 8.
///
/// The rest of the shape is deliberately identical. The claim order is still one atomic
/// counter, the buffer protocol is still take-decode-put, and a chunk is still decoded in
/// full before the walk moves on - the only thing that changed is *who* runs the loop and
/// how many times the threads are made.
///
/// The archives that decode through a history chain keep the old path: they need the
/// `file-and-scratch` set lent under a mutex because `decode_chain` and the anchor wave
/// borrow the caller's handle, and their block counts are one or two at the ratio lanes
/// where a chunk is the whole file. `ChunkWork` is the same set of buffers either way, so
/// no archive and no thread count produces different bytes - only a different number of
/// thread creations.
struct DecodeCrew {
    link: Mutex<CrewLink>,
    workers: usize,
}

impl DecodeCrew {
    /// Create the crew: `n` threads, each owning its archive handle and payload buffer.
    fn spawn<'s>(
        scope: &'s std::thread::Scope<'s, '_>,
        archive: &'s Archive,
        path: &Path,
        n: usize,
        header_len: u64,
    ) -> Result<Self> {
        let n = n.max(1);
        let (done_tx, done_rx) = std::sync::mpsc::channel::<usize>();
        let mut jobs = Vec::with_capacity(n);
        for _ in 0..n {
            let f = File::open(path)
                .map_err(|e| Error::io(format!("open {}: {e}", path.display()), &e))?;
            let (job_tx, job_rx) = std::sync::mpsc::channel::<std::sync::Arc<ChunkWork>>();
            let ack = done_tx.clone();
            jobs.push(job_tx);
            crate::archive::spawn_trace::note("crew");
            scope.spawn(move || {
                let mut f = f;
                let mut scratch = PayloadScratch::new();
                for job in job_rx {
                    job.run(archive, &mut f, &mut scratch, header_len);
                    // Release the chunk *before* saying it is finished, so the
                    // dispatcher's `Arc::try_unwrap` cannot race the last worker.
                    drop(job);
                    if ack.send(0).is_err() {
                        break;
                    }
                }
            });
        }
        Ok(DecodeCrew {
            link: Mutex::new(CrewLink { jobs, done: done_rx }),
            workers: n,
        })
    }

    /// Decode one chunk: hand `headers` and `out` to `k` workers and wait for all of them.
    ///
    /// `k` is the caller's live width, never more than the crew or the blocks - so a
    /// chunk of two blocks on a 24-thread crew uses two workers, exactly as the scoped
    /// version did.
    fn dispatch(
        &self,
        headers: Vec<(u64, format::BlockHeader)>,
        out: Vec<Block>,
        k: usize,
    ) -> Result<Vec<Block>> {
        let n = headers.len();
        let k = k.max(1).min(self.workers).min(n);
        let work = std::sync::Arc::new(ChunkWork {
            headers,
            slots: Mutex::new(out.into_iter().map(Some).collect()),
            next: AtomicUsize::new(0),
            failed: AtomicBool::new(false),
            err: Mutex::new(None),
        });
        let link = self.link.lock().unwrap();
        for j in 0..k {
            link.jobs[j]
                .send(std::sync::Arc::clone(&work))
                .map_err(|_| Error::io_text("decode worker vanished"))?;
        }
        for _ in 0..k {
            link.done
                .recv()
                .map_err(|_| Error::io_text("decode worker vanished"))?;
        }
        drop(link);
        let work = std::sync::Arc::try_unwrap(work)
            .map_err(|_| Error::io_text("decode worker still holds its chunk"))?;
        if let Some(e) = work.err.into_inner().unwrap() {
            return Err(e);
        }
        Ok(work
            .slots
            .into_inner()
            .unwrap()
            .into_iter()
            .map(|o| o.unwrap())
            .collect())
    }
}

impl PayloadScratch {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            spill: Vec::new(),
        }
    }

    /// Hand the bytes over instead of lending them.
    ///
    /// A stored block's payload *is* the block, and `decode_payload` returns that buffer
    /// directly rather than copying it into a second one, so the scratch has to be able
    /// to give it up. The buffer comes back empty and is re-grown by the next block.
    fn take(&mut self, n: usize) -> Vec<u8> {
        let src = if n > PAYLOAD_SCRATCH_MAX {
            &mut self.spill
        } else {
            &mut self.buf
        };
        let mut v = std::mem::take(src);
        v.truncate(n);
        v
    }

    /// Read exactly `n` bytes and return them.
    fn fill(&mut self, f: &mut File, n: usize) -> Result<&[u8]> {
        let dst = if n > PAYLOAD_SCRATCH_MAX {
            &mut self.spill
        } else {
            &mut self.buf
        };
        if dst.len() < n {
            dst.resize(n, 0);
        }
        f.read_exact(&mut dst[..n]).map_err(|_| Error::Truncated)?;
        Ok(&dst[..n])
    }
}

/// One block's decoded bytes, in a buffer that outlives the block.
///
/// `buf.len()` is the block's *high-water* length, not its length: [`Self::len`] is the
/// block, and `buf` is kept deliberately longer so the next block a worker decodes finds
/// bytes that are already initialised. That is the whole point - a fresh
/// `Vec::with_capacity(raw_len)` per block pays a zero-fill of the block
/// (`m15_decode_tokens`) plus the first touch of a fresh mapping, and the extract
/// pipeline then drops the buffer. A block buffer per worker, recycled across chunks,
/// pays neither after the first block.
///
/// It is still exact where it has to be: [`Self::bytes`] is the block and nothing else,
/// the digest is taken over that, and a write reads that. The slack past `len` is the
/// fast lane's own [`crate::fast::M15_SLACK`], which its copy regimes are allowed to
/// write into and no code ever reads.
#[derive(Default)]
struct Block {
    buf: Vec<u8>,
    len: usize,
}

impl Block {
    fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// The block, as an owned allocation, exactly `len` bytes long.
    fn into_vec(mut self) -> Vec<u8> {
        self.buf.truncate(self.len);
        self.buf
    }

    /// Take a block that already is its payload: a stored block's read buffer, handed
    /// over rather than copied.
    fn set_owned(&mut self, v: Vec<u8>) {
        self.len = v.len();
        self.buf = v;
    }

    /// A block whose bytes came out of a path that builds whole `Vec`s (a decode chain,
    /// the anchor wave): exactly its own length, no slack, nothing to recycle into.
    fn from_vec(v: Vec<u8>) -> Self {
        Self { len: v.len(), buf: v }
    }

    /// Give the recycled buffer back before the caller allocates a block somewhere else.
    ///
    /// A lane that assembles its output in its own `Vec` cannot use this buffer, and
    /// holding it while a second one of the same size is alive doubles what that block
    /// costs. The budget the caller set bought one block, so one is what is kept: this
    /// drops to nothing, and the next block that *is* decoded in place grows it again.
    fn release(&mut self) {
        self.buf = Vec::new();
        self.len = 0;
    }

    /// At least `n` initialised bytes, and nothing written to them.
    ///
    /// The memset is the *growth*, which happens once per worker per size class. A
    /// recycled buffer is already long enough and this is a comparison.
    fn ensure(&mut self, n: usize) -> &mut [u8] {
        if self.buf.len() < n {
            self.buf.resize(n, 0);
        }
        &mut self.buf[..n]
    }
}

/// Suffix of the file a member is written to before its digest is checked.
const PARTIAL_SUFFIX: &str = ".catzip-partial";

/// Where a member's bytes are staged: `<dest>.catzip-partial`, beside the destination and on
/// the same filesystem, so the last step is a rename.
///
/// Appended to the whole file name, never `with_extension`: a member called `notes.txt`
/// must not stage over `notes.catzip-partial`, and the name has to be predictable so a
/// refused run can find and delete it.
fn staging_path(dest: &Path) -> PathBuf {
    let mut s = dest.as_os_str().to_owned();
    s.push(PARTIAL_SUFFIX);
    PathBuf::from(s)
}

/// What one extraction does with a member before it is known to be the archive's bytes.
///
/// The question is only interesting for archives that check a member *after* its bytes are
/// written (1.0-1.8: the index's table has one digest per entry or per file member, and the
/// reader can only compare it once the member is complete). A 1.9 archive checks the block
/// that holds the bytes, in `decode_payload`, before a byte reaches any sink - so there is
/// nothing left for a staging file to protect a 1.9 member from, and the rename plus the
/// second handle it costs are pure overhead on a tree of thousands of files (measured:
/// `smallfiles` extract -63 %, `tree` -134 % against the same build without it;
/// the earlier notes).
#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteMode {
    /// 1.0-1.8: `<dest>.catzip-partial` until the member's own digest matches, then rename.
    Stage,
    /// 1.9: the member's blocks proved its bytes before the first write, so the member is
    /// created at its destination and written there. One open, no rename, no staging path.
    Direct,
}

/// The staging state of one extraction: where each member is going, and which files this
/// run owns right now.
///
/// Extraction used to create every destination directly - "a file is emptied even when its
/// bytes arrive later" - and check the per-entry digests only after the whole block pass.
/// One flipped payload byte therefore returned "block payload checksum mismatch" *after*
/// emptying the user's file; the earlier notes reproduced a 39-byte file left at
/// zero. The pack side has always staged through `<archive>.part` and renamed, and
/// [`WriteMode::Stage`] is the same contract on the way out. It costs one rename per member,
/// and for a 1.9 archive (`WriteMode::Direct`) it buys nothing: the block digest is checked
/// before the member's first byte, so the rename only delays a file whose bytes are already
/// proved. What a refusal leaves behind in that mode is documented in the format specification §9.
struct Staged {
    mode: WriteMode,
    /// One flag per entry: set when this run creates the member's file, cleared when the
    /// member is whole ([`WriteMode::Direct`]) or moved into place
    /// ([`WriteMode::Stage`]). It is the list of files a refusal has to delete, and the
    /// only thing a create costs besides the create itself.
    ///
    /// It used to be a `Mutex<HashMap<usize, PathBuf>>` that the per-member path locked
    /// four times - on the create, on the "has this run created it yet" question, on the
    /// timestamp and on the finish - plus a second map for the timestamps. On a flat
    /// 8,000-member archive removing them was 1.14x at `-T 1` and 1.20x at `-T 24` of the
    /// whole extraction (`an earlier benchmark`, the same build with the maps replaced by the
    /// four bare filesystem calls). Nothing the maps *held* was expensive: every member's
    /// destination is known from the entries before a worker starts, so it is resolved
    /// once up front ([`Staged::dests`]) and read without a lock, and "has it been
    /// created" is one relaxed byte store.
    made: Vec<AtomicBool>,
    /// Destination of every member, by entry index, resolved once on the calling thread
    /// before the first worker exists. Read by the write path without a lock; a `Mutex`
    /// only because it is filled after this value is shared. Empty under `verify_only`.
    ///
    /// It replaced a `Mutex<HashMap<usize, PathBuf>>` that the convenience of "resolve the
    /// path where it is used" kept on the hot path: a lock, a hash lookup and a `PathBuf`
    /// clone per member, for an answer that was fully determined before the first block
    /// was decoded.
    dests: Mutex<Vec<PathBuf>>,
    /// One flag per entry: the archive's stored time has been applied to the member.
    ///
    /// This has to be remembered because the time goes on at the member's last write, on
    /// the handle already open, and `commit` would otherwise open the file a second time
    /// just to stamp it - 315-570 ms of a 2.0-3.9 s extraction of the 1,5xx- and
    /// 2,9xx-member corpora (the earlier notes). A map answered "has it
    /// been stamped" before; a byte answers it for a fortieth of the traffic.
    stamped: Vec<AtomicBool>,
}

impl Staged {
    fn new(mode: WriteMode, entries: usize) -> Self {
        Self {
            mode,
            made: (0..entries).map(|_| AtomicBool::new(false)).collect(),
            dests: Mutex::new(Vec::new()),
            stamped: (0..entries).map(|_| AtomicBool::new(false)).collect(),
        }
    }

    /// Where a member's bytes live while this run is writing them: the staging file when
    /// the archive can only prove the member after the fact, the destination itself when
    /// its blocks have already been proved.
    fn write_path(&self, dest: &Path) -> PathBuf {
        match self.mode {
            WriteMode::Stage => staging_path(dest),
            WriteMode::Direct => dest.to_path_buf(),
        }
    }

    /// Record that this run created the member and still owns it, so a refusal deletes it
    /// and a commit moves it. One relaxed store, and one cache line per 64 entries.
    fn mark_made(&self, i: usize) {
        self.made[i].store(true, Ordering::Relaxed);
    }

    /// Create a member's file and register it, and hand back the handle.
    ///
    /// In [`WriteMode::Stage`] the path is the staging file `<dest>.catzip-partial`, and
    /// creating it is a claim on that *name*: [`take_staging`] unlinks whatever is already
    /// there and creates the file with `create_new`, so a leftover from a killed run is
    /// replaced (its bytes are nobody's, and `a regression test` requires the
    /// replacement) while a second name for a user file - a hard link, a symlink - keeps
    /// its bytes instead of being truncated through. `File::create` here did the opposite:
    /// a 53-byte user file sitting at `<dest>.catzip-partial` was emptied and handed the
    /// member's 35 bytes, and `extract` reported success (`a regression test`).
    ///
    /// In [`WriteMode::Direct`] the path is the destination itself, and a destination is
    /// the caller's to replace - the extraction says so - so this is a plain create and it
    /// does not move the old file aside first. That difference is the whole point of
    /// having a staging name: `<dest>.catzip-partial` is a name this run promises to own,
    /// `<dest>` is one it admits to overwriting. The create is
    /// [`crate::archive::create_member`], which refuses a reparse point at that name as
    /// part of opening it (the format specification §6), so no separate stat precedes it.
    fn create(&self, i: usize, dest: &Path) -> Result<File> {
        let path = self.write_path(dest);
        let f = match self.mode {
            WriteMode::Stage => take_staging(&path)?,
            // One open, and the open is what refuses a link at the member's own name.
            WriteMode::Direct => crate::archive::create_member(&path)?,
        };
        self.mark_made(i);
        Ok(f)
    }

    /// The handle a member's next slice goes to.
    ///
    /// `fresh` says this run has not created entry `i` yet. In [`WriteMode::Stage`] the
    /// create pass made every staging file up front, so the common path is a plain open; a
    /// file that is missing after all (a create pass that did not run) is created here
    /// instead of failing. In [`WriteMode::Direct`] nothing was created up front on
    /// purpose: a member's first write is the first moment its bytes are proved, so that
    /// is where the file appears, and a member made entirely of blocks that never verify
    /// never exists at all.
    fn open_write(&self, i: usize, dest: &Path, fresh: bool) -> Result<File> {
        if fresh {
            return self.create(i, dest);
        }
        let path = self.write_path(dest);
        crate::archive::open_staging_for_write(&path)
            .map_err(|e| Error::io(format!("open {}: {e}", path.display()), &e))
    }

    /// The member's last byte is written: it is whole, and nothing will be written to it
    /// again. In [`WriteMode::Direct`] it is already at its destination and this is what
    /// takes it off the list a refusal deletes - a member that finished stays on disk even
    /// when a block later in the archive fails (the format specification §9). In [`WriteMode::Stage`] the
    /// member is still a staging file and `commit` moves it, so the flag stays set.
    fn finish(&self, i: usize) {
        if self.mode == WriteMode::Direct {
            self.made[i].store(false, Ordering::Relaxed);
        }
    }

    /// Whether entry `i` is a file this run created and has not finished.
    fn is_made(&self, i: usize) -> bool {
        self.made[i].load(Ordering::Relaxed)
    }

    /// Give entry `i` the modification time the archive recorded for it, on a handle this
    /// run already holds, and remember that it has one so `commit` does not open the file
    /// again for the same reason.
    fn stamp(&self, i: usize, handle: &File, mtime: i64) {
        if self.stamped[i].swap(true, Ordering::Relaxed) || mtime == 0 {
            return;
        }
        apply_mtime(handle, mtime);
    }

    /// Move one verified member into place and forget its staging file.
    fn commit(&self, i: usize, dest: &Path, mtime: i64) -> Result<()> {
        if !self.is_made(i) {
            return Ok(());
        }
        self.made[i].store(false, Ordering::Relaxed);
        let part = self.write_path(dest);
        // The mtime goes on before the rename, while the bytes are still at a path this
        // run owns: a rename preserves the time on both platforms, and setting it after
        // the member is visible would leave a window where a watcher sees "now". The
        // common path applied it at the last write; this is the fallback for a member
        // whose bytes never reached the size the metadata declares.
        if mtime != 0 && !self.stamped[i].swap(true, Ordering::Relaxed) {
            if let Ok(f) = std::fs::OpenOptions::new().write(true).open(&part) {
                apply_mtime(&f, mtime);
            }
        }
        if self.mode == WriteMode::Direct {
            // The member is already at its destination: the first write created it there
            // and its blocks were proved before that, so there is nothing to move.
            return Ok(());
        }
        if let Err(e) = fs::rename(&part, dest) {
            // The entry left the made list above, and that list is now the whole set of
            // staging files a failed run still has to delete - so a rename that fails here
            // is the last chance to remove this one. Without it, a destination that cannot
            // be replaced (a directory, a file another process holds open) leaves
            // `<dest>.catzip-partial` behind for good, which is the case the staging design
            // exists to prevent. `a regression test`:
            // `a_failed_rename_still_deletes_its_staging_file`.
            let _ = fs::remove_file(&part);
            return Err(Error::io(
                format!("rename {} -> {}: {e}", part.display(), dest.display()),
                &e,
            ));
        }
        Ok(())
    }

    /// Delete every file this extraction created and did not finish.
    ///
    /// In [`WriteMode::Stage`] that is every staging file, and no destination has been
    /// touched. In [`WriteMode::Direct`] it is the members this run had started writing -
    /// the one whose block failed, and any other member in flight - so a refused extraction
    /// leaves no half-written file behind. A member that finished before the failure stays:
    /// its bytes came from blocks that verified, and that is the trade the format specification §9 documents.
    fn discard(&self) {
        let dests = self.dests.lock().unwrap();
        for (i, made) in self.made.iter().enumerate() {
            if !made.load(Ordering::Relaxed) {
                continue;
            }
            let Some(dest) = dests.get(i) else { continue };
            if dest.as_os_str().is_empty() {
                continue;
            }
            let _ = fs::remove_file(self.write_path(dest));
        }
    }
}

/// Give a member the modification time the archive recorded for it.
///
/// Best effort on purpose: a read-only destination, a filesystem with no such time or a
/// timestamp outside what the platform can represent must not fail an extraction whose
/// bytes already verified. `0` is the unknown sentinel the writer emits.
fn apply_mtime(f: &File, mtime: i64) {
    if mtime == 0 {
        return;
    }
    let t = if mtime >= 0 {
        std::time::SystemTime::UNIX_EPOCH
            .checked_add(std::time::Duration::from_secs(mtime as u64))
    } else {
        std::time::SystemTime::UNIX_EPOCH
            .checked_sub(std::time::Duration::from_secs(mtime.unsigned_abs()))
    };
    if let Some(t) = t {
        let _ = f.set_modified(t);
    }
}

impl Archive {
    pub fn open(path: &Path) -> Result<Self> {
        let mut f = File::open(path)
            .map_err(|e| Error::io(format!("open {}: {e}", path.display()), &e))?;
        let len = f
            .metadata()
            .map_err(|e| Error::io(format!("stat {}: {e}", path.display()), &e))?
            .len();
        if len < (format::HEADER_BYTES + format::FOOTER_BYTES) as u64 {
            return Err(Error::Truncated);
        }
        let mut hb = [0u8; format::HEADER_BYTES];
        f.read_exact(&mut hb).map_err(|_| Error::Truncated)?;
        let header = format::Header::parse(&hb)?;

        f.seek(SeekFrom::End(-(format::FOOTER_BYTES as i64)))
            .map_err(|e| Error::io(format!("seek: {e}"), &e))?;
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
        // the format specification §2: the index region ends where the footer begins, so the three numbers
        // have to add up. Without this a re-signed footer could declare an index region
        // longer than the record it holds - the extra bytes being the footer's own tail -
        // and the archive opened, with the surplus silently ignored.
        if end_index
            .checked_add(format::FOOTER_BYTES as u64)
            .ok_or(Error::Corrupt("index span overflow"))?
            != footer.total_len
        {
            return Err(Error::Corrupt("index region does not end at the footer"));
        }

        // index record
        f.seek(SeekFrom::Start(footer.index_off))
            .map_err(|e| Error::io(format!("seek: {e}"), &e))?;
        let mut ib = vec![0u8; footer.index_len as usize];
        f.read_exact(&mut ib).map_err(|_| Error::Truncated)?;
        let mut q = 0usize;
        let (kind, rlen, rstart) = format::record_at(&ib, &mut q)?;
        if kind != kinds::INDEX {
            return Err(Error::Corrupt("index record has the wrong kind"));
        }
        // the format specification §2: the index region is one INDEX record, and its bytes are the
        // record's. `record_at` accepts a record *shorter* than the region that holds
        // it, so anything after the record was read, covered by no checksum, and
        // ignored - eight bytes appended to the index region left `list`, `test`,
        // `info`, `extract` and `repair` all reporting success on a file no writer
        // emits. A skippable record is the format's extension point (§3); dead bytes
        // are not, so the surplus is a refusal.
        if rstart + rlen != ib.len() {
            return Err(Error::Corrupt(
                "index region holds bytes after its index record",
            ));
        }
        // 1.9: a `dedup` entry names the entry it reuses instead of copying its span. The
        // header bit is what says so, because the two forms are different record lengths and
        // an older reader must refuse the archive rather than parse one out of the middle of
        // the other (`format::features::DEDUP_BY_INDEX`).
        let dedup_by_index = header.required_features & format::features::DEDUP_BY_INDEX != 0;
        // Which digest table the index holds is the archive's version talking, not the
        // index's own bytes: a per-block table has no count and one slot per block, a
        // per-member one has a count and one slot per file (or per entry, before 1.8).
        let digest_layout = if header.required_features & format::features::BLOCK_DIGESTS != 0 {
            crate::archive::index::DigestLayout::PerBlock
        } else if header.required_features & format::features::SPARSE_DIGESTS != 0 {
            crate::archive::index::DigestLayout::Sparse
        } else {
            crate::archive::index::DigestLayout::Dense
        };
        let index = Index::decode(&ib[rstart..rstart + rlen], digest_layout)?;
        if index.blocks.len() as u64 != footer.block_count {
            return Err(Error::Corrupt("index block count does not match footer"));
        }
        // The data region is the only place a block may live (the format specification §2: header,
        // metadata, data, index, footer, in that order), and `end_meta`/`index_off`
        // are where it starts and ends. Nothing checked a block's `record_offset`
        // against them: a re-signed index could name a byte anywhere in the file -
        // or an offset past its end - and five read paths seek straight to it
        // (`block_header_at`, `verify_stored`, `read_blocks_parallel`, the anchor
        // wave, `repair`). Bound every offset once, here, so all five share it.
        let header_len = if header.required_features & format::features::LEAN_BLOCKS != 0 {
            format::LEAN_BLOCK_HEADER_BYTES as u64
        } else {
            format::BLOCK_HEADER_BYTES as u64
        };
        check_block_offsets(&index, end_meta, footer.index_off, header_len)?;
        // The bounds above say every block *lies inside* the region; they do not say
        // the region is *made of* blocks. Nothing walked it, so bytes between two
        // blocks - or between the last block and the index - were never looked at by
        // any command except `repair`, which walks the region for its parity records
        // (`recovery_map`): one archive was `ok` to `list`, `test` and `extract` and
        // "record runs past the block region" to `repair`. the format specification §2 allows nothing
        // between the regions but records, so check the tiling once, here, and every
        // command shares the verdict.
        check_data_tiling(&mut f, &index, end_meta, footer.index_off, header_len)?;

        // 1.8 stores one digest per *file* member; every earlier version stores one per
        // entry, so the two agree only by accident and the feature bit decides which is
        // meant. A sparse table no longer implies the entry count, and `META_END` (under
        // the region digest) is where that count comes from instead. 1.9 stores one digest
        // per *block* over decoded bytes, so no table implies the entry count at all.
        let per_block = digest_layout == crate::archive::index::DigestLayout::PerBlock;
        let sparse = digest_layout == crate::archive::index::DigestLayout::Sparse;
        let expected = if per_block || sparse {
            None
        } else {
            Some(footer.entry_count)
        };
        // A block table is exactly one slot per block; `Index::decode` refuses any other
        // length, and this is the cross-check against the footer's block count.
        if per_block && index.digests.len() != index.blocks.len() {
            return Err(Error::Corrupt(
                "index does not carry one digest per block",
            ));
        }

        // metadata
        f.seek(SeekFrom::Start(footer.meta_off))
            .map_err(|e| Error::io(format!("seek: {e}"), &e))?;
        let mut mb = vec![0u8; footer.meta_len as usize];
        f.read_exact(&mut mb).map_err(|_| Error::Truncated)?;
        let copy = find_meta_copy(&mb);
        // The fallback covers *unpacking* as well as walking, and it yields the region the
        // entries came from so later records are read from the same bytes. It used to
        // cover only the walk, because the token lane fails softly - a flipped byte
        // decodes to garbage that the region digest then rejects - while a model-coded
        // payload fails hard inside the decoder ("match distance beyond block start"), and
        // `?` turned that into a refused archive even when `--meta-copy` held a clean
        // copy. A region that cannot be unpacked is exactly the damage the copy exists
        // for, and the copy carries every record the primary does.
        let (region, mut entries, meta_entries): (Vec<u8>, Vec<Entry>, u64) =
            match unpack_meta_pack(mb) {
                Ok(p) => match walk_metadata(&p, expected, dedup_by_index) {
                    Ok((e, n)) => (p, e, n),
                    Err(err) => match copy {
                        Some(c) => {
                            let (e, n) = walk_metadata(&c, expected, dedup_by_index)?;
                            (c, e, n)
                        }
                        None => return Err(err),
                    },
                },
                Err(err) => match copy {
                    Some(c) => {
                        let (e, n) = walk_metadata(&c, expected, dedup_by_index)?;
                        (c, e, n)
                    }
                    None => return Err(err),
                },
            };
        if dedup_by_index {
            // The entry records are walked; now turn "the one I reuse" into a span, which is
            // what every path below already understands.
            resolve_dedup_spans(&mut entries)?;
        }
        if entries.len() as u64 != meta_entries {
            return Err(Error::Corrupt("metadata entry count does not match footer"));
        }
        // 1.8 took the *digest* count out of the footer's jurisdiction, not the entry
        // count: `META_END` carries the same number under the region digest and the two
        // must agree, or a re-signed footer shrinks the walk of every later reader
        // (a regression test zeroes this field and expects a refusal at `open`).
        if (sparse || per_block) && footer.entry_count != meta_entries {
            return Err(Error::Corrupt("metadata entry count does not match footer"));
        }
        // The table is exactly the members that have content (1.8), exactly the entries
        // (before it), or exactly the blocks (1.9). Either way a short or long table is a
        // refusal.
        let file_members = entries
            .iter()
            .filter(|e| e.kind == EntryKind::File)
            .count() as u64;
        if per_block {
            // already checked against the block list above
        } else if sparse {
            if index.digests.len() as u64 != file_members {
                return Err(Error::Corrupt(
                    "index digest count does not match the file members",
                ));
            }
        } else if index.digests.len() as u64 != meta_entries {
            return Err(Error::Corrupt("index digest count does not match footer"));
        }
        if entries.len() as u64 > format::MAX_ENTRIES {
            return Err(Error::Corrupt("too many entries"));
        }
        let starts = index.block_starts();
        let total_raw = *starts.last().unwrap_or(&0);
        // A stored path may name a Windows device when the archive declares
        // `EXOTIC_PATHS` (the format specification §6). That is a *storage* fact, not a decode hazard:
        // listing, testing and verifying such an archive are all sound, because nothing
        // is created. The refusal belongs where a file would be created, which is
        // `pathsafe::destination` - it is a platform rule, not a format one.
        // A 1.8 table is walked alongside the entries: a file takes the next slot, a
        // directory or symlink has none and keeps the empty digest it always had. An
        // earlier table has one slot per entry, including the directories, and has to be
        // indexed by position - mixing the two rules shifts every digest after the first
        // directory, which the content check then reports as corruption on a good file.
        let mut slot = 0usize;
        for (i, e) in entries.iter_mut().enumerate() {
            pathsafe::validate_for_extract_with(&e.path, true)?;
            if per_block {
                // 1.9: no member table. Every member's bytes are covered by the digest of
                // the block that holds them, checked in `decode_payload` before a byte is
                // written, so there is nothing here to bind a slot to.
                e.digest = 0;
            } else if sparse {
                if e.kind == EntryKind::File {
                    e.digest = *index.digests.get(slot).ok_or(Error::Corrupt(
                        "digest table shorter than the file members",
                    ))?;
                    slot += 1;
                }
            } else {
                e.digest = *index
                    .digests
                    .get(i)
                    .ok_or(Error::Corrupt("digest table shorter than the entry count"))?;
            }
        }
        // The other half of the `EXOTIC_PATHS` rule (the format specification §6): the bit is a permission,
        // not an assertion. A member that needs it while the header does not carry it makes
        // the archive contradict itself - the one thing a reader must not paper over, since
        // an extractor decides from the bit whether a name is safe to create. The converse
        // (the bit set, no member needing it) is legal and does nothing: a writer may store
        // a batch of trees and declare up front, and refusing that would break a reader for
        // no gain. Both directions are tested.
        let declares_exotic = header.required_features & format::features::EXOTIC_PATHS != 0;
        if !declares_exotic {
            for e in &entries {
                if e.path.split('/').any(pathsafe::is_device_component) {
                    return Err(Error::Corrupt(
                        "a member names a Windows device but the archive does not declare EXOTIC_PATHS",
                    ));
                }
            }
        }

        // Two members with one name would make extraction order-dependent: the second
        // `File::create` truncates what the first wrote, and both of them overwrite
        // whatever was already at that path. the format specification §4 invariant I5 forbids it ("two
        // entries MUST NOT have the same `path`"), and `writer.rs` refuses the input,
        // so no archive this crate wrote can reach here - a hand-built, third-party or
        // re-signed one can, and the member path is an instruction to write a file.
        // The check belongs in `open`, not in `extract`: `list`, `test` and `info` must
        // not present an archive that cannot be extracted safely.
        let mut names: HashSet<&str> = HashSet::with_capacity(entries.len());
        for e in &entries {
            if !names.insert(e.path.as_str()) {
                return Err(Error::Corrupt("duplicate member path"));
            }
        }

        // A 1.5 archive stores the unique chunks and keeps every entry offset in the
        // logical stream, so the map has to be there whenever the feature is on.
        let cdc = find_cdc_map(&region)?;
        if header.required_features & format::features::CDC != 0 && cdc.is_none() {
            return Err(Error::Corrupt("archive declares chunk dedupe without a map"));
        }
        // the format specification §8: a chunk record names a byte range of the *decoded block stream*, and
        // nothing bounded it against that stream. `CdcMap::new` only checks the lengths (they
        // have to add up to `logical_len`), so a re-signed map could put a chunk at
        // `u64::MAX - 4` and every span it produced was arithmetic the reader could not do:
        // `runs` computes `offset + inside` and `spans` computes `soff + len`, both on
        // numbers a hostile writer chose. With overflow checks on (the profile `cargo test`
        // runs) that is a panic on a well-formed archive; in the release build it wraps, the
        // wrapped offset lands outside every block, and the member is written with **fewer
        // bytes than the archive declares and no error**, because a 1.9 member is proved by
        // its blocks rather than by its own digest. Bound every chunk here, once, so both
        // reads share the verdict - the same argument as `check_block_offsets`.
        if let Some(map) = &cdc {
            check_chunk_offsets(map, total_raw)?;
        }

        // Where each member starts in the *stored* stream.
        //
        // Without a map an entry carries that itself: `(first_block, first_offset)`
        // indexes the decoded block concatenation. A map changes what the blocks
        // hold - the unique chunks, not the members - so those fields then index the
        // logical stream, which the writer produced by concatenating the members in
        // entry order. Recovering each start is therefore a running sum, and a
        // `dedup` member reuses the start of the identical member before it, exactly
        // as the writer laid them out.
        let mut logical: Vec<u64> = Vec::new();
        match &cdc {
            None => {
                for e in &entries {
                    if e.kind == EntryKind::File && e.size > 0 {
                        if e.first_block >= index.blocks.len() as u64 {
                            return Err(Error::Corrupt("entry points past the last block"));
                        }
                        let start = starts
                            .get(e.first_block as usize)
                            .copied()
                            .ok_or(Error::Corrupt("entry block out of range"))?;
                        let s = start
                            .checked_add(e.first_offset)
                            .and_then(|s| s.checked_add(e.size))
                            .ok_or(Error::Corrupt("entry span overflow"))?;
                        if s > total_raw {
                            return Err(Error::Corrupt("entry extends past the data area"));
                        }
                    }
                }
            }
            Some(map) => {
                logical = Vec::with_capacity(entries.len());
                let mut cur = 0u64;
                let mut by_content: HashMap<(u64, u64), u64> = HashMap::new();
                for e in entries.iter() {
                    if e.kind != EntryKind::File || e.size == 0 {
                        logical.push(cur);
                        continue;
                    }
                    // `e.digest` is the entry's own content hash, filled in above by
                    // walking the table over the file members. Indexing the table by the
                    // *entry* index was the pre-1.8 assumption and is off by the number
                    // of directories as soon as one precedes the member.
                    if e.dedup {
                        // 1.9 names the entry itself, so the original's start is one
                        // lookup; before it the only key was `(size, content digest)`.
                        let s = match e.dedup_original {
                            Some(o) => *logical.get(o as usize).ok_or(Error::Corrupt(
                                "duplicate member without its original",
                            ))?,
                            None => by_content
                                .get(&(e.size, e.digest))
                                .copied()
                                .ok_or(Error::Corrupt(
                                    "duplicate member without its original",
                                ))?,
                        };
                        logical.push(s);
                        continue;
                    }
                    by_content.insert((e.size, e.digest), cur);
                    logical.push(cur);
                    cur = cur
                        .checked_add(e.size)
                        .ok_or(Error::Corrupt("member span overflow"))?;
                }
                if cur != map.logical_len {
                    return Err(Error::Corrupt(
                        "chunk map length does not match the member sizes",
                    ));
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
            cdc,
            logical,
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
    /// Does this block prime from the archive's anchor (its first block) rather than
    /// from its predecessor? One seek, meant for `info` and tests.
    pub fn block_uses_dict_anchor(&self, block: usize) -> Result<bool> {
        let mut f = File::open(&self.path)
            .map_err(|e| Error::io(format!("open {}: {e}", self.path.display()), &e))?;
        let h = self.block_header_at(&mut f, block)?;
        Ok(h.flags & format::BLOCK_FLAG_DICT_ANCHOR != 0)
    }

    pub fn block_uses_history(&self, block: usize) -> Result<bool> {
        let mut f = File::open(&self.path)
            .map_err(|e| Error::io(format!("open {}: {e}", self.path.display()), &e))?;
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
    ///
    /// In a 1.9 archive the header is twelve bytes and the lengths, codec and filter come
    /// from the descriptor (`LEAN_BLOCKS`), so `BlockHeader` is assembled here rather than
    /// read. The two checks below - the block's own index and its lengths - are what a
    /// 32-byte header could make against the index; with a lean header there is no second
    /// copy left to disagree, which is the trade the format specification §5 names.
    fn block_header_at(&self, f: &mut File, block: usize) -> Result<format::BlockHeader> {
        self.block_header_at_inner(f, block)
            .map_err(|e| about_block(block, e))
    }

    fn block_header_at_inner(&self, f: &mut File, block: usize) -> Result<format::BlockHeader> {
        let d = *self
            .index
            .blocks
            .get(block)
            .ok_or(Error::Corrupt("block index out of range"))?;
        f.seek(SeekFrom::Start(d.record_offset))
            .map_err(|e| Error::io(format!("seek: {e}"), &e))?;
        let h = if self.header.required_features & format::features::LEAN_BLOCKS != 0 {
            let mut hb = [0u8; format::LEAN_BLOCK_HEADER_BYTES];
            f.read_exact(&mut hb).map_err(|_| Error::Truncated)?;
            format::BlockHeader::parse_lean(
                &hb,
                block as u32,
                d.raw_len,
                d.stored_len,
                d.codec,
                d.filter,
            )?
        } else {
            let mut hb = [0u8; format::BLOCK_HEADER_BYTES];
            f.read_exact(&mut hb).map_err(|_| Error::Truncated)?;
            let h = format::BlockHeader::parse(&hb)?;
            if h.block_index as usize != block {
                return Err(Error::Corrupt("block index does not match its position"));
            }
            if h.stored_len != d.stored_len || h.raw_len != d.raw_len {
                return Err(Error::Corrupt("block header disagrees with the index"));
            }
            h
        };
        // the format specification §5.3.1: bit1 says "my history is the archive's first block", so it
        // is meaningless without bit0 ("I have history") and impossible on block 0
        // itself. Neither combination was checked, and a reader that honours bit1 while
        // ignoring bit0 primes from the wrong dictionary - a decode that is silently
        // wrong rather than refused.
        if h.flags & format::BLOCK_FLAG_DICT_ANCHOR != 0 {
            if h.flags & format::BLOCK_FLAG_HISTORY == 0 {
                return Err(Error::Corrupt("anchored block without the history flag"));
            }
            if block == 0 {
                return Err(Error::Corrupt("block 0 cannot name itself an anchor"));
            }
        }
        // the format specification §5, §7: a flag bit announces a feature the header has to declare, because
        // that declaration is what an older reader refuses. The mask in
        // `BlockHeader::parse` covers bits this build does not define; this is the direction
        // no checksum covers - a block that *uses* a feature the header does not declare.
        // The two history bits are covered by `HISTORY` (an anchor block is a history block
        // that names block 0), so one test covers them. Without it the feature word is a
        // comment: a writer that forgot to patch the header would produce an archive that
        // this reader decodes and a 1.0 reader decodes differently.
        if h.flags & (format::BLOCK_FLAG_HISTORY | format::BLOCK_FLAG_DICT_ANCHOR) != 0
            && (self.header.required_features & format::features::HISTORY) == 0
        {
            return Err(Error::Corrupt(
                "block sets a history flag but the archive does not declare the HISTORY feature",
            ));
        }
        // The same rule for the length declaration, and it is the one 1.12 added: a block that
        // sets bit2 without the `DEFLATE` bit is either a writer that forgot the header or an
        // archive whose header was rewritten, and both have to be refused here rather than
        // decoded by a rule the header never promised.
        if h.flags & format::BLOCK_FLAG_TRANSFORM_LEN != 0
            && (self.header.required_features & format::features::DEFLATE) == 0
        {
            return Err(Error::Corrupt(
                "block declares a transformed length but the archive does not declare the \
                 DEFLATE feature",
            ));
        }
        Ok(h)
    }

    /// Parse a block header and keep where it came from, so a later read can skip
    /// straight to the payload. `read_blocks_parallel` used to walk the headers of a
    /// whole window and then re-read each one per block inside the workers, i.e. two
    /// seeks and two CRC checks per block for the same 32 bytes.
    fn header_and_offset(&self, f: &mut File, block: usize) -> Result<(u64, format::BlockHeader)> {
        let h = self.block_header_at(f, block)?;
        let off = self.index.blocks[block].record_offset;
        Ok((off, h))
    }

    /// Check a block's decoded bytes against the index's per-block digest, when the archive
    /// carries one (1.9).
    ///
    /// This is the whole of a 1.9 archive's content integrity, and it runs *before* a byte
    /// of the block reaches a file or a sink: a member's bytes are a slice of blocks that
    /// each verified here, so the guarantee is the same XXH64 over the same content that a
    /// per-member table gave, at one slot per block instead of one per member. It also
    /// catches the one thing the stored digest cannot: a payload whose *stored* bytes are
    /// intact but which decodes to the wrong bytes - the wrong dictionary, the wrong model,
    /// a flag bit that a writer meant and a reader ignored.
    fn check_block_digest(&self, h: &format::BlockHeader, raw: &[u8]) -> Result<()> {
        let Some(want) = self.index.block_digest(h.block_index as usize) else {
            return Ok(());
        };
        if crate::xxh64::xxh64(raw) != want {
            return Err(Error::Corrupt("block content digest mismatch"));
        }
        Ok(())
    }

    /// The same check for a block whose decoded bytes are *already known* to hash to
    /// `verified`, because something else in this function hashed exactly those bytes and
    /// verified the result.
    ///
    /// Nothing is taken on trust: the caller still compares a measured 64-bit value against
    /// the index's, and the only case that reaches this is a stored block, where the decoded
    /// block *is* the stored payload (`codec::CODEC_STORE`, `FILTER_NONE`, and the lengths
    /// proved equal). Hashing that buffer a second time would be a second pass over the block
    /// to recompute a value the archive has already handed us, on the lane where `random` and
    /// every incompressible member spend a whole extra pass doing it; the test is the same
    /// one, `xxh64(raw) == want`, because `xxh64(raw)` is `h.stored_digest`.
    fn check_block_digest_known(&self, h: &format::BlockHeader, verified: u64) -> Result<()> {
        let Some(want) = self.index.block_digest(h.block_index as usize) else {
            return Ok(());
        };
        if verified != want {
            return Err(Error::Corrupt("block content digest mismatch"));
        }
        Ok(())
    }

    /// Read and decode the payload of `h`, which must follow `h` in the file.
    fn decode_payload(
        &self,
        f: &mut File,
        h: &format::BlockHeader,
        dict: Option<&[u8]>,
        scratch: &mut PayloadScratch,
    ) -> Result<Vec<u8>> {
        self.decode_payload_inner(f, h, dict, scratch)
            .map_err(|e| about_block(h.block_index as usize, e))
    }

    fn decode_payload_inner(
        &self,
        f: &mut File,
        h: &format::BlockHeader,
        dict: Option<&[u8]>,
        scratch: &mut PayloadScratch,
    ) -> Result<Vec<u8>> {
        let mut out = Block::default();
        self.decode_payload_into(f, h, dict, scratch, &mut out)?;
        Ok(out.into_vec())
    }

    /// The same decode, into a buffer the caller owns and may be recycling.
    ///
    /// `dst` is filled in place and left with `dst.bytes() == raw_len`. A caller that hands
    /// the same `Block` back for the next block - the extract pipeline does, once per
    /// worker - pays the block's allocation and its zero-fill once instead of per block;
    /// see [`Block`] and [`codec::decode_in_place`].
    fn decode_payload_into(
        &self,
        f: &mut File,
        h: &format::BlockHeader,
        dict: Option<&[u8]>,
        scratch: &mut PayloadScratch,
        dst: &mut Block,
    ) -> Result<()> {
        let read_on = crate::archive::extract_prof::on();
        let t_read = read_on.then(std::time::Instant::now);
        let payload = scratch.fill(f, h.stored_len as usize)?;
        if let Some(t) = t_read {
            crate::archive::extract_prof::span(
                &crate::archive::extract_prof::READ_NS,
                t.elapsed(),
            );
        }
        // `CAT_DEC_PROFILE`: the span of this block's decode, and the one full pass over
        // the block's *compressed* bytes that every decode pays before a codec runs.
        let dec_on = crate::archive::dec_prof::on();
        let t_dec = dec_on.then(std::time::Instant::now);
        let t_dig = dec_on.then(std::time::Instant::now);
        if codec::stored_digest(payload) != h.stored_digest {
            return Err(Error::Corrupt("block payload checksum mismatch"));
        }
        if let Some(t) = t_dig {
            crate::archive::dec_prof::span(&crate::archive::dec_prof::DIGEST_NS, t.elapsed());
        }
        // A block that declared its transformed length keeps it in the first bytes of its
        // *stored* payload: an unsigned LEB128 varint, then the codec payload. `stored_len`
        // covers both, so the digest above hashed exactly the declaration and the payload,
        // and everything below reads the payload *after* it. Stripping it here is the whole
        // point of the flag: a reader that accepted the bit and handed the varint on would
        // decode the right number of wrong bytes with a valid stored digest, and only the
        // block's content digest - after the file had been written - would notice.
        let transform = declared_transform_len(h, payload)?;
        let (transformed_len, payload) = match transform {
            Some((len, skip)) => (Some(len), &payload[skip..]),
            None => (None, payload),
        };
        // A stored block's payload *is* the block, and the line above has already proved
        // it byte for byte. Handing the buffer over instead of allocating a second
        // `raw_len` buffer and copying into it removes one full pass and one fresh
        // allocation per stored block - the whole cost of a stored block beyond the read
        // and the digest. `codec::decode` would do exactly this copy, and would reject a
        // filter or a length that does not match, so both are checked here.
        //
        // A block that declared a transformed length never takes it: the buffer it would hand
        // over still starts with the varint, so the payload is a *suffix* of it. Such a block
        // goes through the codec instead, which copies past the declaration and refuses a
        // declared length the payload does not have (`CODEC_STORE`'s own length check).
        let stored_as_is = transform.is_none()
            && h.codec == codec::CODEC_STORE
            && h.filter == codec::FILTER_NONE
            && payload.len() == h.raw_len as usize;
        if stored_as_is {
            let raw = scratch.take(h.raw_len as usize);
            // The payload digest two lines up hashed exactly these bytes, so `h.stored_digest`
            // is `xxh64(raw)` and recomputing it is a full second pass over the block for an
            // answer already in hand. The index's slot is still compared, so a wrong content
            // digest is refused here exactly as before.
            self.check_block_digest_known(h, h.stored_digest)?;
            dst.set_owned(raw);
            if let Some(t) = t_dec {
                crate::archive::dec_prof::span(
                    &crate::archive::dec_prof::TOTAL_NS,
                    t.elapsed(),
                );
                crate::archive::dec_prof::BLOCKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                crate::archive::dec_prof::OUT_BYTES.fetch_add(
                    u64::from(h.raw_len),
                    std::sync::atomic::Ordering::Relaxed,
                );
            }
            return Ok(());
        }
        let raw_len = h.raw_len as usize;
        // The one lane whose decoder writes a caller's buffer from its first byte to its
        // last: method 15 with no word transform, which is what the `fastest` profile
        // emits. It gets the recycled buffer, so after the first block it pays neither
        // the allocation nor the zero-fill. A block that declared a transformed length is
        // excluded: `fills_in_place` reads the method byte and the length fields out of the
        // payload, and a declared length is neither the block's length nor the payload's.
        //
        // Everything else keeps exactly the path it had - `codec::decode_with_dict` into
        // a `Vec` sized to the block, which is then handed to `dst` - because a lane that
        // assembles its output through a `Vec` (an entropy stage, the CM and PQ models, a
        // column filter's transpose, a stored block's handed-over payload) would pay a
        // second full copy to land in a slice instead. `fast::fills_in_place` is the same
        // question the decoder itself asks, so the two cannot disagree.
        if transformed_len.is_none()
            && h.codec == codec::CODEC_FAST
            && h.filter == codec::FILTER_NONE
            && crate::fast::fills_in_place(payload)
        {
            let need = raw_len.saturating_add(crate::fast::M15_SLACK);
            let buf = dst.ensure(need);
            crate::fast::decode_block_in_place(payload, buf, raw_len)?;
            dst.len = raw_len;
        } else {
            // Not the in-place lane: hand the recycled buffer back *before* the codec
            // allocates the one it will use, so a 64 MiB block under a 4 MiB budget does
            // not cost two of them - `a regression test` measures exactly that.
            dst.release();
            // The buffer the codec assembles into is sized to what it has to *produce*: a
            // declared transformed length can be larger than the block (a filter that
            // expands), and the bound in `declared_transform_len` is what keeps that from
            // being an allocation an archive asks for without carrying the bytes.
            let mut out = Vec::with_capacity(transformed_len.map_or(raw_len, |n| raw_len.max(n)));
            codec::decode_with_dict(
                h.codec,
                h.filter,
                payload,
                &mut out,
                raw_len,
                transformed_len,
                dict,
            )?;
            dst.set_owned(out);
        }
        self.check_block_digest(h, dst.bytes())?;
        if let Some(t) = t_dec {
            crate::archive::dec_prof::span(&crate::archive::dec_prof::TOTAL_NS, t.elapsed());
            crate::archive::dec_prof::BLOCKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            crate::archive::dec_prof::OUT_BYTES
                .fetch_add(u64::from(h.raw_len), std::sync::atomic::Ordering::Relaxed);
        }
        Ok(())
    }

    /// The bytes an anchored block decodes against: the anchor's last
    /// [`codec::PRIME_TAIL_MAX`] bytes.
    ///
    /// The writer keeps only that tail of block 0 (`Writer::anchor_tail`), so the history
    /// the codec primed from is the tail and not the whole block. A predecessor chain
    /// hands over a whole block instead, which is why the slice belongs here and not in
    /// the codec: a decoder has to present exactly the window the encoder was given, or a
    /// lane that references the window's *start* - the XOR delta (`filters::FILTER_PREV`)
    /// - begins at a different byte and the block decodes to garbage.
    fn anchor_window(anchor: &[u8]) -> &[u8] {
        &anchor[anchor.len().saturating_sub(codec::PRIME_TAIL_MAX)..]
    }

    /// Decode blocks primed from the archive's anchor instead of a chain.
    ///
    /// The anchor is block 0. It is decoded first, unconditionally, because every anchored
    /// block in the wave needs its bytes; then the requested blocks are decoded against it
    /// in parallel - one serial step and a wave, which is the entire reason the flag exists.
    fn decode_anchor_wave(
        &self,
        f: &mut File,
        wanted: &[usize],
        threads: usize,
        budget: u64,
    ) -> Result<Vec<Vec<u8>>> {
        let n = wanted.len();
        let header_len = self.block_header_len();
        let mut headers = Vec::with_capacity(n);
        let mut worst_mem: u64 = 0;
        for &b in wanted {
            let (off, h) = self.header_and_offset(f, b)?;
            if h.codec == crate::codec::CODEC_CM || h.codec == crate::codec::CODEC_PQ {
                let mut prefix = [0u8; 12];
                f.seek(SeekFrom::Start(off + header_len))
                    .map_err(|e| Error::io(format!("seek: {e}"), &e))?;
                let got = f.read(&mut prefix).map_err(|_| Error::Truncated)?;
                let declared = if h.codec == crate::codec::CODEC_PQ {
                    crate::pq::declared_memory(&prefix[..got])
                } else {
                    crate::cm::declared_memory(&prefix[..got])
                };
                worst_mem = worst_mem.max(declared);
            }
            headers.push((off, h));
        }
        let threads = threads.max(1).min(n).min(decode_slots(budget, worst_mem));
        // Block 0 always, and always cold: it is both the anchor and a block the caller may
        // have asked for, so decoding it once here is what makes the wave sound.
        let (a_off, a_h) = self.header_and_offset(f, 0)?;
        f.seek(SeekFrom::Start(a_off + header_len))
            .map_err(|e| Error::io(format!("seek: {e}"), &e))?;
        let mut scratch = PayloadScratch::new();
        let anchor: Vec<u8> = self.decode_payload(f, &a_h, None, &mut scratch)?;
        let mut out: Vec<Option<Vec<u8>>> = (0..n).map(|_| None).collect();
        // The anchor's own slot, if it was requested, is already in hand.
        if let Some(pos) = wanted.iter().position(|&b| b == 0) {
            out[pos] = Some(anchor.clone());
        }
        if threads == 1 {
            for (i, (off, h)) in headers.iter().enumerate() {
                if out[i].is_some() {
                    continue;
                }
                f.seek(SeekFrom::Start(*off + header_len))
                    .map_err(|e| Error::io(format!("seek: {e}"), &e))?;
                let dict = if h.flags & format::BLOCK_FLAG_DICT_ANCHOR != 0 {
                    Some(Self::anchor_window(&anchor))
                } else {
                    None
                };
                out[i] = Some(self.decode_payload(f, h, dict, &mut scratch)?);
            }
        } else {
            let next = AtomicUsize::new(0);
            let slots: Mutex<Vec<Option<Vec<u8>>>> = Mutex::new(out);
            let err: Mutex<Option<Error>> = Mutex::new(None);
            let anchor_ref = Some(Self::anchor_window(&anchor));
            std::thread::scope(|s| {
                for _ in 0..threads {
                    crate::archive::spawn_trace::note("pool");
                    let slots = &slots;
                    let err = &err;
                    let next = &next;
                    let headers = &headers;
                    s.spawn(move || {
                        let mut scratch = PayloadScratch::new();
                        let mut f = match File::open(&self.path) {
                            Ok(f) => f,
                            Err(e) => {
                                *err.lock().unwrap() = Some(Error::io(format!("open: {e}"), &e));
                                return;
                            }
                        };
                        loop {
                            let i = next.fetch_add(1, Ordering::Relaxed);
                            if i >= n {
                                break;
                            }
                            // The anchor's own slot is already decoded.
                            if slots.lock().unwrap()[i].is_some() {
                                continue;
                            }
                            let (off, h) = &headers[i];
                            let dict = if h.flags & format::BLOCK_FLAG_DICT_ANCHOR != 0 {
                                anchor_ref
                            } else {
                                None
                            };
                            let res = f
                                .seek(SeekFrom::Start(*off + header_len))
                                .map_err(|e| Error::io(format!("seek: {e}"), &e))
                                .and_then(|_| self.decode_payload(&mut f, h, dict, &mut scratch));
                            match res {
                                Ok(raw) => slots.lock().unwrap()[i] = Some(raw),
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
        out.into_iter()
            .map(|o| o.ok_or(Error::Corrupt("block not decoded")))
            .collect()
    }

    /// Decode a sorted run of blocks in one forward pass.
    ///
    /// Each block's history is its predecessor, so a run is a chain and the pass is
    /// serial by construction: block `k` costs one decode, not `k + 1`. `wanted`
    /// must be sorted and deduplicated; the walk starts at the nearest ancestor
    /// without a history prefix so the chain is anchored.
    /// `fill` is where the blocks this walk had to produce go when the caller has a cache
    /// to put them in. Dropping them is what made a chunk-mapped archive with history
    /// blocks quadratic: a chunk map hands `cached_block` one block at a time, and the
    /// chain behind each one was decoded again from its root. With `fill`, every block the
    /// walk decodes is offered to the cache - which is bounded, so this adds no memory
    /// promise the caller did not already make - and a run over `n` chained blocks costs
    /// `n` decodes instead of about `n²/2`.
    fn decode_chain(
        &self,
        f: &mut File,
        wanted: &[usize],
        fill: Option<&Mutex<BlockCache>>,
    ) -> Result<std::collections::HashMap<usize, Vec<u8>>> {
        let mut decoded = std::collections::HashMap::with_capacity(wanted.len());
        if wanted.is_empty() {
            return Ok(decoded);
        }
        let mut first = wanted[0];
        let mut steps = 0usize;
        // A predecessor the cache already holds is this walk's root: it can start where
        // the cached run ends instead of at the archive's own root. That is what keeps a
        // chunk map over chained blocks linear - filling the cache alone did not, because
        // the walk still re-decoded the whole prefix to reach the block it was asked for.
        let mut primed: Option<Arc<Vec<u8>>> = None;
        while first > 0 {
            let h = self.block_header_at(f, first)?;
            if h.flags & format::BLOCK_FLAG_HISTORY == 0 {
                break;
            }
            if let Some(cache) = fill {
                let held = cache.lock().unwrap().get(first - 1);
                if let Some(p) = held {
                    primed = Some(p);
                    break;
                }
            }
            first -= 1;
            steps += 1;
            if steps > MAX_HISTORY_CHAIN {
                return Err(Error::Unsupported("history chain too long"));
            }
        }
        let last = wanted[wanted.len() - 1];
        // One buffer for the whole run: a chain decodes every predecessor, so this is
        // the path where the per-block zero-fill cost the most.
        let mut scratch = PayloadScratch::new();
        let mut prev: Option<Arc<Vec<u8>>> = primed;
        // The anchor a `BLOCK_FLAG_DICT_ANCHOR` block primes from, and whether what is
        // in here *is* block 0.
        //
        // the format specification §5.3.1 names the reference exactly - "the window is block 0's last
        // `min(len, 16 MiB)` bytes" - and this used to prime an anchored block from the
        // run's first block, which is block 0 only when the chain walks all the way back
        // to it. A run that starts anywhere else (block 2 below and a plain history block
        // after it, which `read_blocks_parallel` sends down this path) decoded the delta
        // against block 2's window: an archive a conforming reader accepts was refused on
        // its entry digest, and one that referenced block 2 was accepted. Nothing this
        // writer emits can reach it - `ultra` anchors *every* history block, so the chain
        // never runs - which is exactly why it survived: no corpus can show it.
        let mut anchor_raw: Option<Arc<Vec<u8>>> = None;
        let mut anchor_is_block_zero = false;
        for cur in first..=last {
            let h = self.block_header_at(f, cur)?;
            let anchored = h.flags & format::BLOCK_FLAG_DICT_ANCHOR != 0;
            // Set when the anchored branch below decoded block 0 and left the file
            // positioned inside it, so the payload of `cur` has to be found again.
            let mut moved = false;
            let dict = if h.flags & format::BLOCK_FLAG_HISTORY != 0 {
                if cur == 0 {
                    return Err(Error::Corrupt("first block cannot use history"));
                }
                if anchored {
                    // Decode block 0 itself when the run started elsewhere. Paid only for
                    // an archive that mixes anchored and predecessor-primed blocks, which
                    // no writer plan here produces, so a real extraction never sees it.
                    if !anchor_is_block_zero {
                        let h0 = self.block_header_at(f, 0)?;
                        let raw0 = self.decode_payload(f, &h0, None, &mut scratch)?;
                        anchor_raw = Some(Arc::new(raw0));
                        anchor_is_block_zero = true;
                        moved = true;
                    }
                    match anchor_raw.as_deref() {
                        Some(d) => Some(Self::anchor_window(d)),
                        None => return Err(Error::Corrupt("missing anchor block")),
                    }
                } else {
                    match prev.as_deref() {
                        Some(d) => Some(d.as_slice()),
                        None => return Err(Error::Corrupt("missing history block")),
                    }
                }
            } else {
                None
            };
            if moved {
                // The payload starts right after its own header, and the index is where
                // the reader already found that header (`block_header_at` checked it).
                let at = self.index.blocks[cur].record_offset + self.block_header_len();
                f.seek(SeekFrom::Start(at))
                    .map_err(|e| Error::io(format!("seek: {e}"), &e))?;
            }
            let raw = Arc::new(self.decode_payload(f, &h, dict, &mut scratch)?);
            if anchor_raw.is_none() {
                // The first block of the run is the anchor only when it is block 0.
                anchor_is_block_zero = cur == 0;
                anchor_raw = Some(raw.clone());
            }
            if wanted.binary_search(&cur).is_ok() {
                decoded.insert(cur, (*raw).clone());
            } else if let Some(cache) = fill {
                // A predecessor this walk produced and the caller did not ask for. Left
                // here it was dropped, and the next request for it decoded the chain
                // again from its root.
                let stored = self.index.blocks[cur].codec == codec::CODEC_STORE;
                cache.lock().unwrap().put(cur, raw.clone(), stored)?;
            }
            prev = Some(raw);
        }
        Ok(decoded)
    }

    /// Decode every block in `wanted`, into buffers taken from `reuse`.
    ///
    /// `reuse` is the caller's free list of block buffers, and this call empties it: the
    /// buffers that were used come back inside the returned vector, and any it did not
    /// need are dropped with it. An empty `reuse` on the first chunk is the normal case -
    /// then every buffer is allocated here, sized by the block it holds - and from the
    /// second chunk on a worker decodes into a buffer it (or its predecessor) already
    /// wrote, which is what [`Block`] exists for.
    fn read_blocks_parallel(
        &self,
        wanted: &[usize],
        threads: usize,
        budget: u64,
        pool: &Mutex<DecodePool>,
        crew: Option<&DecodeCrew>,
        reuse: &mut Vec<Block>,
    ) -> Result<Vec<Block>> {
        let n = wanted.len();
        if n == 0 {
            return Ok(Vec::new());
        }
        // The archive handle comes from the pool: a chunk is not a file open. Taking it
        // also serialises chunk decodes against each other, which is what the pipeline
        // below needs anyway - only one chunk decodes at a time - and the handle is used
        // for the header scan, for the serial decode and by the workers through their own
        // slots, never twice at once.
        let mut borrowed = pool.lock().unwrap();
        let DecodePool {
            head,
            slots: workers,
        } = &mut *borrowed;
        let mut f = head;
        let header_len = self.block_header_len();
        let mut chained = false;
        // A block primed from the archive's anchor is *not* a chain link: once the anchor
        // is decoded, every such block is independent, which is the whole point of the
        // flag. Only a predecessor-primed block serialises its neighbours.
        let mut needs_anchor = false;
        for &b in wanted {
            let h = self.block_header_at(&mut f, b)?;
            if h.flags & format::BLOCK_FLAG_DICT_ANCHOR != 0 {
                needs_anchor = true;
            } else if h.flags & format::BLOCK_FLAG_HISTORY != 0 {
                chained = true;
                break;
            }
        }
        if needs_anchor && !chained {
            // The anchor wave decodes into buffers it builds itself (the anchor is cloned
            // for every dependent block), so it neither takes nor gives a recycled one.
            let raw = self.decode_anchor_wave(f, wanted, threads, budget)?;
            return Ok(raw.into_iter().map(Block::from_vec).collect());
        }
        // How many blocks may be decoded at once: the thread count, capped by what
        // their declared decoder memory fits into the budget. A CM payload carries
        // its own table size, and the ceiling is 256 MiB, so the thread count alone
        // would let a crafted archive ask for gigabytes.
        let mut worst_mem: u64 = 0;
        let mut headers: Vec<(u64, format::BlockHeader)> = Vec::with_capacity(n);
        for &b in wanted {
            let (off, h) = self.header_and_offset(&mut f, b)?;
            headers.push((off, h));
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
        let words = decode_slots(budget, worst_mem);
        if chained {
            let mut order: Vec<usize> = wanted.to_vec();
            order.sort_unstable();
            order.dedup();
            let decoded = self.decode_chain(f, &order, None)?;
            let mut out = Vec::with_capacity(n);
            for &b in wanted {
                out.push(Block::from_vec(
                    decoded
                        .get(&b)
                        .cloned()
                        .ok_or(Error::Corrupt("block not decoded"))?,
                ));
            }
            return Ok(out);
        }
        // One destination per block, taken from the caller's free list where it has one.
        let out: Vec<Block> = (0..n).map(|_| reuse.pop().unwrap_or_default()).collect();
        let threads = threads.max(1).min(n).min(words);
        if threads == 1 {
            let mut scratch = PayloadScratch::new();
            let mut out = out;
            for (i, (off, h)) in headers.iter().enumerate() {
                f.seek(SeekFrom::Start(off + header_len))
                    .map_err(|e| Error::io(format!("seek: {e}"), &e))?;
                self.decode_payload_into(&mut *f, h, None, &mut scratch, &mut out[i])
                    .map_err(|e| about_block(h.block_index as usize, e))?;
            }
            return Ok(out);
        }
        // A crew means the threads already exist: the chunk crosses two channels
        // instead of `threads` thread starts. Everything inside the workers is the same
        // code and the same claim order, so this is a scheduling change and not a decode
        // change - the block a worker takes is still "the next index off one counter".
        if let Some(crew) = crew {
            return crew.dispatch(headers, out, threads);
        }
        let next = AtomicUsize::new(0);
        // `Option` because a worker takes its destination *out* of the slot to decode into
        // it and puts it back: two lock acquisitions per block on the same uncontended
        // mutex the old code already took once, against a block buffer that no longer
        // allocates or zero-fills.
        let blocks: Mutex<Vec<Option<Block>>> = Mutex::new(out.into_iter().map(Some).collect());
        let err: Mutex<Option<Error>> = Mutex::new(None);
        // No crew means a history-chain archive: `DecodeCrew` is created for every
        // extraction whose archive does not declare HISTORY, and a block may not carry a
        // history or anchor flag without it (checked in `block_header_at_inner`), so the
        // only way to arrive here is the path that owns the rented slots.
        debug_assert!(
            workers.len() >= threads,
            "a chunk decode with no crew needs {} rented handles, the pool has {}",
            threads,
            workers.len()
        );
        std::thread::scope(|s| {
            for (f, scratch) in workers.iter_mut().take(threads) {
                let next = &next;
                let slots = &blocks;
                let err = &err;
                let headers = &headers;
                crate::archive::spawn_trace::note("pool");
                s.spawn(move || loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= n {
                        break;
                    }
                    let (off, h) = &headers[i];
                    let mut dst = match slots.lock().unwrap()[i].take() {
                        Some(b) => b,
                        None => continue,
                    };
                    let res = f
                        .seek(SeekFrom::Start(*off + header_len))
                        .map_err(|e| Error::io(format!("seek: {e}"), &e))
                        .and_then(|_| {
                            self.decode_payload_into(f, h, None, scratch, &mut dst)
                                .map_err(|e| about_block(h.block_index as usize, e))
                        });
                    match res {
                        Ok(()) => slots.lock().unwrap()[i] = Some(dst),
                        Err(e) => {
                            *err.lock().unwrap() = Some(e);
                            return;
                        }
                    }
                });
            }
        });
        if let Some(e) = err.into_inner().unwrap() {
            return Err(e);
        }
        Ok(blocks
            .into_inner()
            .unwrap()
            .into_iter()
            .map(|o| o.unwrap())
            .collect())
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
        self.verify_stored_with_progress(threads, ProgressCallback::default())
    }

    /// [`Self::verify_stored`] with an optional live-progress handler, called once per
    /// stored payload whose digest has been checked.
    pub fn verify_stored_with_progress(
        &self,
        threads: usize,
        progress: ProgressCallback,
    ) -> Result<StoredReport> {
        let t0 = Instant::now();
        let n = self.index.blocks.len();
        let mut report = StoredReport {
            blocks: n,
            ..Default::default()
        };
        let total_payload: u64 = self
            .index
            .blocks
            .iter()
            .map(|b| u64::from(b.stored_len))
            .sum();
        progress.call(Progress {
            bytes_done: 0,
            bytes_total: Some(total_payload),
            blocks_done: 0,
            blocks_total: Some(n),
        });
        if n == 0 {
            report.seconds = t0.elapsed().as_secs_f64();
            return Ok(report);
        }
        let threads = threads.max(1).min(n);
        let next = AtomicUsize::new(0);
        let bytes = AtomicUsize::new(0);
        let blocks_done = AtomicUsize::new(0);
        let err: Mutex<Option<Error>> = Mutex::new(None);
        let body = || {
            let mut f = match File::open(&self.path) {
                Ok(f) => f,
                Err(e) => {
                    *err.lock().unwrap() = Some(Error::io(format!("open: {e}"), &e));
                    return;
                }
            };
            let mut scratch = PayloadScratch::new();
            loop {
                if err.lock().unwrap().is_some() {
                    return;
                }
                let b = next.fetch_add(1, Ordering::Relaxed);
                if b >= n {
                    return;
                }
                let checked = (|| -> Result<usize> {
                    // Through the same helper every other path uses: it reads a 32-byte
                    // header or a 12-byte one, and leaves the file at the payload.
                    let h = self.block_header_at(&mut f, b)?;
                    let payload = scratch.fill(&mut f, h.stored_len as usize)?;
                    if codec::stored_digest(payload) != h.stored_digest {
                        return Err(Error::Block {
                            index: b as u64,
                            what: "block payload checksum mismatch",
                        });
                    }
                    Ok(payload.len())
                })();
                match checked {
                    Ok(len) => {
                        let before = bytes.fetch_add(len, Ordering::Relaxed);
                        let done = blocks_done.fetch_add(1, Ordering::Relaxed) + 1;
                        progress.call(Progress {
                            bytes_done: before as u64 + len as u64,
                            bytes_total: Some(total_payload),
                            blocks_done: done,
                            blocks_total: Some(n),
                        });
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
                    crate::archive::spawn_trace::note("verify");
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
        let mut f = File::open(&self.path).map_err(|e| Error::io(format!("open: {e}"), &e))?;
        let mut scratch = PayloadScratch::new();
        for b in 0..self.index.blocks.len() {
            let ok = (|| -> Result<bool> {
                let h = self.block_header_at(&mut f, b)?;
                let payload = scratch.fill(&mut f, h.stored_len as usize)?;
                Ok(codec::stored_digest(payload) == h.stored_digest)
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
        let mut f = File::open(&self.path).map_err(|e| Error::io(format!("open: {e}"), &e))?;
        f.seek(SeekFrom::Start(start))
            .map_err(|e| Error::io(format!("seek: {e}"), &e))?;
        let mut r = io::BufReader::with_capacity(1 << 16, f);
        let mut groups = Vec::new();
        let mut at = start;
        while at + 2 <= end {
            let kind = match read_u8(&mut r)? {
                Some(k) => k,
                None => break,
            };
            let (len, header) = match read_varint_stream(&mut r)? {
                Some(v) => v,
                None => return Err(Error::Truncated),
            };
            let len = len as usize;
            // `header`, the bytes the varint occupied, not its minimal length: see
            // `read_varint_stream`. With canonical encoding they are the same number,
            // and counting what the reader consumed is the version that cannot drift
            // back into disagreeing with the stream position.
            at += 1 + header + len as u64;
            if at > end {
                return Err(Error::Corrupt("record runs past the block region"));
            }
            if kind != kinds::SKIP {
                io::copy(&mut (&mut r).take(len as u64), &mut io::sink())
                    .map_err(|e| Error::io(format!("skip: {e}"), &e))?;
                continue;
            }
            let mut body = vec![0u8; len];
            r.read_exact(&mut body).map_err(|_| Error::Truncated)?;
            if let Some(mut group) = parse_recovery(&body)? {
                // A recovery record is a declared range of blocks, and every use of it
                // indexes `intact`, `payloads` and `self.index.blocks` by that range.
                // Clamp it here, once, so a crafted group cannot index past the end of
                // the archive (`repair` used to panic rather than report).
                let nblocks = self.index.blocks.len();
                let first = group.first_block as usize;
                if first >= nblocks || group.count == 0 {
                    continue;
                }
                let want = first.checked_add(group.count as usize).unwrap_or(usize::MAX);
                if want > nblocks {
                    group.count = (nblocks - first) as u32;
                }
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
        let mut f = File::open(&self.path).map_err(|e| Error::io(format!("open: {e}"), &e))?;
        let mut hdr: Vec<Option<format::BlockHeader>> = Vec::with_capacity(n);
        let mut payloads: Vec<Option<Vec<u8>>> = Vec::with_capacity(n);
        // Readable is not the same as sound: a damaged block still has bytes to
        // splice a rebuilt shard into, but its group cannot be trusted.
        let mut intact: Vec<bool> = Vec::with_capacity(n);
        for b in 0..n {
            let read = (|| -> Result<(format::BlockHeader, Vec<u8>)> {
                let h = self.block_header_at(&mut f, b)?;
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
        fs::copy(&self.path, out).map_err(|e| Error::io(format!("copy: {e}"), &e))?;
        {
            let mut w = File::options()
                .write(true)
                .open(out)
                .map_err(|e| Error::io(format!("open {out:?}: {e}"), &e))?;
            for (b, bytes) in &rebuilt {
                let at = self.index.blocks[*b].record_offset + self.block_header_len();
                w.seek(SeekFrom::Start(at))
                    .map_err(|e| Error::io(format!("seek: {e}"), &e))?;
                w.write_all(bytes).map_err(|e| Error::io(format!("write: {e}"), &e))?;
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

    /// The block runs that hold one member's bytes, in member order.
    ///
    /// Without a chunk map this is the member's own span, split at block
    /// boundaries. With one, the member's span indexes the logical stream, so it is
    /// first mapped back through the chunk table to the runs of the stored unique
    /// stream - a member that repeats a stretch of another file simply points at the
    /// same unique chunk twice, and both files still read contiguously.
    fn spans(&self, i: usize) -> Vec<Span> {
        let mut out = Vec::new();
        let e = &self.entries[i];
        if e.kind != EntryKind::File || e.size == 0 {
            return out;
        }
        let start = match self.cdc {
            Some(_) => self.logical[i],
            None => self.starts[e.first_block as usize] + e.first_offset,
        };
        // (stored offset, len, member offset) - one run without a map.
        let mut placed: Vec<(u64, u64, u64)> = Vec::new();
        match &self.cdc {
            None => placed.push((start, e.size, 0)),
            Some(m) => {
                let mut runs = Vec::new();
                m.runs(start, start + e.size, &mut runs);
                let mut done = 0u64;
                for &(off, len) in &runs {
                    placed.push((off, len, done));
                    done += len;
                }
            }
        }
        for (soff, len, foff) in placed {
            let end = soff + len;
            let mut b = self.starts.partition_point(|&s| s <= soff).saturating_sub(1);
            while b + 1 < self.starts.len() && self.starts[b] < end {
                let bstart = self.starts[b];
                let a = soff.max(bstart);
                let z = end.min(self.starts[b + 1]);
                if a < z {
                    out.push(Span {
                        block: b,
                        block_off: a - bstart,
                        len: z - a,
                        file_off: foff + (a - soff),
                    });
                }
                b += 1;
            }
        }
        out
    }

    /// Extract (or, with `verify_only`, only verify) the selected entries.
    ///
    /// How a member reaches its destination is decided once, by the archive's own
    /// integrity model: 1.9 proves a member through the blocks that hold it, before their
    /// bytes are written, so the member is written in place; 1.0-1.8 can only prove it
    /// afterwards, so it is staged and renamed. See [`WriteMode`] and the format specification §9 for what a
    /// refusal leaves behind in each.
    pub fn extract(
        &self,
        outdir: &Path,
        selectors: &[String],
        threads: usize,
        verify_only: bool,
    ) -> Result<ExtractReport> {
        self.extract_with_progress(
            outdir,
            selectors,
            threads,
            verify_only,
            ProgressCallback::default(),
        )
    }

    /// The same extraction with an optional live-progress handler. Called once per
    /// decoded-and-written chunk (and per finished member on the chunk-map path), with
    /// decoded bytes and blocks as the numerator. The archive bytes are unchanged.
    pub fn extract_with_progress(
        &self,
        outdir: &Path,
        selectors: &[String],
        threads: usize,
        verify_only: bool,
        progress: ProgressCallback,
    ) -> Result<ExtractReport> {
        let mode = if self.block_digests() {
            WriteMode::Direct
        } else {
            WriteMode::Stage
        };
        let staged = Staged::new(mode, self.entries.len());
        let r = self.extract_staged(outdir, selectors, threads, verify_only, &staged, &progress);
        if r.is_err() {
            // Nothing half-written survives: in the staged mode no member is visible until
            // its own digest has matched and every staging file is gone by the time the
            // error reaches the caller; in the direct mode the member that was being
            // written is deleted (a member that finished keeps its bytes).
            staged.discard();
        }
        r
    }

    fn extract_staged(
        &self,
        outdir: &Path,
        selectors: &[String],
        threads: usize,
        verify_only: bool,
        staged: &Staged,
        progress: &ProgressCallback,
    ) -> Result<ExtractReport> {
        let t0 = Instant::now();
        let selected = self.select(selectors);
        // the format specification §4 invariant I5 is enforced for *identical* paths in `open`; a
        // case-insensitive destination collapses names that differ only in case into one
        // file, and the second member silently overwrote the first while both digests
        // verified. Decide it before anything is created, so a refusal leaves no partial
        // tree behind.
        if pathsafe::default_case_insensitive() && !verify_only {
            pathsafe::refuse_case_collisions(
                selected.iter().map(|&i| self.entries[i].path.as_str()),
            )?;
        }
        let mut report = ExtractReport {
            entries: selected.len(),
            ..Default::default()
        };
        if !verify_only {
            fs::create_dir_all(outdir)
                .map_err(|e| Error::io(format!("create {}: {e}", outdir.display()), &e))?;
        }
        // Every directory this run needs, proved and created once, before any worker
        // starts: the profile of a 2,927-file extraction put the per-member path checks
        // (`pathsafe::Parents`) and the per-worker `create_dir_all` at the top of the
        // sink, ahead of the file creation itself. See `pathsafe::Parents` for the
        // measurements and the earlier notes for the profile.
        let mut parents = pathsafe::Parents::new(outdir);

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
            parents.make_dir(&e.path)?;
            report.dirs += 1;
        }

        // Symlinks.
        for &i in &selected {
            let e = &self.entries[i];
            if e.kind != EntryKind::Symlink || verify_only {
                continue;
            }
            let dest = pathsafe::join(outdir, &e.path)?;
            parents.parent_dir(&e.path)?;
            if dest.symlink_metadata().is_ok() {
                let _ = fs::remove_file(&dest);
            }
            make_symlink(&e.link, &dest)?;
            // Nothing proved about this path still stands, and nothing under it either:
            // a member that names `link/child` has to meet the link, not a cached
            // "this was a directory when we looked". The link is also recorded as this
            // run's own, so a member that walks through it is reported as the archive's
            // contradiction (exit 2) and not as a destination obstruction (exit 1).
            parents.mark_link(&dest);
            report.symlinks += 1;
        }

        // An archive with a chunk map stores its blocks as the *unique* stream, so a
        // member's runs jump around it in first-appearance order, not content order.
        // The block-major path below would then feed a member's hasher out of order;
        // it walks members instead, on decoded blocks pulled from a cache.
        if self.cdc.is_some() {
            return self.extract_chunked(
                &selected,
                threads,
                verify_only,
                staged,
                &mut parents,
                report,
                progress,
            );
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
            match &self.cdc {
                // The common case: the entry carries its own span, so walk it here
                // rather than build a span list for it.
                None => {
                    let start = self.starts[e.first_block as usize] + e.first_offset;
                    let end = start + e.size;
                    let mut b = e.first_block as usize;
                    while b + 1 < self.starts.len() && self.starts[b] < end {
                        let bstart = self.starts[b];
                        let a = start.max(bstart);
                        let z = end.min(self.starts[b + 1]);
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
                Some(_) => {
                    for sp in self.spans(i) {
                        per_block.entry(sp.block).or_default().push(Slice {
                            entry: i,
                            file_off: sp.file_off,
                            block_off: sp.block_off,
                            len: sp.len,
                        });
                    }
                }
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
        // A 1.9 archive has no member table: its content integrity is the block digest,
        // checked when the block is decoded, so collecting a per-member hash here would
        // hash every byte a second time for a comparison that has nothing to compare.
        let hash_members = !self.block_digests();
        let nshards = threads.max(1).min(files.len().max(1));
        // Every directory a member will be written into, once, here, on this thread, and
        // before the workers exist: each one starts from the answer (`parents.clone()`),
        // which is what makes the write path a lookup instead of a path walk.
        //
        // This used to be the first write of each member ("no create pass ran in the
        // direct mode, so a member's parent directory is this worker's job"), which meant
        // every worker asked for every directory it happened to touch: 2,012
        // `create_dir_all` calls for the 286 directories of the `tree` corpus at `-T 24`,
        // 3.06 s of thread time, and a path check per member on top of it. The set is
        // known from the entries, so it is created once and no worker asks again.
        //
        // Directories, never files: a member's file still appears only when its first
        // verified block does, so a refused archive still leaves no member behind
        // (the format specification §9, the earlier notes).
        //
        // The same pass resolves every member's *destination*: the parent directory
        // proved and created, then the member's own path built, once each, here, on this
        // thread. The write path below then reads `dests[i]` and does no path work at all
        // - no allocation, no filesystem question, no lock. The member's own name is
        // still checked, by the create itself: `create_member` opens with
        // `FILE_FLAG_OPEN_REPARSE_POINT`, so the open is what refuses a link there
        // (the format specification §6) and there is no window between a question and the create.
        let mut dests_guard = staged.dests.lock().unwrap();
        dests_guard.resize(self.entries.len(), PathBuf::new());
        if !verify_only {
            for &i in &files {
                parents.parent_dir(&self.entries[i].path)?;
                dests_guard[i] = parents.destination(&self.entries[i].path)?;
            }
        }
        let dests: &[PathBuf] = &dests_guard;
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
        if !verify_only && staged.mode == WriteMode::Stage {
            // Create the files up front, sharded the same way: a file is emptied even
            // when its bytes arrive later, and doing it here keeps the writer simple.
            //
            // A direct-mode run does not do this. Creating a member before its blocks
            // decode is the one thing that could empty a file the run then refuses (the
            // case the earlier notes reproduced), and a member's first block is
            // the first moment a 1.9 archive has proved its bytes - so that is where the
            // file is created, in the write loop below.
            let mut err: Option<Error> = None;
            std::thread::scope(|s| {
                let mut hs = Vec::new();
                for (w, shard) in shards.iter_mut().enumerate() {
                    let entries = &self.entries;
                    crate::archive::spawn_trace::note("create");
                    hs.push(s.spawn(move || -> Result<()> {
                        for (i, e) in entries.iter().enumerate() {
                            if i % nshards != w
                                || e.kind != EntryKind::File
                                || !shard.hashers.contains_key(&i)
                            {
                                continue;
                            }
                            // The path was resolved by the pass above; the create is
                            // what checks the member's own name.
                            let dest = &dests[i];
                            let fh = staged.create(i, dest)?;
                            // Deliberately *not* `set_len(e.size)`: the size is a
                            // declared field of an untrusted archive, and pre-sizing
                            // meant a crafted directory could ask for terabytes of
                            // sparse files before a single block was verified. The
                            // writes below extend the file to its real length, and the
                            // entry digest is checked afterwards.
                            // Keep the handle: a 1554-file tree otherwise pays two
                            // opens per file (one to create, one to write), which made
                            // single-threaded extraction 42 % slower than the serial
                            // version it replaced even while the parallel one won.
                            if e.size == 0 {
                                // No slice will ever arrive, so this is the only handle
                                // this member gets: apply its time here and let `commit`
                                // skip the open it used to spend on it.
                                staged.stamp(i, &fh, e.mtime);
                            }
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
        let progress_total_blocks = wanted.len();
        let progress_total_bytes: u64 = wanted
            .iter()
            .map(|&k| u64::from(self.index.blocks[k].raw_len))
            .sum();
        progress.call(Progress {
            bytes_done: 0,
            bytes_total: Some(progress_total_bytes),
            blocks_done: 0,
            blocks_total: Some(progress_total_blocks),
        });
        // One block per worker, not two. The pipeline below keeps the next chunk decoding
        // while the current one is written, so the number of decoded blocks held at once
        // stays `2 * threads` - the same peak this loop had when the two phases were
        // serial. Halving the chunk instead of doubling the buffer is what keeps this a
        // scheduling change rather than a memory one.
        // A block primed from its predecessor puts its neighbours in one decode chain, and
        // `decode_chain` walks from the nearest ancestor without a prefix - so an extra
        // chunk boundary is an extra re-decode for those archives. They keep the old chunk
        // size and get the overlap for free; the lanes that decode independently take the
        // smaller chunk, which is what makes the pipeline pay where the two phases used to
        // serialise.
        let chained_archive = self.header.required_features & format::features::HISTORY != 0;
        // How many blocks a chunk may hold *decoded* at once. The count alone is not a
        // bound on memory: at 64 MiB blocks and 16 threads it keeps 32 decoded blocks -
        // 2 GiB of raw output - alive on top of the counter tables the budget already
        // bounds. A quarter of the budget, expressed in bytes, stays above the number of
        // blocks that can be *decoding* at once (`read_blocks_parallel` caps those by the
        // declared table memory), so it bounds the peak without serialising the pipeline.
        let widest = wanted
            .iter()
            .map(|&k| self.index.blocks[k].raw_len as u64)
            .max()
            .unwrap_or(0)
            .max(1);
        let by_bytes = ((self.budget.0 / 4) / widest).max(1) as usize;
        // The chunk is `threads` blocks, and the writer plans a block count of about
        // `PLAN_WIDTH` (24) - so at `-T 24` the archive is **one chunk** and the pipeline
        // has nothing to overlap: every block decodes, and only then does the first byte
        // get written. That is the whole of the extract curve's inversion, and it is not
        // a codec effect: `binaries` extracts at 622 MB/s at `-T 4` (six chunks), 577 at
        // `-T 8` (three) and 457 at `-T 24` (one), measured best-of-5 in one session
        // (`an earlier benchmark`, `an earlier benchmark`).
        //
        // So the chunk is also capped so the walk keeps at least `MIN_CHUNKS` of them. The
        // cap can only bind when the archive has fewer than `MIN_CHUNKS * threads` blocks,
        // which is the small-archive case it is for; on an archive with many blocks the
        // thread count is still the SMALLER of the two and nothing changes.
        //
        // It is deliberately not applied to the ratio lanes. Their decode is the expensive
        // half and a narrower chunk is fewer workers on it, so paying decode time to hide
        // write time would be the wrong trade - a CM or PAQ block declares hundreds of MiB
        // of table and those are exactly the blocks that want every thread. So the test is
        // on the codec in the index: only an archive whose blocks are all cheap to decode
        // (the speed lanes' `store`/`fast`/`lz`) is re-chunked.
        // `CAT_XCHUNK` is the seam: `0` keeps the old single-chunk walk, `n` asks for `n`.
        let min_chunks = match std::env::var("CAT_XCHUNK")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
        {
            Some(0) => 1,
            Some(n) => n,
            None => MIN_CHUNKS,
        };
        let cheap_decode = wanted.iter().all(|&k| {
            !matches!(
                self.index.blocks[k].codec,
                crate::codec::CODEC_CM | crate::codec::CODEC_PQ
            )
        });
        let by_overlap = if cheap_decode && !chained_archive {
            wanted.len().div_ceil(min_chunks.max(1)).max(1)
        } else {
            usize::MAX
        };
        let window = if chained_archive {
            (threads.max(1) * 2).min(by_bytes).max(1)
        } else {
            threads.max(1).min(by_bytes).min(by_overlap).max(1)
        };
        let chunk_at = |i: usize| -> Vec<usize> { wanted[i..(i + window).min(wanted.len())].to_vec() };
        // The decode workers' handles and payload buffers, opened once for the whole walk
        // rather than once per chunk: see `DecodePool`. Never more of them than the walk has
        // blocks - a 13-file corpus packed at 64 KiB is 11 blocks and does not need a
        // 24-handle set, and opening one costs a `CreateFile` that an on-access scanner
        // inspects.
        // The crew's width: one worker per thread, never more than the walk has blocks.
        let crew_width = threads.max(1).min(wanted.len().max(1));
        // A crew owns the workers' handles, so the rented set is opened only when there is
        // no crew - never both, and never neither.
        let use_crew = threads >= 2 && !chained_archive;
        let decode_pool = Mutex::new(DecodePool::open(
            &self.path,
            if use_crew { 0 } else { crew_width },
        )?);
        // ---- is a chunk big enough to want a thread of its own? ----------
        //
        // The pipeline below overlaps the decode of chunk N+1 with the write of chunk N,
        // which is worth a thread on any chunk whose two halves are long enough to hide
        // that thread's own start. At `fastest`'s 256 KiB geometry they are not, and the
        // handoff - which decode the blocks, which write the shards - is a strict cost:
        // the pool is one worker either way, so nothing is won by moving the work, and
        // what is paid is two thread creations per block.
        //
        // Measured at one worker with `a measurement probe` (in-process, five arms
        // interleaved inside a rep, median of the per-rep paired ratio, the control control
        // beside it), 256 KiB blocks: json 0.4075 faster 21/21 (control 1.77 faster 4/21),
        // csv 0.4360 21/21, tree 0.4768 21/21, canterbury 0.2886 21/21, binaries 0.8463
        // 11/11, random 0.6741 13/13, media 0.8448 8/13, bigrand 0.5902 7/9 - the ratio is
        // serial-over-pipelined, so every corpus at that geometry prefers no thread, and
        // the same corpus at 1 MiB blocks prefers the thread (json 1.1619, pipelined
        // faster 10/13) and at 512 KiB is level with the control (0.9328 against 0.9325).
        // So the rule is a byte count and not a profile: one worker takes the calling-thread
        // path when a chunk is under `PIPE_MIN_CHUNK`, whatever the profile's geometry.
        // At `fastest` that is every block; at `fast` (1 MiB) it is the boundary case the
        // measurement puts on the threaded side; at `balanced` and above nothing changes.
        //
        // At two workers or more this never fires: the shard threads are then the
        // parallelism, not a handoff, and the pipeline is on. What the gate changes is
        // *which thread writes the bytes* and never which bytes are written, so an
        // extraction produces the same tree either way.
        let chunk_bytes: u64 = wanted
            .iter()
            .take(window)
            .map(|&k| u64::from(self.index.blocks[k].raw_len))
            .sum();
        let handoff_is_worth_a_thread = handoff_pays(threads, nshards, chunk_bytes);
        // `CAT_XPIPE` is the same decision's measurement seam, in the style of `CAT_PIPE`
        // (the writer's read thread) and `CAT_EMIT` (its write thread): bit 0 is the
        // decode thread, bit 1 the write threads, so the two are priced apart at any
        // width. An unset or unparsable value is the shipped policy above; it changes
        // *when* a write happens and never which bytes land where.
        let xpipe = std::env::var("CAT_XPIPE").ok().and_then(|v| v.parse::<u32>().ok());
        let pipeline_decode = match xpipe {
            Some(v) => v & 1 != 0,
            None => handoff_is_worth_a_thread,
        };
        // The write handoff is a *parallelism* decision, not an overlap one, and the two
        // are not the same question: one shard cannot parallelise.
        //
        // `nshards` is `min(threads, files)`, so at one shard there is exactly one
        // `write_shard` call per chunk and the thread that would make it is the only one
        // there is. Spawning it moves the identical work, in the identical order, over the
        // identical bytes onto a second thread while the calling thread blocks in `join`
        // and does nothing - a creation-and-join that buys no overlap *unless* the calling
        // thread had other work, and it never has: the decode of the next chunk, when the
        // pipeline above is on, was already handed to its own thread before this point.
        //
        // Measured in-process (`a measurement probe extract --rotate`, one binary, the arms
        // are `CAT_XPIPE`'s bits, 13 reps, paired per-rep ratio with the control control
        // beside it), 64 MiB at 1 MiB blocks. `CAT_XPIPE=2` is this handoff alone - decode
        // on the calling thread, one write thread per chunk, nothing else - against the
        // shipped rule: one member of those bytes **1.2534 with 0/13 wins** (control
        // 0.9861), 64 members of them 0.9571 (control 1.0334). The profile names the same
        // cost: the write phase runs 135-172 ms with the handoff against 73-96 ms without
        // it for byte-identical `write`/`create`/`seek` counters (`CAT_EXTRACT_PROF`,
        // 64-member corpus, `-T 1`).
        //
        // So the rule is the shard count and not the chunk size. `handoff_pays` stays the
        // gate for the *decode* handoff, which does overlap: the next chunk decodes on
        // another thread while this one writes, one worker or not.
        let write_threads = match xpipe {
            Some(v) => v & 2 != 0,
            None => handoff_is_worth_a_thread && nshards > 1,
        };
        std::thread::scope(|scope| -> Result<()> {
            // Chunk 0 is decoded before the loop; inside it the decode of chunk N+1 is
            // spawned before the write of chunk N and joined after it, so the two phases
            // share their wall clock instead of queueing behind each other. Before this
            // they strictly alternated, which is why extraction of the lane with the most
            // decode headroom (`fast`, 1 MiB LZ blocks) measured 1.69x from 1 to 24
            // threads: the shape of a 50/50 serial split.
            let mut idx = 0usize;
            let mut cur_chunk = chunk_at(0);
            let pool = &decode_pool;
            // The decode threads, created once for the whole walk. A history-chain
            // archive keeps the old per-chunk path: `decode_chain` and the anchor wave
            // borrow the caller's handle, so that path has to keep renting handles out of
            // the pool, and one of those two functions is what decodes a chained or anchored
            // block regardless of the width. Every other archive decodes through the crew.
            //
            // `Arc` rather than a borrow because the pipeline also hands a chunk's decode to
            // a second scope thread, and that thread dispatches into the same crew.
            let crew = if use_crew {
                Some(std::sync::Arc::new(DecodeCrew::spawn(
                    scope,
                    self,
                    &self.path,
                    crew_width,
                    self.block_header_len(),
                )?))
            } else {
                None
            };
            let crew_ref = crew.as_deref();
            // The free list of block buffers. Every chunk decodes into the buffers the
            // chunk before it has finished with, so a worker allocates and zero-fills a
            // block buffer once per size class for the whole extraction instead of once
            // per block - see `Block`. Two chunks are alive at a time (the one being
            // written and the one being decoded), which is where the size of this list
            // comes from; the pipeline below is what moves a chunk's buffers from
            // `cur_raw` into `spare` and then into the next-but-one decode.
            let mut spare: Vec<Block> = Vec::with_capacity(window);
            // The pipeline's carrier: **one thread for the whole walk**, not one per
            // chunk.
            //
            // The overlap itself - chunk N+1 decoded while chunk N is written - is the
            // shape an earlier sweep measured and kept, and creating the thread that carries it
            // was how it was written: a scoped spawn before the write and a `join` after
            // it, once per chunk. That is 7 spawn-and-join pairs for the 8 chunks of a
            // 60-block archive at `-T 8`, and what it costs is not the decode - it is the
            // scheduler. `a measurement probe floor` prices one scoped spawn-and-join at
            // 53 us on an idle box and 82,466 us in the starved window an earlier sweep sampled,
            // and `CAT_EXTRACT_PROF`'s `late=` reports exactly the part of the wait that
            // the decode had already finished for: on `bigrand` at `-T 8` it is the whole
            // of `join`, so the handoff is a barrier here where it should be a queue.
            //
            // So it is a queue. One channel message carries a chunk to a thread that
            // already exists, and the result comes back the same way, which is 2 us
            // against a spawn's 53 (`t1probe floor`, `chan_msg_256k_us`). A thread is
            // created only where it buys parallelism, which is an earlier sweep's rule for the
            // walk applied to the one handoff that still spawned per unit of work.
            //
            // Nothing about *which* bytes are written by *which* thread changes: the
            // carrier only ever decodes, exactly the chunks the spawn used to decode, in
            // exactly that order, so no archive byte and no member byte depends on this.
            let (job_tx, job_rx) = std::sync::mpsc::channel::<(Vec<usize>, Vec<Block>)>();
            let (done_tx, done_rx) =
                std::sync::mpsc::channel::<(Result<Vec<Block>>, Vec<Block>, std::time::Instant)>();
            let pipe = if pipeline_decode && wanted.len() > window {
                let crew = crew.clone();
                crate::archive::spawn_trace::note("xpipe");
                Some(scope.spawn(move || {
                    let crew_ref = crew.as_deref();
                    let prof = crate::archive::extract_prof::on();
                    while let Ok((mine, mut lend)) = job_rx.recv() {
                        let t_prof = std::time::Instant::now();
                        let got = self.read_blocks_parallel(
                            &mine,
                            threads,
                            self.budget.0,
                            pool,
                            crew_ref,
                            &mut lend,
                        );
                        if prof {
                            crate::archive::extract_prof::span(
                                &crate::archive::extract_prof::DECODE_NS,
                                t_prof.elapsed(),
                            );
                        }
                        // The instant the work was done, carried back so the caller can
                        // tell its wait for the decode from its wait for the handoff.
                        let at = std::time::Instant::now();
                        if done_tx.send((got, lend, at)).is_err() {
                            break;
                        }
                    }
                }))
            } else {
                None
            };
            let prof_d = crate::archive::extract_prof::on();
            let t_dec0 = std::time::Instant::now();
            let mut cur_raw =
                self.read_blocks_parallel(
                    &cur_chunk,
                    threads,
                    self.budget.0,
                    pool,
                    crew_ref,
                    &mut spare,
                )?;
            if prof_d {
                crate::archive::extract_prof::span(
                    &crate::archive::extract_prof::DECODE_NS,
                    t_dec0.elapsed(),
                );
            }
            loop {
                for &k in &cur_chunk {
                    let desc = &self.index.blocks[k];
                    report.blocks_decoded += 1;
                    report.decoded_bytes += u64::from(desc.raw_len);
                    if desc.codec == codec::CODEC_STORE {
                        report.stored_blocks += 1;
                    }
                }
                idx += window;
                // Hand the next chunk's decode to the carrier *before* writing this one.
                // Its buffers are the ones the chunk before last has finished with: the
                // chunk being written right now is still in use.
                let more = idx < wanted.len();
                let pending = if more && pipe.is_some() {
                    let next = chunk_at(idx);
                    let lend = std::mem::take(&mut spare);
                    job_tx
                        .send((next.clone(), lend))
                        .map_err(|_| Error::io_text("decode worker vanished"))?;
                    Some(next)
                } else {
                    None
                };
                // One function of (which shard, which shard state), so that "one
                // thread per shard" and "this thread" are the same code and not two
                // copies of it. `CAT_XPIPE` picks the caller; the archive never sees it.
                let shard_chunk = &cur_chunk;
                let shard_raw = &cur_raw;
                let shard_slices = &per_block;
                let prof_w = crate::archive::extract_prof::on();
                let write_shard = |w: usize, shard: &mut Shard| -> Result<()> {
                    for (k, block) in shard_chunk.iter().copied().zip(shard_raw.iter()) {
                        let slices = match shard_slices.get(&k) {
                            Some(v) => v,
                            None => continue,
                        };
                        for sl in slices {
                            if sl.entry % nshards != w {
                                continue;
                            }
                            let a = sl.block_off as usize;
                            let z = a + sl.len as usize;
                            if z > block.bytes().len() {
                                return Err(Error::Corrupt("slice outside decoded block"));
                            }
                            if hash_members {
                                if let Some(h) = shard.hashers.get_mut(&sl.entry) {
                                    h.update(&block.bytes()[a..z]);
                                }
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
                                    let dest = &dests[sl.entry];
                                    // `made` is exactly "this run created it and
                                    // has not finished it", set by the create and
                                    // cleared by the last write - so it answers
                                    // the reopen question with one relaxed load
                                    // instead of a per-worker hash set.
                                    let fresh = !staged.is_made(sl.entry);
                                    // No `create_dir_all` here and no path work:
                                    // every destination a member can land in was
                                    // resolved before the first chunk was
                                    // decoded, so this worker has nothing left to
                                    // build and nothing to ask the filesystem.
                                    let t_prof = std::time::Instant::now();
                                    let f = staged.open_write(sl.entry, dest, fresh)?;
                                    if prof_w {
                                        let d = t_prof.elapsed();
                                        crate::archive::extract_prof::add(
                                            &crate::archive::extract_prof::OPEN_NS,
                                            &crate::archive::extract_prof::OPEN_N,
                                            d,
                                        );
                                        if fresh {
                                            crate::archive::extract_prof::add(
                                                &crate::archive::extract_prof::CREATE_NS,
                                                &crate::archive::extract_prof::CREATE_N,
                                                d,
                                            );
                                        }
                                    }
                                    f
                                }
                            };
                            if sl.file_off != 0 {
                                let t_prof = std::time::Instant::now();
                                f.seek(SeekFrom::Start(sl.file_off))
                                    .map_err(|err| Error::io_text(format!("seek: {err}")))?;
                                if prof_w {
                                    crate::archive::extract_prof::add(
                                        &crate::archive::extract_prof::SEEK_NS,
                                        &crate::archive::extract_prof::SEEK_N,
                                        t_prof.elapsed(),
                                    );
                                }
                            }
                            let t_prof = std::time::Instant::now();
                            f.write_all(&block.bytes()[a..z])
                                .map_err(|err| Error::io_text(format!("write: {err}")))?;
                            if prof_w {
                                crate::archive::extract_prof::add(
                                    &crate::archive::extract_prof::IO_NS,
                                    &crate::archive::extract_prof::IO_N,
                                    t_prof.elapsed(),
                                );
                                crate::archive::extract_prof::BYTES.fetch_add(
                                    (z - a) as u64,
                                    std::sync::atomic::Ordering::Relaxed,
                                );
                            }
                            // The member's stored time goes on here, while the
                            // handle is open and the file is still at its staging
                            // path (or, in the direct mode, at its destination and
                            // still owned by this run): the last slice is the only
                            // moment an open handle and a complete file coincide.
                            // `commit` used to open the file again just to stamp it,
                            // which was 315-570 ms of a 2.0-3.9 s extraction of the
                            // 1.5k- and 2.9k-member corpora.
                            if sl.file_off + sl.len == self.entries[sl.entry].size {
                                let t_prof = std::time::Instant::now();
                                staged.stamp(sl.entry, &f, self.entries[sl.entry].mtime);
                                if prof_w {
                                    crate::archive::extract_prof::add(
                                        &crate::archive::extract_prof::STAMP_NS,
                                        &crate::archive::extract_prof::STAMP_N,
                                        t_prof.elapsed(),
                                    );
                                }
                                // Whole, and nothing writes to it again: in the
                                // direct mode this keeps it on disk if a later block
                                // is refused (the format specification §9).
                                staged.finish(sl.entry);
                                // A complete member is not cached. Its handle has
                                // no next slice to serve - this walk pushes a
                                // member's slices in ascending file order, so the
                                // slice that ends at `size` is its last - and
                                // holding it only delays the close: a shard used
                                // to keep up to `cache_cap` finished members open
                                // and close them in one burst. The cache is for
                                // members that are still arriving.
                                continue;
                            }
                            // Only a member with slices still to come is worth
                            // keeping open. A member that just took its last
                            // byte is closed here: parking it in the cache made
                            // a 200-byte member pay a map insert and then a
                            // close in a batch of `cache_cap`, for a handle no
                            // later slice will ever ask for.
                            if sl.file_off + sl.len != self.entries[sl.entry].size {
                                shard
                                    .cached
                                    .insert(sl.entry, (f, sl.file_off + sl.len));
                            }
                        }
                    }
                    // Handles are bounded: a 100k-file tree cannot exhaust the
                    // process limit, and a file that no longer fits is reopened
                    // when its next slice arrives.
                    if shard.cached.len() > cache_cap {
                        shard.cached.clear();
                    }
                    Ok(())
                };
                let mut err: Option<Error> = None;
                let t_write = std::time::Instant::now();
                if write_threads {
                    std::thread::scope(|s| {
                        let mut hs = Vec::new();
                        for (w, shard) in shards.iter_mut().enumerate() {
                            let write_shard = &write_shard;
                            crate::archive::spawn_trace::note("write");
                            hs.push(s.spawn(move || write_shard(w, shard)));
                        }
                        for h in hs {
                            if let Err(e) = h.join().unwrap() {
                                err = Some(e);
                            }
                        }
                    });
                } else {
                    for (w, shard) in shards.iter_mut().enumerate() {
                        if let Err(e) = write_shard(w, shard) {
                            err = Some(e);
                        }
                    }
                }
                if let Some(e) = err {
                    return Err(e);
                }
                if prof_w {
                    crate::archive::extract_prof::span(
                        &crate::archive::extract_prof::WRITE_NS,
                        t_write.elapsed(),
                    );
                }
                // The chunk just written is what "done" means here: decoded but not yet
                // written is not progress a user can see in the destination or in a test.
                progress.call(Progress {
                    bytes_done: report.decoded_bytes,
                    bytes_total: Some(progress_total_bytes),
                    blocks_done: report.blocks_decoded,
                    blocks_total: Some(progress_total_blocks),
                });
                match pending {
                    Some(chunk) => {
                        let t_prof = std::time::Instant::now();
                        let (got, lend, done_at) = done_rx
                            .recv()
                            .map_err(|_| Error::io_text("decode worker vanished"))?;
                        if prof_w {
                            let now = std::time::Instant::now();
                            crate::archive::extract_prof::span(
                                &crate::archive::extract_prof::JOIN_NS,
                                now.duration_since(t_prof),
                            );
                            // The part of that span the decode was already finished for.
                            let after = done_at.max(t_prof);
                            if now > after {
                                crate::archive::extract_prof::span(
                                    &crate::archive::extract_prof::LATE_NS,
                                    now.duration_since(after),
                                );
                            }
                        }
                        let next_raw = got?;
                        // The chunk just written is finished with, so its buffers are
                        // what the chunk after next will decode into. `cur_raw` is still
                        // *this* chunk here - it is only replaced on the line below - and
                        // that is the whole order this pipeline depends on.
                        spare = lend;
                        spare.append(&mut cur_raw);
                        cur_raw = next_raw;
                        cur_chunk = chunk;
                    }
                    None => {
                        if !more {
                            break;
                        }
                        // No pipeline thread: the next chunk is decoded here, after the
                        // write of this one rather than beside it. Same chunk, same
                        // buffers, same order.
                        let next = chunk_at(idx);
                        let mut lend = std::mem::take(&mut spare);
                        let t_prof = std::time::Instant::now();
                        let got = self.read_blocks_parallel(
                            &next,
                            threads,
                            self.budget.0,
                            pool,
                            crew_ref,
                            &mut lend,
                        )?;
                        if prof_w {
                            crate::archive::extract_prof::span(
                                &crate::archive::extract_prof::DECODE_NS,
                                t_prof.elapsed(),
                            );
                        }
                        spare = lend;
                        spare.append(&mut cur_raw);
                        cur_raw = got;
                        cur_chunk = next;
                    }
                }
            }
            Ok(())
        })?;

        // Close the write handles first: Windows cannot rename an open file, and a member's
        // stored time has already gone on at its last write. In the staged mode nothing is
        // visible at its destination yet - check every member digest and only then move the
        // members into place, so a refusal before this point leaves the destination tree
        // exactly as it was. In the direct mode a member is already in place when it
        // finishes; what is left is the members that never finished, which `discard`
        // removes.
        for shard in &mut shards {
            shard.cached.clear();
        }
        if !self.block_digests() {
            for shard in &shards {
                for (&i, h) in &shard.hashers {
                    if h.digest() != self.entries[i].digest {
                        return Err(Error::Corrupt("entry content digest mismatch"));
                    }
                }
            }
        }
        if !verify_only && staged.mode == WriteMode::Direct {
            // A member with no bytes has no slice, so nothing in the write loop ever
            // created it. It is made here, once every block in the run has verified, so a
            // refused archive leaves no empty member behind either.
            for &i in &files {
                let e = &self.entries[i];
                if e.size != 0 {
                    continue;
                }
                let dest = &dests[i];
                let fh = staged.create(i, dest)?;
                staged.stamp(i, &fh, e.mtime);
                staged.finish(i);
            }
        }
        if !verify_only {
            // Shortest staging name first. A member may legally be named
            // `<another member>.catzip-partial`, and then the two renames have one correct
            // order: the shorter staging name has to vacate the other's destination
            // before the longer one lands on it. In the direct mode every finished member
            // has already left the made list, so this loop finds nothing to move.
            let mut order: Vec<(usize, usize)> = files
                .iter()
                .filter(|&&i| staged.is_made(i))
                .map(|&i| (staging_path(&dests[i]).as_os_str().len(), i))
                .collect();
            order.sort_unstable();
            for (_, i) in order {
                staged.commit(i, &dests[i], self.entries[i].mtime)?;
            }
        }

        if crate::archive::spawn_trace::on() {
            eprintln!(
                "spawns: extract threads={} shards={} chunks={} window={} \r
             chunk_bytes={} pipeline_decode={} write_threads={} xpipe={:?} total={}",
                threads,
                nshards,
                wanted.len(),
                window,
                chunk_bytes,
                pipeline_decode,
                write_threads,
                xpipe,
                crate::archive::spawn_trace::total(),
            );
        }
        if crate::archive::dec_prof::on() {
            eprint!("{}", crate::archive::dec_prof::table());
        }
        if crate::archive::extract_prof::on() {
            eprintln!(
                "{}",
                crate::archive::extract_prof::line(
                    t0.elapsed().as_secs_f64(),
                    threads,
                    files.len()
                )
            );
        }
        report.verified = true;
        report.seconds = t0.elapsed().as_secs_f64();
        Ok(report)
    }

    /// The widest (decoded, stored) payload in the archive, in bytes.
    ///
    /// What one worker's live set costs at its worst, and what a decode slot has to be
    /// charged before a thread count or a chunk map can multiply it. Both lengths come
    /// from the index, which `open` has already checked against the format ceilings, so a
    /// crafted index cannot claim more than 64 MiB of either.
    fn widest_block(&self) -> (u64, u64) {
        let raw = self
            .index
            .blocks
            .iter()
            .map(|b| u64::from(b.raw_len))
            .max()
            .unwrap_or(0);
        let stored = self
            .index
            .blocks
            .iter()
            .map(|b| u64::from(b.stored_len))
            .max()
            .unwrap_or(0);
        (raw.max(1), stored)
    }

    /// The most block decode one extraction may spend, in bytes.
    ///
    /// The cache bound says how much *memory* an extraction may hold; it says nothing
    /// about how much *work* a chunk map may ask for, and the two are not the same
    /// question. A map whose runs alternate between more blocks than the cache holds
    /// makes the reader decode a whole block per run - 4 KiB of member per 8 MiB of
    /// decode, measured at 1,024 decodes and 8 MiB of decode per 8 KiB of member on a
    /// two-block fixture (`a regression test` at the time, now
    /// `a regression test`).
    /// Memory stays inside the budget throughout, so the budget never refuses anything;
    /// the run simply does not finish. On the CM lanes, where a block decodes at a few
    /// MB/s, an archive of a few hundred kilobytes is hours.
    ///
    /// So: four times what the archive itself decodes to, plus 256 MiB of slack - which
    /// is more than a legitimate archive needs even when the caller hands it a budget too
    /// small for its working set (one decode per distinct block, plus the re-decodes a
    /// small cache forces) - and beyond that the run is refused with the reason named
    /// instead of running until somebody kills it.
    fn decode_work_cap(&self) -> u64 {
        let total: u64 = self
            .index
            .blocks
            .iter()
            .map(|b| u64::from(b.raw_len))
            .sum();
        4 * total + (256 << 20)
    }

    /// The bytes the decoded-block cache may hold once `workers` live blocks are paid for.
    ///
    /// Never more than half the budget: the cache had half of it before any of this was
    /// charged, and a larger share would be a memory increase no measurement asked for.
    /// The subtraction is what makes the whole promise add up - `workers` slots plus this
    /// cache is what the reader holds, and that is at most the budget.
    fn cache_bytes(&self, workers: usize) -> u64 {
        let (widest_raw, widest_stored) = self.widest_block();
        let slot = widest_raw.saturating_add(widest_stored);
        (self.budget.0 / 2).min(self.budget.0.saturating_sub(workers as u64 * slot))
    }

    /// Member-major extraction for an archive with a chunk map.
    ///
    /// Every member is walked in content order, so its digest is checked over the
    /// bytes in the order they belong to it, and every block it needs comes from a
    /// cache bounded by the decoder budget - one decode serves every member that
    /// shares a chunk, which is what the map was written for. Members are spread
    /// across workers by index, so two workers may decode the same block at the same
    /// time; that is a duplicate of work, never of output.
    ///
    /// The directories are the block-major path's problem-solving again: this walk used to
    /// resolve each member's whole path on the worker, so a member paid a `symlink_metadata`
    /// per component (`pathsafe::destination`) and its worker paid a `create_dir_all` per
    /// directory it happened to touch - the 5.8-stats-per-member profile
    /// the earlier notes removed from the block path in an earlier sweep, left in
    /// place here because this walk was kept in its more paranoid form. It now takes the
    /// same [`pathsafe::Parents`] pass: every directory proved and created once on the
    /// calling thread before a worker exists, and each worker starts from a clone, so a
    /// member's path costs one hash lookup per component and one stat of its own name.
    ///
    /// The security argument is the same one, and it is not weaker here: the proof is per
    /// *run*, the member's own name is still stat'ed on the worker that creates the file,
    /// and a link this run creates still invalidates the answers under it (`Parents::forget`,
    /// run by the symlink pass before this one starts). The window that widens - a directory
    /// swapped for a link by another process between the pass and the write - is the one
    /// `Parents` documents and an earlier sweep attacked; it is not widened further by anything
    /// here, and the in-archive shape is still refused
    /// (`a regression test`).
    fn extract_chunked(
        &self,
        selected: &[usize],
        threads: usize,
        verify_only: bool,
        staged: &Staged,
        parents: &mut pathsafe::Parents,
        mut report: ExtractReport,
        progress: &ProgressCallback,
    ) -> Result<ExtractReport> {
        let t0 = Instant::now();
        let files: Vec<usize> = selected
            .iter()
            .copied()
            .filter(|&i| self.entries[i].kind == EntryKind::File)
            .collect();
        for &i in &files {
            report.files += 1;
            report.bytes += self.entries[i].size;
        }
        let progress_total_bytes = report.bytes;
        let progress_total_members = files.len();
        let progress_done_bytes = AtomicU64::new(0);
        let progress_done_members = AtomicUsize::new(0);
        // Borrows, so each `move` closure in the worker loop copies a reference rather
        // than the atomic itself (which would move on the second iteration).
        let progress_done_bytes = &progress_done_bytes;
        let progress_done_members = &progress_done_members;
        progress.call(Progress {
            bytes_done: 0,
            bytes_total: Some(progress_total_bytes),
            blocks_done: 0,
            blocks_total: Some(progress_total_members),
        });
        // The block digest proved these bytes when the block was decoded (1.9), so a member
        // hash here would be a second pass over the same bytes with nothing to compare it to.
        let hash_members = !self.block_digests();
        let nshards = threads.max(1).min(files.len().max(1));
        // What one worker holds while it copies a span out: the decoded block, and the
        // payload buffer that block was decoded from. Both are sized by the archive (up to
        // 64 MiB each, `format::MAX_BLOCK_RAW` / `MAX_BLOCK_STORED`) and both are alive at
        // the same time, so the budget has to buy them before it buys a worker. Otherwise
        // `-T 8` on 64 MiB blocks holds eight blocks nobody paid for, which is what
        // `a regression test`
        // measures. The widest block in the archive is the honest unit for this: a chunk map
        // may point any member at any block, so no smaller slice of the index is a bound.
        let (widest_raw, widest_stored) = self.widest_block();
        let slot = widest_raw.saturating_add(widest_stored);
        // Never fewer than one worker: one block is the floor every extraction has always
        // had, and it is what `--memory 4M` on 64 MiB blocks is allowed to spend. What it
        // no longer buys is a *second* worker per thread count. The cache's own floor (one
        // block, see `BlockCache::put`) is reserved first, because a chunk map that keeps
        // asking for the same block needs it to be held, not re-decoded.
        let spare = self.budget.0.saturating_sub(widest_raw);
        let nshards = nshards.min(((spare / slot).max(1)) as usize);
        let cache = Mutex::new(BlockCache::new(
            self.cache_bytes(nshards) as usize,
            self.decode_work_cap(),
        ));
        // Every directory a member will be written into, proved and created once, here, on
        // this thread, and before the workers exist - the same pass the block-major path
        // runs, and for the same reason: a member then pays a lookup per component instead
        // of a `symlink_metadata` per component and a `create_dir_all` per worker that
        // touched its parent.
        //
        // Directories, never files: a member's file still appears only when its first span
        // arrives, so a refused archive still leaves no member behind (the format specification §9). What it
        // can leave is the empty directories this pass created, which §9.1 states for the
        // block path and which is now also true here.
        //
        // The destinations are resolved in the same pass, once each, for the same reason
        // the block walk does it: the path is fully determined by the entries, so asking
        // for it per member on the worker pays a lock and a hash lookup for an answer this
        // thread already had.
        let mut dests_guard = staged.dests.lock().unwrap();
        dests_guard.resize(self.entries.len(), PathBuf::new());
        if !verify_only {
            for &i in &files {
                parents.parent_dir(&self.entries[i].path)?;
                dests_guard[i] = parents.destination(&self.entries[i].path)?;
            }
        }
        let dests: &[PathBuf] = &dests_guard;
        std::thread::scope(|s| -> Result<()> {
            let mut hs = Vec::new();
            for w in 0..nshards {
                let files = &files;
                let cache = &cache;
                crate::archive::spawn_trace::note("span");
                hs.push(s.spawn(move || -> Result<()> {
                    for (n, &i) in files.iter().enumerate() {
                        if n % nshards != w {
                            continue;
                        }
                        let e = &self.entries[i];
                        let dest = &dests[i];
                        let mut h = Xxh64::new();
                        let spans = self.spans(i);
                        if spans.is_empty() {
                            // A zero-length member still has to exist on disk; its
                            // digest is the digest of nothing.
                            if !verify_only {
                                let fh = staged.create(i, dest)?;
                                staged.stamp(i, &fh, e.mtime);
                                drop(fh);
                            }
                        } else {
                            let mut f = if verify_only {
                                None
                            } else {
                                Some(staged.create(i, dest)?)
                            };
                            // Spans arrive in content order, so a handle only ever
                            // moves forward; the seek is for the runs that skip.
                            let mut at = 0u64;
                            for sp in spans {
                                let block = self.cached_block(cache, sp.block)?;
                                let a = sp.block_off as usize;
                                let z = a + sp.len as usize;
                                if z > block.len() {
                                    return Err(Error::Corrupt("span outside decoded block"));
                                }
                                if hash_members {
                                    h.update(&block[a..z]);
                                }
                                if let Some(f) = f.as_mut() {
                                    if sp.file_off != at {
                                        f.seek(SeekFrom::Start(sp.file_off))
                                            .map_err(|err| Error::io_text(format!("seek: {err}")))?;
                                    }
                                    f.write_all(&block[a..z])
                                        .map_err(|err| Error::io_text(format!("write: {err}")))?;
                                    at = sp.file_off + sp.len;
                                }
                            }
                            // Same rule as the block pass: the stored time goes on while
                            // the handle is open, so `commit` never reopens the file.
                            if let Some(f) = f.as_ref() {
                                staged.stamp(i, f, e.mtime);
                            }
                            // Closed before the digest is checked: the rename that makes
                            // this member visible cannot move a file a handle still holds
                            // open on Windows.
                            drop(f);
                        }
                        if hash_members && h.digest() != e.digest {
                            return Err(Error::Corrupt("entry content digest mismatch"));
                        }
                        // Verified, so it may become visible.
                        if !verify_only {
                            staged.commit(i, dest, e.mtime)?;
                        }
                        // A chunk-mapped archive has no fixed block chunk to report, so
                        // its progress unit is the member: bytes of finished members out
                        // of the selected total, members out of the selected count.
                        let done_bytes =
                            progress_done_bytes.fetch_add(e.size, Ordering::Relaxed) + e.size;
                        let done_members =
                            progress_done_members.fetch_add(1, Ordering::Relaxed) + 1;
                        progress.call(Progress {
                            bytes_done: done_bytes,
                            bytes_total: Some(progress_total_bytes),
                            blocks_done: done_members,
                            blocks_total: Some(progress_total_members),
                        });
                    }
                    Ok(())
                }));
            }
            for h in hs {
                h.join().unwrap()?;
            }
            Ok(())
        })?;
        {
            let c = cache.lock().unwrap();
            report.blocks_decoded = c.decodes;
            report.stored_blocks = c.stored;
            report.decoded_bytes = c.work;
        }
        report.verified = true;
        report.seconds = t0.elapsed().as_secs_f64();
        Ok(report)
    }

    /// One decoded block, from the cache when another member already asked for it.
    ///
    /// A history block is decoded through [`Archive::decode_chain`] rather than on its own,
    /// with the cache as its `fill`: the chain decodes its predecessors regardless, and
    /// handing them to the cache is what stops the next run from decoding them again.
    /// Requesting one block at a time and dropping the prefix is quadratic in the block
    /// index - a chunk-mapped `mid`/`max` archive primes every block from its predecessor,
    /// so `n` runs cost about `n²/2` decodes instead of `n`.
    fn cached_block(&self, cache: &Mutex<BlockCache>, block: usize) -> Result<Arc<Vec<u8>>> {
        if let Some(b) = cache.lock().unwrap().get(block) {
            return Ok(b);
        }
        let slot = cache.lock().unwrap().slot(block);
        let _decoding = slot.lock().unwrap();
        // Another worker may have finished this block while we waited for its lock.
        if let Some(b) = cache.lock().unwrap().get(block) {
            return Ok(b);
        }
        let mut f = File::open(&self.path)
            .map_err(|e| Error::io(format!("open {}: {e}", self.path.display()), &e))?;
        let hd = self.block_header_at(&mut f, block)?;
        let bytes = if hd.flags & format::BLOCK_FLAG_HISTORY != 0 {
            let mut chain = self.decode_chain(&mut f, &[block], Some(cache))?;
            Arc::new(
                chain
                    .remove(&block)
                    .ok_or(Error::Corrupt("a block that was asked for did not decode"))?,
            )
        } else {
            let mut scratch = PayloadScratch::new();
            Arc::new(self.decode_payload(&mut f, &hd, None, &mut scratch)?)
        };
        let stored = self.index.blocks[block].codec == codec::CODEC_STORE;
        cache.lock().unwrap().put(block, bytes.clone(), stored)?;
        Ok(bytes)
    }

    /// Write one member's bytes to `sink` (stdout), one block at a time.
    ///
    /// This used to decode **every** block of the member before writing a byte, so a 1 GiB
    /// member was 1 GiB resident whatever `--memory` said - the one path where the budget
    /// bounded nothing at all. It also collected the member's blocks with a bare `dedup()`
    /// and no sort, so a chunk-mapped member could ask for the same block twice.
    ///
    /// A member is written in member order, so the walk holds only what the next block
    /// needs: the block in hand, its predecessor when the next one primes from it, and the
    /// anchor when a block primes from block 0. Three blocks of decode for a member of any
    /// size, and the digest still covers every byte in the order it belongs to the member.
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
        let spans = self.spans(idx);
        if spans.is_empty() {
            return Err(Error::Corrupt("member has no spans"));
        }
        let mut written = 0u64;
        // A 1.9 archive proves every byte of the member with the digest of the block that
        // holds it (`check_block_digest`), so there is no member digest to compare and no
        // reason to build one: the pass this skips is a full read of the member's bytes at
        // hashing speed, on the one path (`--stdout`) that writes to a pipe. The directory
        // walk has skipped it since 1.9 landed (`hash_members` in `extract_staged`); this
        // path kept computing it and dropping it, which is a pass that answered no question.
        let hash_member = !self.block_digests();
        let mut h = Xxh64::new();
        match self.cdc {
            // A chunk map makes a member's runs jump around the stored stream, so there is
            // no forward walk to make: the blocks come from the same budget-bounded cache a
            // directory extraction uses, with one worker's share of it.
            Some(_) => self.stream_spans(&spans, sink, &mut h, &mut written)?,
            None => self.stream_forward(&spans, sink, &mut h, &mut written)?,
        }
        if hash_member && h.digest() != e.digest {
            return Err(Error::Corrupt("member digest mismatch"));
        }
        Ok(written)
    }

    /// Write a member whose blocks are consecutive, decoding them in one forward pass.
    ///
    /// The chain starts at the nearest ancestor that decodes cold, exactly as
    /// `decode_chain` does, except that a block is dropped as soon as the next one is
    /// decoded instead of being kept for a caller that wants them all.
    fn stream_forward<W: Write>(
        &self,
        spans: &[Span],
        sink: &mut W,
        h: &mut Xxh64,
        written: &mut u64,
    ) -> Result<()> {
        let mut f = File::open(&self.path)
            .map_err(|e| Error::io(format!("open {}: {e}", self.path.display()), &e))?;
        let header_len = self.block_header_len();
        let last = spans[spans.len() - 1].block;
        let mut first = spans[0].block;
        let mut steps = 0usize;
        while first > 0 {
            if self.block_header_at(&mut f, first)?.flags & format::BLOCK_FLAG_HISTORY == 0 {
                break;
            }
            first -= 1;
            steps += 1;
            if steps > MAX_HISTORY_CHAIN {
                return Err(Error::Unsupported("history chain too long"));
            }
        }
        // One scratch buffer for the whole member, which is what a stream wants anyway: the
        // payload of the block in hand, reused for every block after it.
        let mut scratch = PayloadScratch::new();
        // Only an archive that declares the history feature can have a block that primes
        // from anything (`block_header_at` refuses the flag without the declaration), so an
        // archive that declares none keeps nothing between blocks: one block at a time, not
        // three. Measured on a 1 GiB member of 64 MiB blocks: 258 MiB without this, 130 MiB
        // with it.
        let keeps_history = self.header.required_features & format::features::HISTORY != 0;
        let mut prev: Option<Vec<u8>> = None;
        // The block a `BLOCK_FLAG_DICT_ANCHOR` block primes from. the format specification §5.3.1 names it
        // exactly - "the window is block 0's last `min(len, 16 MiB)` bytes" - so it is
        // **block 0**, not the first block of this walk.
        //
        // This copied `decode_chain`'s shape but not its round-3 fix: a walk that starts
        // above 0 (a member whose first block is a cold block in the middle of an archive
        // that also carries anchored blocks) filled the anchor from its own root, and the
        // anchored block below decoded against the wrong reference - a conforming archive
        // refused on its entry digest, and an archive that referenced the run's root
        // accepted. `cpp_anchored_fixture` in `a regression test` is that shape;
        // nothing this writer emits mixes the two, which is why no corpus could show it.
        let mut anchor_raw: Option<Vec<u8>> = None;
        // Whether `anchor_raw` really is block 0. Block 0 itself is decoded on demand.
        let mut anchor_is_block_zero = false;
        let mut si = 0usize;
        for cur in first..=last {
            let hd = self.block_header_at(&mut f, cur)?;
            let anchored = hd.flags & format::BLOCK_FLAG_DICT_ANCHOR != 0;
            // Set when the anchored branch below decoded block 0 and left the file
            // positioned inside it, so the payload of `cur` has to be found again.
            let mut moved = false;
            let dict = if hd.flags & format::BLOCK_FLAG_HISTORY != 0 {
                if cur == 0 {
                    return Err(Error::Corrupt("first block cannot use history"));
                }
                if anchored {
                    if !anchor_is_block_zero {
                        let h0 = self.block_header_at(&mut f, 0)?;
                        anchor_raw = Some(self.decode_payload(&mut f, &h0, None, &mut scratch)?);
                        anchor_is_block_zero = true;
                        moved = true;
                    }
                    match anchor_raw.as_deref() {
                        Some(d) => Some(Self::anchor_window(d)),
                        None => return Err(Error::Corrupt("missing anchor block")),
                    }
                } else {
                    match prev.as_deref() {
                        Some(d) => Some(d),
                        None => return Err(Error::Corrupt("missing history block")),
                    }
                }
            } else {
                None
            };
            if moved {
                let at = self.index.blocks[cur].record_offset + header_len;
                f.seek(SeekFrom::Start(at))
                    .map_err(|e| Error::io(format!("seek: {e}"), &e))?;
            }
            let raw = self.decode_payload(&mut f, &hd, dict, &mut scratch)?;
            if keeps_history && anchor_raw.is_none() {
                // The first block of the walk is the anchor only when it is block 0; a
                // later walk root is remembered as "not the anchor" and block 0 is
                // decoded above if an anchored block needs it.
                anchor_is_block_zero = cur == 0;
                anchor_raw = Some(raw.clone());
            }
            while si < spans.len() && spans[si].block == cur {
                let sp = spans[si];
                let a = sp.block_off as usize;
                let z = a + sp.len as usize;
                if z > raw.len() {
                    return Err(Error::Corrupt("span outside decoded block"));
                }
                sink.write_all(&raw[a..z])
                    .map_err(|err| Error::io_text(format!("write: {err}")))?;
                if !self.block_digests() {
                    h.update(&raw[a..z]);
                }
                *written += sp.len;
                si += 1;
            }
            if keeps_history {
                prev = Some(raw);
            }
        }
        if si != spans.len() {
            return Err(Error::Corrupt("member spans were not all written"));
        }
        Ok(())
    }

    /// Write a member through the chunk map, with one bounded cache for the whole member.
    fn stream_spans<W: Write>(
        &self,
        spans: &[Span],
        sink: &mut W,
        h: &mut Xxh64,
        written: &mut u64,
    ) -> Result<()> {
        let cache = Mutex::new(BlockCache::new(
            self.cache_bytes(1) as usize,
            self.decode_work_cap(),
        ));
        for sp in spans {
            let block = self.cached_block(&cache, sp.block)?;
            let a = sp.block_off as usize;
            let z = a + sp.len as usize;
            if z > block.len() {
                return Err(Error::Corrupt("span outside decoded block"));
            }
            sink.write_all(&block[a..z])
                .map_err(|err| Error::io_text(format!("write: {err}")))?;
            if !self.block_digests() {
                h.update(&block[a..z]);
            }
            *written += sp.len;
        }
        Ok(())
    }
}

#[cfg(unix)]
fn make_symlink(target: &str, dest: &Path) -> Result<()> {
    std::os::unix::fs::symlink(target, dest)
        .map_err(|e| Error::io(format!("symlink {}: {e}", dest.display()), &e))
}

#[cfg(windows)]
fn make_symlink(target: &str, dest: &Path) -> Result<()> {
    // Windows needs Developer Mode or a privilege; report it instead of silently
    // writing a regular file with the link text.
    std::os::windows::fs::symlink_file(target, dest)
        .map_err(|e| Error::io(format!("symlink {}: {e} (needs Developer Mode)", dest.display()), &e))
}

/// Read one byte, or `None` at a clean end of file.
fn read_u8<R: io::Read>(r: &mut R) -> Result<Option<u8>> {
    let mut b = [0u8; 1];
    match r.read(&mut b) {
        Ok(0) => Ok(None),
        Ok(_) => Ok(Some(b[0])),
        Err(e) => Err(Error::io(format!("read: {e}"), &e)),
    }
}

/// Read a varint from a stream, with the number of bytes it occupied.
///
/// The count is part of the answer, not something the caller recomputes:
/// `recovery_map` walks the record region and bounds the walk with
/// `at + 1 + <header> + len <= index_off`, and `varint_len(value)` is the same
/// number as the bytes consumed only while the encoding is canonical. Counting the
/// minimum for a longer encoding measured `at` against a position the reader had
/// already passed, so the bound that decides whether a record runs into the index
/// region was computed from a length the writer never used.
///
/// The encoding is canonical here for the same reason it is in
/// [`crate::varint::read_varint`], and the format specification §1 makes it normative: a writer MUST
/// use the shortest form and a reader MUST reject a longer one, "so the encoding is
/// canonical and two archives that decode to the same records have the same bytes".
/// No encoder in this tree writes a longer form (`write_varint` cannot), so the check
/// refuses nothing this build can produce. The 64-bit guard is that function's too:
/// ten groups carry 70 bits, so the tenth may hold only bit 63.
fn read_varint_stream<R: io::Read>(r: &mut R) -> Result<Option<(u64, u64)>> {
    let mut shift = 0u32;
    let mut out = 0u64;
    let mut used = 0u64;
    loop {
        let b = match read_u8(r)? {
            Some(b) => b,
            None if used == 0 => return Ok(None),
            None => return Err(Error::Truncated),
        };
        used += 1;
        let payload = (b & 0x7f) as u64;
        if shift == 63 && payload > 1 {
            return Err(Error::Corrupt("varint overflows 64 bits"));
        }
        out |= payload << shift;
        if b & 0x80 == 0 {
            if payload == 0 && shift != 0 {
                return Err(Error::Corrupt("non-canonical varint"));
            }
            return Ok(Some((out, used)));
        }
        shift += 7;
        if shift > 63 {
            return Err(Error::Corrupt("varint is too long"));
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The pipeline is off exactly where the measurement says it costs: one worker,
    /// one shard, and a chunk under a mebibyte.
    #[test]
    fn one_worker_pipelines_only_a_chunk_that_pays_for_the_thread() {
        // `fastest`'s 256 KiB block at -T 1: the case the round measured.
        assert!(!handoff_pays(1, 1, 256 << 10));
        assert!(!handoff_pays(1, 1, (1 << 20) - 1));
        // `fast`'s 1 MiB block at -T 1: the boundary that used to be on the threaded
        // side, and the geometry the `-T 1` anomaly lived in (`CAT_XPIPE=0` 1.4-1.8x
        // faster on a busy box, a wash on a quiet one). It is on the serial side now.
        assert!(!handoff_pays(1, 1, 1 << 20));
        // One byte above it still hands off: a 4 MiB chunk has four times the bytes to
        // pay for the thread.
        assert!(handoff_pays(1, 1, (1 << 20) + 1));
        assert!(handoff_pays(1, 1, 4 << 20));
        // More than one worker: the shard threads are the parallelism.
        assert!(handoff_pays(8, 8, 256 << 10));
        // One worker but several shards cannot happen (nshards is capped by `threads`),
        // and the function says the same thing about it as about any other wide case.
        assert!(handoff_pays(1, 4, 256 << 10));
        // A single member at -T 8 is still one shard, but its blocks decode in parallel
        // inside the chunk, so the pipeline stays on: only -T 1 is gated.
        assert!(handoff_pays(8, 1, 256 << 10));
    }

    /// A real PAQ method header: `[METHOD_PQ][varint bits][varint raw_len]`.
    fn pq_prefix(bits: u64, raw_len: u64) -> Vec<u8> {
        let mut p = vec![crate::pq::METHOD_PQ];
        crate::varint::write_varint(&mut p, bits);
        crate::varint::write_varint(&mut p, raw_len);
        p
    }

    /// A real CM method header: `[METHOD_CM][varint declared bytes]`.
    fn cm_prefix(bytes: u64) -> Vec<u8> {
        let mut p = vec![crate::cm::METHOD_CM];
        crate::varint::write_varint(&mut p, bytes);
        p
    }

    /// The PAQ lane is the case this policy exists for. These payloads are real method
    /// headers - `[method][varint bits][varint raw len]` and `[method][varint bytes]` -
    /// because the first draft of this test passed a bare `&[50, 29]` and the parser read
    /// it as a truncated header that saturated to `u64::MAX`. A memory figure of infinity
    /// makes every assertion about it pass for the wrong reason.
    #[test]
    fn the_default_budget_affords_a_paq_pool() {
        let pq = crate::pq::declared_memory(&pq_prefix(29, 64 << 20));
        assert!(
            pq > (1 << 30) && pq < (2 << 30),
            "a 2^29 PAQ block declares between one and two GiB: {pq}"
        );
        assert_eq!(
            decode_slots(2 << 30, pq),
            1,
            "2 GiB is one PAQ worker, which is the bug this constant fixes"
        );
        assert!(
            decode_slots(DECODE_BUDGET, pq) >= 4,
            "default budget {} gives {} PAQ workers",
            DECODE_BUDGET,
            decode_slots(DECODE_BUDGET, pq)
        );
        // The CM lane: 520 MiB is ultra's 2^27 geometry.
        // `declared_memory` now charges the larger of what the model allocates and
        // what the payload declares, so the figure a reader sees is not the number the
        // writer wrote. That is the point of the change (the writer used to reserve a
        // 2^20 match table it never built). What must hold is the relation: a CM
        // worker costs a few hundred MiB and the default budget still buys a pool.
        let cm = crate::cm::declared_memory(&cm_prefix(520 << 20));
        assert!(
            cm > (200 << 20) && cm <= (520 << 20),
            "a 2^27 CM worker declares between 200 and 520 MiB, got {cm}"
        );
        assert!(
            decode_slots(DECODE_BUDGET, cm) >= 15,
            "the CM lane must keep its pool at the default budget, got {} from {cm}",
            decode_slots(DECODE_BUDGET, cm)
        );
    }

    /// The division never yields zero, even for a worker that declares more than the
    /// whole budget: a block that cannot fit still has to decode, one at a time.
    #[test]
    fn decode_slots_never_zero_and_monotone() {
        assert_eq!(decode_slots(0, 0), 1);
        assert_eq!(decode_slots(100, 1 << 40), 1);
        assert_eq!(decode_slots(10 << 30, 1 << 30), 10);
        assert!(decode_slots(8 << 30, 1 << 30) > decode_slots(2 << 30, 1 << 30));
    }

    /// the format specification §1: "A *writer* MUST use the shortest form and a *reader* MUST reject a
    /// longer one for the same value - a redundant final group of zero, i.e. `0x80
    /// 0x00` for 0 - so the encoding is canonical and two archives that decode to the
    /// same records have the same bytes." The in-memory reader enforces that
    /// (`varint::read_varint`); this streaming one accepted every longer form, and it
    /// is the one `recovery_map` walks the record region with.
    #[test]
    fn a_non_canonical_stream_varint_is_refused() {
        for bytes in [
            vec![0x80u8, 0x00],           // 0 written as 0x80 0x00
            vec![0x82, 0x00],             // 2 written as 0x82 0x00
            vec![0x81, 0x80, 0x00],       // 1 written with two redundant groups
            vec![0xff, 0xff, 0x00],       // 16383 written with a redundant group
        ] {
            let mut c = io::Cursor::new(bytes.clone());
            match read_varint_stream(&mut c) {
                Err(Error::Corrupt(_)) => {}
                other => panic!("{bytes:02x?} must be refused, got {other:?}"),
            }
        }
    }

    /// Ten groups carry 70 bits, so the tenth may hold only bit 63: `varint::read_varint`
    /// refuses a payload above 1 there, and this one shifted it in and kept whatever
    /// landed in the word. `recovery_map` then computed its end bound from the
    /// truncated value.
    #[test]
    fn a_stream_varint_that_overflows_64_bits_is_refused() {
        let mut bytes = vec![0xffu8; 9];
        bytes.push(0x7f);
        let mut c = io::Cursor::new(bytes);
        match read_varint_stream(&mut c) {
            Err(Error::Corrupt(_)) => {}
            other => panic!("an over-wide varint must be refused, got {other:?}"),
        }
    }

    /// The record walk's bound is a file offset, so the reader has to report the
    /// bytes the varint actually occupied: `varint_len(value)` is the same number
    /// only while the encoding is canonical, and a walk that counts the minimum
    /// measures `at` against a position the reader has already passed.
    #[test]
    fn a_stream_varint_reports_the_bytes_it_consumed() {
        let mut c = io::Cursor::new(vec![0x80u8, 0x01, 0x00, 0xff, 0x7f]);
        assert_eq!(read_varint_stream(&mut c).unwrap(), Some((128, 2)));
        assert_eq!(read_varint_stream(&mut c).unwrap(), Some((0, 1)));
        assert_eq!(read_varint_stream(&mut c).unwrap(), Some((16383, 2)));
        assert_eq!(read_varint_stream(&mut c).unwrap(), None);
    }
}

#[cfg(test)]
mod payload_scratch_tests {
    use super::{PayloadScratch, PAYLOAD_SCRATCH_MAX};
    use crate::error::Error;
    use std::fs;
    use std::io::{Seek, SeekFrom};

    fn scratch_file(tag: &str, body: &[u8]) -> std::fs::File {
        // Beside the crate, not in `temp_dir()`: under a POSIX shell on Windows `TEMP`
        // is `/tmp`, which the Windows API cannot create a file in.
        let dir = std::env::current_dir().unwrap().join(".tmp/payload-scratch");
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join(format!("{}-{tag}.bin", std::process::id()));
        fs::write(&p, body).unwrap();
        // `read`, not `File::create`: the point is to read the bytes back.
        fs::File::open(&p).unwrap()
    }

    /// The whole point of the buffer: reading a block must not zero-fill it first.
    ///
    /// `vec![0u8; n]` per block wrote every stored byte twice (once as zero, once from
    /// `read_exact`). A retained buffer grows once and is then overwritten in place, so
    /// the second, smaller read must neither shrink it nor clear it.
    #[test]
    fn a_smaller_block_does_not_shrink_or_rezero_the_buffer() {
        let mut f = scratch_file("grow", &[7u8; 32]);
        let mut s = PayloadScratch::new();
        assert_eq!(s.fill(&mut f, 8).unwrap(), &[7u8; 8]);
        assert_eq!(s.buf.len(), 8, "the buffer keeps the largest block it has read");
        f.seek(SeekFrom::Start(8)).unwrap();
        assert_eq!(s.fill(&mut f, 3).unwrap(), &[7u8; 3]);
        assert_eq!(s.buf.len(), 8, "a smaller read must not re-zero the buffer");
        assert!(s.buf.capacity() >= 8);
    }

    /// A block that does not fit the retained ceiling is read and then released, so a
    /// crafted - or a legitimate 64 MiB `ultra` - `stored_len` cannot pin a worker.
    #[test]
    fn a_block_over_the_ceiling_is_not_retained() {
        let body = vec![1u8; PAYLOAD_SCRATCH_MAX + 1];
        let mut f = scratch_file("spill", &body);
        let mut s = PayloadScratch::new();
        assert_eq!(s.fill(&mut f, body.len()).unwrap().len(), body.len());
        assert!(s.buf.is_empty(), "the retained buffer stays small");
        assert_eq!(s.spill.len(), body.len());
    }

    /// Reading past the end is the same `Truncated` a short archive reports.
    #[test]
    fn a_short_file_is_truncated_and_not_a_corrupt_payload() {
        let mut f = scratch_file("short", &[0u8; 4]);
        let mut s = PayloadScratch::new();
        match s.fill(&mut f, 9) {
            Err(Error::Truncated) => {}
            other => panic!("expected Truncated, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod block_tests {
    use super::Block;

    /// The buffer a worker recycles: `ensure` grows it once and never re-zeroes it, and
    /// `bytes` reports the block rather than the buffer.
    ///
    /// This is the whole mechanism the extract pipeline's recycle depends on. If
    /// `ensure` re-zeroed on every call the reader would pay the fast lane's memset per
    /// block anyway, and if `bytes` reported the buffer instead of the block, every
    /// write would carry the slack and the last 32 bytes of the previous block.
    #[test]
    fn a_recycled_block_grows_once_and_reports_only_the_block() {
        let mut b = Block::default();
        assert_eq!(b.bytes().len(), 0);
        {
            let dst = b.ensure(64);
            assert_eq!(dst.len(), 64);
            dst[0] = 0xAA;
            dst[63] = 0xBB;
        }
        // Nothing has been decoded yet, so the block is empty even though the buffer is
        // not: length and allocation are separate on purpose.
        assert_eq!(b.bytes().len(), 0);
        b.len = 8;
        assert_eq!(b.bytes(), &[0xAA, 0, 0, 0, 0, 0, 0, 0]);
        // A second, smaller request returns the same bytes and does not clear them.
        let dst = b.ensure(30);
        assert_eq!(dst.len(), 30);
        assert_eq!(dst[0], 0xAA, "a recycled buffer must not be re-zeroed");
        assert_eq!(b.buf.len(), 64, "and must not shrink");
        // A larger one grows, and the bytes it already held survive.
        let dst = b.ensure(128);
        assert_eq!(dst.len(), 128);
        assert_eq!(dst[0], 0xAA);
        assert_eq!(dst[63], 0xBB);
    }

    /// A block that arrives as a whole `Vec` - a stored block's handed-over payload, or a
    /// chain's output - reports exactly that many bytes and carries the allocation.
    #[test]
    fn a_block_taken_from_a_vector_reports_its_own_bytes() {
        let mut b = Block::default();
        b.set_owned(vec![1, 2, 3, 4]);
        assert_eq!(b.bytes(), &[1, 2, 3, 4]);
        assert_eq!(b.into_vec(), vec![1, 2, 3, 4]);

        let mut b = Block::from_vec(vec![9; 7]);
        assert_eq!(b.bytes(), &[9; 7]);
        b.len = 3;
        assert_eq!(b.bytes(), &[9; 3]);
        assert_eq!(b.into_vec(), vec![9; 3], "the vector is cut to the block");
    }
}

#[cfg(test)]
mod dedup_tests {
    use super::resolve_dedup_spans;
    use crate::archive::entry::{Entry, EntryKind};

    fn file(path: &str, size: u64, offset: u64) -> Entry {
        Entry {
            path: path.into(),
            kind: EntryKind::File,
            size,
            first_block: 0,
            first_offset: offset,
            mode: 0o644,
            mtime: 0,
            dedup: false,
            link: String::new(),
            digest: 0,
            dedup_original: None,
        }
    }

    fn copy(path: &str, size: u64, original: u32) -> Entry {
        let mut e = file(path, size, 0);
        e.dedup = true;
        e.dedup_original = Some(original);
        e
    }

    /// `the format specification` §4 I6 as the record now states it: an *earlier* file entry, the same
    /// size, so the member's bytes are the ones it names. The span every later path uses
    /// is taken from that entry.
    #[test]
    fn a_copy_takes_the_span_of_the_entry_it_names() {
        let mut entries = vec![file("a", 10, 0), file("b", 5, 10), copy("c", 10, 0)];
        resolve_dedup_spans(&mut entries).expect("a well-formed copy resolves");
        assert_eq!((entries[2].first_block, entries[2].first_offset), (0, 0));
        assert_eq!(entries[2].size, 10);
    }

    /// The four ways the claim can be false. Each is a refusal, not a guess: a reader that
    /// invented a span would extract the wrong member's bytes under this member's name.
    #[test]
    fn a_copy_that_names_a_wrong_entry_is_refused() {
        // forward reference
        let mut fwd = vec![copy("a", 10, 1), file("b", 10, 0)];
        assert!(resolve_dedup_spans(&mut fwd).is_err(), "forward reference");
        // itself
        let mut me = vec![file("a", 10, 0), copy("b", 10, 1)];
        assert!(resolve_dedup_spans(&mut me).is_err(), "self reference");
        // a directory
        let mut d = file("dir", 0, 0);
        d.kind = EntryKind::Dir;
        let mut at_dir = vec![d, copy("b", 0, 0)];
        assert!(resolve_dedup_spans(&mut at_dir).is_err(), "original is a directory");
        // a different size
        let mut sizes = vec![file("a", 10, 0), copy("b", 11, 0)];
        assert!(resolve_dedup_spans(&mut sizes).is_err(), "size differs");
        // a copy of a copy
        let mut chain = vec![file("a", 10, 0), copy("b", 10, 0), copy("c", 10, 1)];
        assert!(resolve_dedup_spans(&mut chain).is_err(), "chain of copies");
    }

    /// Defensive, and pinned *because* it is unreachable: `Entry::decode_compact` sets
    /// `dedup_original` only when the dedup bit is set, so no archive can reach this check -
    /// and with the check disabled every test in the tree still passed, which is how the
    /// round-5 attack found it. A record kind that one day states an `original` without the
    /// bit would otherwise hand a member another member's span with nothing to notice.
    #[test]
    fn a_copy_original_on_a_member_that_is_not_a_copy_is_refused() {
        let mut not_a_copy = file("a", 10, 0);
        not_a_copy.dedup_original = Some(0);
        let mut entries = vec![file("b", 10, 0), not_a_copy];
        assert!(
            resolve_dedup_spans(&mut entries).is_err(),
            "an `original` on a member that is not a copy"
        );
    }
    use super::{staging_path, Staged, WriteMode};
    use std::fs;
    use std::io::Write;
    use std::path::PathBuf;

    /// A scratch directory for one test, beside the crate for the reason
    /// `scratch_file` gives: under a POSIX shell on Windows `TEMP` is `/tmp`, which the
    /// Windows API cannot create a file in.
    fn scratch_dir(tag: &str) -> PathBuf {
        let dir = std::env::current_dir()
            .unwrap()
            .join(".tmp/staged-scratch")
            .join(format!("{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A direct member's whole life on the rollback list is create -> made, last write ->
    /// not made. Nothing else may clear the flag: `discard` relies on it being exactly the
    /// set of files this run still owns, and the write path relies on it being exactly the
    /// set of members that already have a file (so a reopened slice must not truncate).
    #[test]
    fn the_last_write_is_what_takes_a_direct_member_off_the_rollback_list() {
        let dir = scratch_dir("direct");
        let staged = Staged::new(WriteMode::Direct, 2);
        let dest = dir.join("a.bin");
        let f = staged.create(0, &dest).unwrap();
        assert!(dest.exists(), "a direct member is created at its destination");
        assert!(
            staged.is_made(0),
            "a created member is one a refusal has to delete"
        );
        assert!(
            !staged.is_made(1),
            "an entry this run never created must not be reported as its own"
        );
        staged.finish(0);
        assert!(
            !staged.is_made(0),
            "a whole member stays on disk when a later block is refused (the format specification §9)"
        );
        drop(f);
        let _ = fs::remove_dir_all(&dir);
    }

    /// `discard` deletes the members this run created and never finished, and only those.
    #[test]
    fn discard_deletes_the_unfinished_members_and_keeps_the_finished_ones() {
        let dir = scratch_dir("discard");
        let staged = Staged::new(WriteMode::Direct, 3);
        let finished = dir.join("finished.bin");
        let partial = dir.join("partial.bin");
        let unused = dir.join("never-created.bin");
        {
            let mut dg = staged.dests.lock().unwrap();
            dg.resize(3, PathBuf::new());
            dg[0] = finished.clone();
            dg[1] = partial.clone();
            dg[2] = unused.clone();
        }
        let mut f = staged.create(0, &finished).unwrap();
        f.write_all(b"whole").unwrap();
        staged.finish(0);
        let mut g = staged.create(1, &partial).unwrap();
        g.write_all(b"half").unwrap();
        drop(g);
        drop(f);
        staged.discard();
        assert!(
            finished.exists(),
            "a member that finished keeps its bytes even when a later block fails"
        );
        assert!(
            !partial.exists(),
            "a member that never finished must not be left behind"
        );
        assert!(
            !unused.exists(),
            "an entry this run never created must not be created by the cleanup"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// In the staged mode `finish` deliberately does nothing: the member is still a
    /// `.catzip-partial` this run owns until its digest matches and `commit` moves it.
    #[test]
    fn a_staged_member_stays_owned_until_its_commit_lands_it() {
        let dir = scratch_dir("stage");
        let staged = Staged::new(WriteMode::Stage, 3);
        let dest = dir.join("m.bin");
        let stale = dir.join("stale.bin");
        {
            let mut dg = staged.dests.lock().unwrap();
            dg.resize(3, PathBuf::new());
            dg[0] = dest.clone();
            dg[1] = stale.clone();
            fs::write(staging_path(&stale), b"left over").unwrap();
        }
        let mut f = staged.create(0, &dest).unwrap();
        f.write_all(b"bytes").unwrap();
        drop(f);
        staged.finish(0);
        assert!(
            staged.is_made(0),
            "a staged member is still the run's to move or delete after its last write"
        );
        assert!(
            !dest.exists(),
            "nothing is visible at the destination before the digest has matched"
        );
        assert!(
            staging_path(&dest).exists(),
            "the bytes are at the staging name until the commit"
        );
        staged.commit(0, &dest, 0).unwrap();
        assert!(!staged.is_made(0));
        assert_eq!(fs::read(&dest).unwrap(), b"bytes");
        assert!(
            !staging_path(&dest).exists(),
            "the staging name is gone once the member has landed"
        );
        // A second commit must be a no-op, not a second rename of a file that is gone.
        staged.commit(0, &dest, 0).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"bytes");
        // And a refusal still deletes a staging file that was never committed.
        staged.create(1, &stale).unwrap();
        staged.discard();
        assert!(
            !staging_path(&stale).exists(),
            "discard removes the staging files of a refused staged run"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// The stored time goes on once, on the handle the last write already holds. `commit`
    /// must not open the file a second time for the same reason - that second open/close
    /// cost 315-570 ms of a 2.0-3.9 s extraction of the 1,5xx- and 2,9xx-member corpora
    /// (the earlier notes) - so it is handed the entry's time to use as a
    /// *fallback* and has to see that the write already did it.
    ///
    /// The probe here is deliberately a different time: if the commit re-applied, the file
    /// would carry that one instead.
    #[test]
    fn the_stored_time_is_applied_once_and_the_commit_does_not_repeat_it() {
        use std::time::{Duration, SystemTime};
        let when = |t: i64| SystemTime::UNIX_EPOCH + Duration::from_secs(t as u64);
        const AT_WRITE: i64 = 1_600_000_000;
        const AT_COMMIT: i64 = 1_500_000_000;

        let dir = scratch_dir("stamp");
        let staged = Staged::new(WriteMode::Stage, 1);
        let dest = dir.join("s.bin");
        {
            let mut dg = staged.dests.lock().unwrap();
            dg.resize(1, PathBuf::new());
            dg[0] = dest.clone();
        }
        let mut f = staged.create(0, &dest).unwrap();
        f.write_all(b"x").unwrap();
        staged.stamp(0, &f, AT_WRITE);
        // Stamping twice on a live handle is the same question and must not re-apply.
        staged.stamp(0, &f, AT_COMMIT);
        drop(f);
        let part = staging_path(&dest);
        assert_eq!(
            fs::metadata(&part).unwrap().modified().unwrap(),
            when(AT_WRITE),
            "the time the last write applied is the one the file carries"
        );
        staged.commit(0, &dest, AT_COMMIT).unwrap();
        assert_eq!(
            fs::metadata(&dest).unwrap().modified().unwrap(),
            when(AT_WRITE),
            "the commit re-stamped a member the last write had already stamped"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// A run that stops before the destination pass - a refused case collision, a
    /// directory it cannot create - has created nothing, so `discard` must walk an empty
    /// path list rather than index one.
    #[test]
    fn a_discard_before_a_destination_was_resolved_deletes_nothing() {
        let staged = Staged::new(WriteMode::Direct, 4);
        staged.discard();
        assert!(!staged.is_made(0));
        assert!(staged.dests.lock().unwrap().is_empty());
    }
}

#[cfg(test)]
mod chain_tests {
    use super::chain_end;
    use crate::archive::entry::{Entry, EntryKind};

    fn file(size: u64, offset: u64) -> Entry {
        Entry {
            path: "m".into(),
            kind: EntryKind::File,
            size,
            first_block: 0,
            first_offset: offset,
            mode: 0o644,
            mtime: 0,
            dedup: false,
            link: String::new(),
            digest: 0,
            dedup_original: None,
        }
    }

    /// The chain's end is `first_offset + size` on two varints the archive wrote, and the sum
    /// has to be refused when it does not fit.
    ///
    /// A plain `+` here panics in a build with overflow checks (`cargo test`'s default, which
    /// is where an earlier sweep found it) and *wraps* in the release build: `16 + (u64::MAX - 11)`
    /// becomes `4`, so a following continuation - an unsigned delta added to this end
    /// (`the format specification` §4) - would be coded into the middle of the members before it, which is the
    /// one direction the format says it cannot express.
    #[test]
    fn a_span_end_that_does_not_fit_is_refused_rather_than_wrapped() {
        let too_big = file(u64::MAX - 11, 16);
        assert!(
            chain_end(&too_big).is_err(),
            "an end that overflows was wrapped instead of refused"
        );
        let huge_offset = file(8, u64::MAX - 4);
        assert!(
            chain_end(&huge_offset).is_err(),
            "an offset that overflows was wrapped instead of refused"
        );
        // And the ordinary case still lands where the writer put it.
        let ordinary = file(64, 16);
        let span = chain_end(&ordinary).unwrap();
        assert_eq!((span.block, span.end), (0, 80));
    }
}
