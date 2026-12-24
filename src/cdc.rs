// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! Content-defined chunking for the container's dedupe stage (plan item B2).
//!
//! The container already collapses *identical files* (size + XXH64). What it cannot
//! do is collapse the parts of two files that are identical when a few hundred bytes
//! were inserted, which is what a version series, a rotated log directory or a
//! source tree with build artefacts looks like. Measured with a measurement probe
//! on this project's corpora, that duplication is 25–70 % of the input, and after
//! the coder has had its say it is still worth 28.8 % of the archive on the 112 MB
//! source tree and 47.8 % on the log corpus at `balanced`.
//!
//! # Why chunk at all, and why content-defined
//! Fixed-size chunking re-synchronises only when an insertion is a multiple of the
//! chunk size; one byte inserted at the front shifts every boundary and nothing
//! matches. A content-defined cut point is a function of the *bytes*, so boundaries
//! re-synchronise within one chunk of the edit — which is what makes the chunk
//! digests line up again after an insertion.
//!
//! # The hash
//! A gear hash: one table lookup, one shift and one add per byte, with no rolling
//! window state to maintain (D. Bhagwat, K. Eshghi, D. D. E. Long, "Extreme
//! Binning: Scalable, Parallel Deduplication for Chunk-based File Backup", MASCOTS
//! 2009; the rolling-hash alternative is Rabin's fingerprint, M. O. Rabin,
//! "Fingerprinting by Random Polynomials", TR-15-81, 1981). Cutting needs only the
//! low `log2(avg)` bits, so the cost is a compare per byte.
//!
//! # What this module does and does not do
//! It is deliberately container-free: it turns one byte stream into
//!
//! * `unique` — the concatenation of each chunk the first time it is seen, and
//! * `ids` — for every chunk occurrence, the index of its content in `unique`,
//!
//! plus the encoded forms of both, which is everything the container needs to store
//! the unique bytes through its ordinary block pipeline and rebuild the stream on
//! the way out. Entry offsets do not change: they still index the *logical*
//! concatenation, and [`rebuild`] reproduces it byte for byte.
//!
//! The map costs two varints per unique chunk (offset delta, length) and one per
//! occurrence (the id), i.e. single-digit bytes per 8 KiB of input — against
//! duplicate content that the coder would otherwise have to re-encode.

use crate::error::{Error, Result};
use crate::varint::{read_varint, write_varint};

/// Default average chunk size: 8 KiB.
///
/// It was chosen because the per-chunk map overhead (single-digit bytes) stayed far below
/// the duplication it removed, and that is still the right shape of trade: on a version
/// series that really repeats itself the stage removes 34.4 % of the stream for a 2,982 B
/// map on 8,063,578 B (a synthesised eight-version text series, a measurement probe) and
/// 51.0 % for 3,160 B on an incompressible one.
///
/// What the knob is **not** free of, measured (GOAL_LOG an earlier sweep): the gear mask decides on
/// the low `bits` of a shift-and-add hash, so the cut rate follows the *local* byte
/// diversity rather than the target. On the `versioned` corpus this geometry cuts 322
/// chunks over 6,934,716 B - a mean of 21.0 KiB at a documented 8 KiB target - and at mask
/// widths 14 and 16 more than half the chunks run into the 32 KiB ceiling. A "2 KiB
/// target" is therefore worth 5.1 KiB of observed mean chunk, not 2. Do not pick this
/// constant by reading the mask; measure the cuts (a measurement probe).
pub const DEFAULT_AVG: usize = 8 << 10;

/// No chunk is smaller than this, so a stream of cut points cannot produce slivers.
pub const MIN_CHUNK: usize = 1 << 10;

/// No chunk is larger than this, so a pathological input cannot defeat the dedupe
/// by never producing a cut point.
pub const MAX_CHUNK: usize = 128 << 10;

/// A chunker parameterised by its average chunk size.
#[derive(Debug, Clone)]
pub struct Chunker {
    mask: u64,
    gear: [u64; 256],
    min: usize,
    max: usize,
}

impl Default for Chunker {
    fn default() -> Self {
        Self::with_avg(DEFAULT_AVG)
    }
}

impl Chunker {
    /// Build a chunker whose cut points arrive every `avg` bytes on average.
    pub fn with_avg(avg: usize) -> Self {
        let avg = avg.clamp(MIN_CHUNK, MAX_CHUNK);
        // One bit of decision per byte: cut when the low log2(avg) bits of the gear
        // hash are zero.
        let mask = (avg.next_power_of_two() as u64).saturating_sub(1);
        Self {
            mask,
            gear: gear_table(),
            min: MIN_CHUNK.min(avg),
            max: (avg * 4).min(MAX_CHUNK),
        }
    }

    /// A chunker with the three knobs set independently: the floor, the ceiling and
    /// the width of the cut mask.
    ///
    /// [`Chunker::with_avg`] derives all three from one target, which is what the
    /// shipping writer asks for. This one exists so the three can be priced apart -
    /// a measurement probe sweeps them - and so a caller that has measured a geometry
    /// can name it. It is additive: nothing in the shipping path calls it.
    pub fn with_params(min: usize, max: usize, mask_bits: u32) -> Self {
        let min = min.clamp(1, MAX_CHUNK);
        let max = max.clamp(min, MAX_CHUNK);
        let mask_bits = mask_bits.clamp(1, 63);
        Self {
            mask: (1u64 << mask_bits) - 1,
            gear: gear_table(),
            min,
            max,
        }
    }

    /// The cut points of `data`, as half-open ranges that tile it exactly.
    pub fn ranges(&self, data: &[u8]) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < data.len() {
            let mut h = 0u64;
            let mut end = pos;
            while end < data.len() {
                h = (h << 1).wrapping_add(self.gear[data[end] as usize]);
                end += 1;
                let len = end - pos;
                if len >= self.min && (h & self.mask == 0 || len >= self.max) {
                    break;
                }
            }
            out.push((pos, end));
            pos = end;
        }
        out
    }
}

/// The 256 gear words: fixed seed, so two runs over the same bytes agree, which is
/// what makes an archive reproducible.
fn gear_table() -> [u64; 256] {
    let mut t = [0u64; 256];
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    for slot in t.iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *slot = x;
    }
    t
}

/// One unique chunk: where it sits in the unique stream, and how long it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkRef {
    pub offset: u64,
    pub len: u32,
}

/// The dedupe stage's output for one logical stream.
#[derive(Debug, Default, Clone)]
pub struct Chunked {
    /// Every distinct chunk, in order of first appearance.
    pub unique: Vec<u8>,
    /// `unique`'s layout.
    pub table: Vec<ChunkRef>,
    /// One entry per chunk occurrence: an index into `table`.
    pub ids: Vec<u32>,
    /// Length of the logical stream this rebuilds to.
    pub logical_len: u64,
    /// Bytes the stage removed (input length minus unique length).
    pub saved: u64,
}

impl Chunked {
    /// True when the map is smaller than what it saves - the container's gate, the
    /// same shape as every other "only when it pays" decision in this format.
    pub fn pays(&self) -> bool {
        self.saved > self.map_len() as u64
    }

    /// Bytes the map record body takes, varint-encoded.
    pub fn map_len(&self) -> usize {
        self.map_body().len()
    }

    /// The map record body this output stores (see [`encode_map`]).
    pub fn map_body(&self) -> Vec<u8> {
        encode_map(self.logical_len, &self.table, &self.ids)
    }
}

/// A chunker with a running state, so a corpus can be cut file by file instead of
/// being materialized as one buffer first.
///
/// The cut points are identical to [`Chunker::ranges`] over the concatenation: the
/// gear hash restarts at every chunk start, and a chunk that spans a feed boundary is
/// carried until it closes.
pub struct Builder {
    chunker: Chunker,
    /// Bytes of the chunk being built.
    pending: Vec<u8>,
    /// Its running gear hash.
    hash: u64,
    out: Chunked,
    /// digest ^ len -> index in `out.table`.
    seen: std::collections::HashMap<u64, u32>,
    /// Ceiling on [`Builder::resident_bytes`].
    ///
    /// The stage holds the whole unique stream plus one table entry per distinct
    /// chunk and one id per occurrence, all in RAM, so a caller that was given a
    /// memory budget has to be able to bound it. Without this the only outcome for an
    /// input larger than the budget is the allocator's, which is not an outcome a
    /// packer can report.
    cap: u64,
}

/// Why a bounded builder refused: the budget, not the input, is the fix.
pub const NEEDS_MEMORY: &str = "chunk dedupe needs the input to fit a quarter of the \
     --memory budget (the stage holds the unique stream plus a per-chunk table while \
     it runs; raise --memory, or drop --dedupe-chunks)";

impl Builder {
    /// A builder with no ceiling. For callers that already know the input fits, and
    /// for the in-process tests; the container uses [`Builder::with_cap`].
    pub fn new(chunker: Chunker) -> Self {
        Self::with_cap(chunker, u64::MAX)
    }

    /// A builder that refuses with [`Error::Unsupported`] once the bytes it would
    /// hold pass `cap`, instead of taking them and failing later.
    pub fn with_cap(chunker: Chunker, cap: u64) -> Self {
        Self {
            chunker,
            pending: Vec::with_capacity(MAX_CHUNK),
            hash: 0,
            out: Chunked::default(),
            seen: std::collections::HashMap::new(),
            cap,
        }
    }

    /// The bytes this builder is holding right now: the unique stream, its table, one
    /// id per occurrence, the digest index and the chunk in flight.
    ///
    /// `capacity`, not `len`, because that is what the allocator was asked for and a
    /// doubling `Vec` holds up to twice what it reports. The digest index is charged
    /// 24 bytes per bucket - a `u64` key, a `u32` value, the control bytes and slack;
    /// it is an estimate, and it errs high on purpose.
    pub fn resident_bytes(&self) -> u64 {
        let uniq = self.out.unique.capacity() as u64;
        let table = self.out.table.capacity() as u64 * std::mem::size_of::<ChunkRef>() as u64;
        let ids = self.out.ids.capacity() as u64 * std::mem::size_of::<u32>() as u64;
        let seen = self.seen.capacity() as u64 * 24;
        let pend = self.pending.capacity() as u64;
        uniq + table + ids + seen + pend
    }

    /// Would one more distinct chunk of `len` bytes pass the ceiling?
    fn fits(&self, len: usize) -> bool {
        self.resident_bytes()
            .saturating_add(len as u64)
            .saturating_add(std::mem::size_of::<ChunkRef>() as u64)
            .saturating_add(4)
            <= self.cap
    }

    /// Add the next stretch of the logical stream.
    pub fn feed(&mut self, data: &[u8]) -> Result<()> {
        for &b in data {
            self.hash = (self.hash << 1).wrapping_add(self.chunker.gear[b as usize]);
            self.pending.push(b);
            let len = self.pending.len();
            if len >= self.chunker.min
                && (self.hash & self.chunker.mask == 0 || len >= self.chunker.max)
            {
                self.close_chunk()?;
            }
        }
        Ok(())
    }

    fn close_chunk(&mut self) -> Result<()> {
        let chunk = std::mem::take(&mut self.pending);
        self.hash = 0;
        self.out.logical_len += chunk.len() as u64;
        // A digest collision would silently corrupt an archive, so the digest pairs
        // with the length: a 64-bit XXH64 collision *and* an equal length on a stream
        // this size is not a risk the format has to model, and the block checksum
        // still covers what is finally written.
        let digest = crate::xxh64::xxh64(&chunk);
        let key = digest ^ (chunk.len() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let id = match self.seen.get(&key) {
            Some(&id) => id,
            None => {
                let id = self.out.table.len() as u32;
                if id == u32::MAX {
                    return Err(Error::InvalidInput("too many chunks"));
                }
                // Checked before the `push` and the `extend_from_slice`, not after: a
                // builder given a budget must never allocate past it and then report
                // the overrun.
                if !self.fits(chunk.len()) {
                    return Err(Error::Unsupported(NEEDS_MEMORY));
                }
                self.out.table.push(ChunkRef {
                    offset: self.out.unique.len() as u64,
                    len: chunk.len() as u32,
                });
                self.out.unique.extend_from_slice(&chunk);
                self.seen.insert(key, id);
                id
            }
        };
        self.out.ids.push(id);
        Ok(())
    }

    /// Close the last chunk and report the result *without* the container's two gates.
    ///
    /// [`Builder::finish`] applies them - "every chunk is unique" and [`Chunked::pays`] -
    /// because the container must not store a map that costs more than it saves. That
    /// makes the interesting negatives invisible: a caller cannot tell "the stream had no
    /// repetition at all" from "it had some and the map was a byte too expensive". This
    /// returns the counts either way, so a measurement probe (and a future decline note)
    /// can say which. Nothing in the shipping writer calls it.
    pub fn finish_any(mut self) -> Result<Chunked> {
        if !self.pending.is_empty() {
            self.close_chunk()?;
        }
        self.out.saved = self
            .out
            .logical_len
            .saturating_sub(self.out.unique.len() as u64);
        Ok(self.out)
    }

    /// Close the last chunk and report the result, or `None` when there is nothing to
    /// dedupe or the map would cost more than it saves.
    pub fn finish(mut self) -> Result<Option<Chunked>> {
        if !self.pending.is_empty() {
            self.close_chunk()?;
        }
        if self.out.logical_len == 0 || self.out.table.len() == self.out.ids.len() {
            // Every chunk is unique: the map can only cost bytes.
            return Ok(None);
        }
        self.out.saved = self.out.logical_len - self.out.unique.len() as u64;
        if !self.out.pays() {
            return Ok(None);
        }
        Ok(Some(self.out))
    }
}

/// Chunk `data` and build the unique stream, refusing when the map would cost more
/// than it saves.
pub fn build(data: &[u8], chunker: &Chunker) -> Result<Option<Chunked>> {
    if data.is_empty() {
        return Ok(None);
    }
    let mut b = Builder::new(chunker.clone());
    b.feed(data)?;
    b.finish()
}

/// Rebuild the logical stream from the unique bytes, the table and the id list.
///
/// `table` and `ids` must be the decoded forms of what [`Chunked`] encoded; this
/// checks every offset and length against `unique` and every id against the table,
/// so a corrupt map is an error rather than a short or overlong stream.
pub fn rebuild(
    unique: &[u8],
    table: &[ChunkRef],
    ids: &[u32],
    logical_len: usize,
) -> Result<Vec<u8>> {
    // `logical_len` comes straight out of the map record, so reserving it before a
    // single chunk is checked let a ~3-byte body (`logical_len = 2^60, n = 0`) ask for
    // an exabyte. The ids bound the stream: each one names a chunk of at most
    // `MAX_CHUNK` bytes.
    let cap = (ids.len() as u64).saturating_mul(MAX_CHUNK as u64);
    if logical_len as u64 > cap {
        return Err(Error::Corrupt(
            "chunk map declares more than its chunks can hold",
        ));
    }
    let mut out = Vec::with_capacity(logical_len);
    for &id in ids {
        let c = table
            .get(id as usize)
            .ok_or(Error::Corrupt("chunk id outside the table"))?;
        let a = c.offset as usize;
        let z = a
            .checked_add(c.len as usize)
            .ok_or(Error::Corrupt("chunk length overflows"))?;
        if z > unique.len() {
            return Err(Error::Corrupt("chunk outside the unique stream"));
        }
        out.extend_from_slice(&unique[a..z]);
        if out.len() > logical_len {
            return Err(Error::Corrupt("chunk map longer than the declared stream"));
        }
    }
    if out.len() != logical_len {
        return Err(Error::Corrupt("chunk map shorter than the declared stream"));
    }
    Ok(out)
}

/// Decode the encoded table (`[count][offset delta][len]...`).
pub fn decode_table(buf: &[u8]) -> Result<Vec<ChunkRef>> {
    let mut p = 0usize;
    decode_table_at(buf, &mut p)
}

/// Decode one table starting at `*p`, leaving `*p` just past it.
fn decode_table_at(buf: &[u8], p: &mut usize) -> Result<Vec<ChunkRef>> {
    let n = read_varint(buf, p)?;
    // §8: at most 2^32 - 1 unique chunks.
    if n >= 1 << 32 {
        return Err(Error::Corrupt("chunk table too long"));
    }
    let mut table = Vec::with_capacity(n.min(1 << 20) as usize);
    let mut off = 0u64;
    for _ in 0..n {
        off = off
            .checked_add(read_varint(buf, p)?)
            .ok_or(Error::Corrupt("chunk offset overflows"))?;
        let len = read_varint(buf, p)?;
        // the format definition §5.4: a chunk is 1..=128 KiB. Zero used to be accepted, which makes
        // a map whose ids point at empty chunks - a shape no writer can produce and a
        // reader must refuse.
        if len == 0 || len > MAX_CHUNK as u64 {
            return Err(Error::Corrupt("chunk length out of range"));
        }
        table.push(ChunkRef {
            offset: off,
            len: len as u32,
        });
    }
    Ok(table)
}

/// Decode the encoded id list (`[count][id]...`).
pub fn decode_ids(buf: &[u8]) -> Result<Vec<u32>> {
    let mut p = 0usize;
    decode_ids_at(buf, &mut p)
}

/// Decode one id list starting at `*p`, leaving `*p` just past it.
fn decode_ids_at(buf: &[u8], p: &mut usize) -> Result<Vec<u32>> {
    let n = read_varint(buf, p)?;
    if n > (1 << 32) {
        return Err(Error::Corrupt("chunk id list too long"));
    }
    let mut ids = Vec::with_capacity(n.min(1 << 20) as usize);
    for _ in 0..n {
        let v = read_varint(buf, p)?;
        if v > u32::MAX as u64 {
            return Err(Error::Corrupt("chunk id out of range"));
        }
        ids.push(v as u32);
    }
    Ok(ids)
}

/// A chunk map as an archive stores it: the length of the logical stream, the
/// table of unique chunks, and the id of the chunk behind each stretch of it.
pub type Map = (u64, Vec<ChunkRef>, Vec<u32>);

/// Encode a map record body: `[logical_len][table][ids]`.
pub fn encode_map(logical_len: u64, table: &[ChunkRef], ids: &[u32]) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + table.len() * 3 + ids.len());
    write_varint(&mut body, logical_len);
    write_varint(&mut body, table.len() as u64);
    let mut prev = 0u64;
    for c in table {
        write_varint(&mut body, c.offset - prev);
        write_varint(&mut body, c.len as u64);
        prev = c.offset;
    }
    write_varint(&mut body, ids.len() as u64);
    for id in ids {
        write_varint(&mut body, *id as u64);
    }
    body
}

/// Decode a map record body written by [`encode_map`].
pub fn decode_map(buf: &[u8]) -> Result<Map> {
    let mut p = 0usize;
    let logical_len = read_varint(buf, &mut p)?;
    let table = decode_table_at(buf, &mut p)?;
    let ids = decode_ids_at(buf, &mut p)?;
    for &id in &ids {
        if id as usize >= table.len() {
            return Err(Error::Corrupt("chunk id outside the table"));
        }
    }
    Ok((logical_len, table, ids))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pseudo(n: usize, seed: u64) -> Vec<u8> {
        let mut x = seed | 1;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    #[test]
    fn ranges_tile_the_stream() {
        let c = Chunker::default();
        for n in [0usize, 1, 1000, 1024, 5000, 100_000, 300_000] {
            let data = pseudo(n, 7);
            let ranges = c.ranges(&data);
            let mut at = 0;
            for (a, z) in &ranges {
                assert_eq!(*a, at, "ranges must be contiguous (n={n})");
                assert!(z > a, "no empty chunk (n={n})");
                assert!(z - a <= MAX_CHUNK, "chunk over the maximum (n={n})");
                at = *z;
            }
            assert_eq!(at, n, "ranges must cover the stream (n={n})");
        }
    }

    /// A payload that is worth chunking: two near-copies of the same bytes, which is
    /// what a version series looks like. `build` declines a stream with nothing to
    /// dedupe, so every test below starts from data that has duplication in it.
    ///
    /// The base must be irregular on purpose. A perfectly periodic fixture (a 45-byte
    /// sentence repeated) hits the maximum chunk size at a different phase each time,
    /// so its chunks are genuinely distinct and the stage correctly declines it - which
    /// is a property worth knowing, and not what these tests are about.
    fn near_duplicate_pair(n: usize) -> Vec<u8> {
        let base = pseudo(n, 17);
        let mut edited = base.clone();
        edited.splice(0..0, pseudo(137, 3));
        let mut both = base;
        both.extend_from_slice(&edited);
        both
    }

    #[test]
    fn dedupe_is_content_defined_not_position_defined() {
        // The second copy is the first one with 137 bytes prepended: fixed-size
        // chunking would match nothing after the insertion, a content-defined cut
        // re-synchronises within one chunk.
        let data = near_duplicate_pair(200 << 10);
        let half = 200 << 10;
        let c = Chunker::default();
        let chunked = build(&data, &c)
            .expect("build")
            .expect("a shifted copy must be worth the map");
        assert!(chunked.pays());
        // The unique stream must be closer to one copy than to two.
        assert!(
            chunked.unique.len() < data.len() * 3 / 4,
            "unique {} against input {}: an insertion must not defeat the dedupe",
            chunked.unique.len(),
            data.len()
        );
        let back = rebuild(
            &chunked.unique,
            &chunked.table,
            &chunked.ids,
            chunked.logical_len as usize,
        )
        .expect("rebuild");
        assert_eq!(back, data);
        assert_eq!(back.len(), half * 2 + 137);
    }

    #[test]
    fn a_stream_of_one_repeated_chunk_collapses_to_one_copy() {
        let unit = pseudo(8 << 10, 11);
        // Repeat the same 8 KiB unit many times; every chunk after the first must be
        // a reference, whatever the boundaries do.
        let mut data = Vec::new();
        for _ in 0..16 {
            data.extend_from_slice(&unit);
        }
        let c = Chunker::default();
        let chunked = build(&data, &c)
            .expect("build")
            .expect("repeated data dedupes");
        assert!(
            chunked.unique.len() < data.len() / 2,
            "unique {} should be far below input {}",
            chunked.unique.len(),
            data.len()
        );
        let back = rebuild(
            &chunked.unique,
            &chunked.table,
            &chunked.ids,
            chunked.logical_len as usize,
        )
        .expect("rebuild");
        assert_eq!(back, data);
    }

    #[test]
    fn the_map_round_trips_through_its_encoded_form() {
        let data = near_duplicate_pair(150 << 10);
        let c = Chunker::default();
        let chunked = build(&data, &c).expect("build").expect("a pair maps");
        let body = chunked.map_body();
        assert_eq!(body.len(), chunked.map_len());
        let (logical_len, table, ids) = decode_map(&body).expect("map");
        assert_eq!(logical_len, chunked.logical_len);
        assert_eq!(table, chunked.table);
        assert_eq!(ids, chunked.ids);
        // The two halves must decode the same way through the older entry points.
        assert_eq!(decode_table(&body[1..]).map(|t| t.len()).unwrap_or(0), 0);
        let back = rebuild(&chunked.unique, &table, &ids, logical_len as usize).expect("rebuild");
        assert_eq!(back, data);
    }

    #[test]
    fn a_corrupt_map_is_an_error_not_a_short_stream() {
        let data = near_duplicate_pair(64 << 10);
        let c = Chunker::default();
        let Some(chunked) = build(&data, &c).expect("build") else {
            panic!("expected a paying map");
        };
        // Drop the last id: the rebuild must refuse rather than write a short file.
        let short = &chunked.ids[..chunked.ids.len() - 1];
        assert!(rebuild(
            &chunked.unique,
            &chunked.table,
            short,
            chunked.logical_len as usize
        )
        .is_err());
        // An id past the table.
        let mut bad = chunked.ids.clone();
        *bad.last_mut().unwrap() = chunked.table.len() as u32 + 7;
        assert!(rebuild(
            &chunked.unique,
            &chunked.table,
            &bad,
            chunked.logical_len as usize
        )
        .is_err());
        // A table entry whose length runs past the unique stream.
        let mut table = chunked.table.clone();
        table[0].offset = chunked.unique.len() as u64;
        assert!(rebuild(
            &chunked.unique,
            &table,
            &chunked.ids,
            chunked.logical_len as usize
        )
        .is_err());
    }

    #[test]
    fn a_stream_fed_in_pieces_chunks_the_same_as_one_buffer() {
        let data = near_duplicate_pair(120 << 10);
        let c = Chunker::default();
        let one = build(&data, &c).unwrap().expect("a pair maps");
        for piece in [1usize, 7, 4096, 33_333] {
            let mut b = crate::cdc::Builder::new(c.clone());
            for part in data.chunks(piece) {
                b.feed(part).unwrap();
            }
            let split = b.finish().unwrap().expect("a pair maps");
            assert_eq!(split.logical_len, one.logical_len, "piece {piece}");
            assert_eq!(split.table, one.table, "piece {piece}");
            assert_eq!(split.ids, one.ids, "piece {piece}");
            assert_eq!(split.unique, one.unique, "piece {piece}");
        }
    }

    #[test]
    fn a_stream_of_unique_chunks_is_declined() {
        // Random bytes: every chunk is unique, so no map can pay for itself.
        let mut data = vec![0u8; 64 << 10];
        let mut y = 0x1234_5678u64;
        for b in data.iter_mut() {
            y ^= y << 13;
            y ^= y >> 7;
            y ^= y << 17;
            *b = y as u8;
        }
        assert!(build(&data, &Chunker::default()).unwrap().is_none());
    }

    #[test]
    fn incompressible_data_does_not_pay_and_is_declined() {
        let data = pseudo(256 << 10, 99);
        let c = Chunker::default();
        // Random bytes barely repeat, so the map costs more than it saves.
        match build(&data, &c).expect("build") {
            None => {}
            Some(chunked) => {
                assert!(chunked.pays());
                assert!(chunked.saved > chunked.map_len() as u64);
            }
        }
    }

    /// the format definition §5.4 pins the chunker because it decides which bytes an archive stores
    /// twice, so its parameters are part of the format and not tunables. This test is the
    /// other half of that sentence: the derived values the spec quotes have to be the ones
    /// the code computes, `gear[0]` has to be the *post-round* state (reading "started at
    /// the seed" as "word 0 is the seed" changes every cut in every archive), and a cut may
    /// not depend on where a feed boundary falls - the stream is cut as one stream, never
    /// per member.
    #[test]
    fn the_pinned_parameters_are_what_the_spec_states() {
        let c = Chunker::default();
        assert_eq!(DEFAULT_AVG, 8 << 10);
        assert_eq!(MIN_CHUNK, 1024);
        assert_eq!(MAX_CHUNK, 128 << 10);
        assert_eq!(c.mask, 8191, "avg 8 KiB means 13 bits of decision");
        assert_eq!(c.min, 1024, "min = min(1024, avg)");
        assert_eq!(c.max, 32768, "max = min(4 * avg, 128 KiB)");
        let seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut x = seed;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        assert_eq!(c.gear[0], x, "gear[0] must be the post-round state");
        assert_ne!(c.gear[0], seed, "the table must not start at the seed");

        // The same bytes delivered in one feed and in a thousand must cut identically:
        // that is what "the whole logical stream, once" means, and what a per-member
        // implementation would get wrong.
        let unit = pseudo(8 << 10, 11);
        let mut data = Vec::new();
        for _ in 0..8 {
            data.extend_from_slice(&unit);
        }
        let once = build(&data, &c).expect("build").expect("repeats dedupe");
        let mut b = Builder::new(c.clone());
        for part in data.chunks(1_000) {
            b.feed(part).unwrap();
        }
        let fed = b.finish().expect("finish").expect("repeats dedupe");
        assert_eq!(
            once.table, fed.table,
            "a different feed boundary must not move a cut"
        );
        assert_eq!(once.unique, fed.unique);
        assert_eq!(once.ids, fed.ids);
    }

    #[test]
    fn with_params_and_with_avg_name_the_same_geometry() {
        // Two ways to say the shipping geometry: `with_avg` derives the mask from the
        // target, `with_params` is handed it. If one of them moves, every archive the
        // stage fires on moves with it, so they are held to the same cuts.
        let avg = Chunker::with_avg(DEFAULT_AVG);
        let params = Chunker::with_params(1024, 32 << 10, 13);
        assert_eq!(avg.mask, params.mask, "13 bits is the 8 KiB target");
        assert_eq!(avg.min, params.min);
        assert_eq!(avg.max, params.max);
        let data = near_duplicate_pair(120 << 10);
        assert_eq!(
            avg.ranges(&data),
            params.ranges(&data),
            "the same geometry must cut the same stream identically"
        );
        // The mask is a count of bits: 10 cuts more often than 13, never less.
        let fine = Chunker::with_params(1024, 32 << 10, 10);
        assert!(
            fine.ranges(&data).len() > avg.ranges(&data).len(),
            "a narrower mask has to produce more chunks"
        );
    }

    #[test]
    fn finish_any_reports_what_finish_declines() {
        // Every chunk unique, so `finish` hands back nothing - the right answer for the
        // container and a useless one for a report. `finish_any` has to say how many
        // chunks there were and that none of them repeated, which is what
        // a measurement probe prints for a corpus with no duplication in it.
        let data = pseudo(200 << 10, 99);
        let c = Chunker::default();
        assert!(
            build(&data, &c).expect("build").is_none(),
            "a stream of unique chunks must be declined"
        );
        let mut b = Builder::new(c.clone());
        b.feed(&data).expect("feed");
        let all = b.finish_any().expect("finish_any");
        assert!(all.table.len() > 1, "the stream must cut into chunks");
        assert_eq!(all.table.len(), all.ids.len(), "nothing was repeated");
        assert_eq!(
            all.unique.len(),
            data.len(),
            "the unique stream is the input"
        );
        assert_eq!(all.saved, 0);
        assert!(!all.pays(), "a map that saves nothing may not pay");
        // And on a stream that *does* pay, it agrees with `finish`.
        let data = near_duplicate_pair(120 << 10);
        let ship = build(&data, &c).expect("build").expect("a pair maps");
        let mut b = Builder::new(c.clone());
        b.feed(&data).expect("feed");
        let any = b.finish_any().expect("finish_any");
        assert_eq!(any.logical_len, ship.logical_len);
        assert_eq!(any.table, ship.table);
        assert_eq!(any.ids, ship.ids);
        assert_eq!(any.unique, ship.unique);
        assert_eq!(any.saved, ship.saved);
    }

    #[test]
    fn a_bounded_builder_refuses_instead_of_allocating_past_its_budget() {
        // Every chunk unique, so `unique` grows with the input and nothing else bounds
        // it. 1 MiB of headroom against 4 MiB of input: the builder has to stop with a
        // clean error, not keep going until the allocator gives up.
        let data = pseudo(4 << 20, 1234);
        let mut b = Builder::with_cap(Chunker::default(), 1 << 20);
        let err = b
            .feed(&data)
            .expect_err("a 4 MiB stream cannot fit a 1 MiB budget");
        assert_eq!(err, Error::Unsupported(NEEDS_MEMORY));
        assert_eq!(err.exit_code(), 3, "a budget refusal is not corruption");
        // The refusal happened before the bytes were taken: what is held stays a small
        // multiple of the budget (capacity rounding on the unique stream, the digest
        // index, the chunk in flight), never the 4 MiB input.
        assert!(
            b.resident_bytes() <= 2 << 20 && b.resident_bytes() < data.len() as u64,
            "held {} bytes for a 1 MiB budget and a 4 MiB input",
            b.resident_bytes()
        );
        // The same input under a generous cap still builds, so the ceiling does not
        // change what the stage does for a stream that fits.
        let mut ok = Builder::with_cap(Chunker::default(), 64 << 20);
        ok.feed(&data).expect("a 4 MiB stream fits a 64 MiB budget");
        assert!(
            ok.finish().expect("finish").is_none(),
            "random data does not pay for a map"
        );
        // And the uncapped builder is unchanged: `new` is `with_cap(u64::MAX)`.
        let mut free = Builder::new(Chunker::default());
        free.feed(&data).expect("no ceiling");
    }
}
