//! LZ77 match finder: 4-byte hash chains plus a 2-byte "short match" table.
//!
//! Hash chains in the style of LZMA's `HC4` (Igor Pavlov, LZMA SDK) and of
//! LZ4/zstd's fast hash-chain matchers. Deliberate simplifications, both
//! measured in `the measurement log`:
//!  * no binary-tree (`BT4`) variant yet: at the chain depths this codec uses
//!    (64-512) the match set is within a few tenths of a percent of BT4 and
//!    the finder is much simpler to keep deterministic;
//!  * candidates are returned as a Pareto frontier (strictly increasing length
//!    with strictly increasing distance), which is all the parser can use. The
//!    direction is not cosmetic: the walk goes from the newest node to older ones,
//!    so a longer match is always a farther one, and `frontier_is_monotone` asserts
//!    exactly that. This line and `find`'s both said "decreasing distance", which no
//!    reader of the test could have believed.

pub const NO_POS: u32 = u32::MAX;

pub struct MatchFinder {
    head: Vec<u32>,
    /// Most recent position for each 2-byte prefix; short matches only.
    short: Vec<u32>,
    prev: Vec<u32>,
    /// Long-hash chain (8 bytes). A 4-byte hash is dominated by short-range
    /// collisions in text, so deep chains never reach the long-range matches
    /// that pay at large window sizes; the 8-byte chain finds them in a few
    /// probes. This is the idea behind zstd's dual hash tables and LZMA's
    /// hash2/hash3/hash4 set.
    head_long: Vec<u32>,
    prev_long: Vec<u32>,
    hash_bits: u32,
    long_bits: u32,
    short_bits: u32,
    depth: u32,
    long_depth: u32,
    /// Longest distance the 4-byte chain is walked; `usize::MAX` = unbounded.
    ///
    /// The 4-byte chain is the *near*-match finder. A 4-byte prefix is shared by
    /// thousands of unrelated positions in a 64 MiB window, so the far half of its
    /// chain is mostly collisions that the cheap reject above then discards - while
    /// every one of them costs a pointer chase. The 8-byte chain is what reaches the
    /// far matches, and it runs first. Bounding the 4-byte walk therefore removes
    /// work the parser barely uses; `codec::lz_balanced` measures it.
    h4_dist: usize,
    nice_len: usize,
    max_dist: usize,
    inserted: usize,
    /// Buckets for the position after the last one searched, so the three head
    /// loads of the next search are issued during this one (see `prefetch`).
    ///
    /// A cache and nothing else: the value is a pure function of the position, never
    /// of the tables, so a stale entry can only cost a recomputation - `buckets()` is
    /// called whenever the position does not match.
    ahead: Option<(usize, (Option<usize>, Option<usize>, Option<usize>))>,
    /// Window offset of the first indexable byte. Chains are indexed by
    /// `pos - origin`, so a block that follows a dictionary does not allocate or
    /// clear arrays sized by the dictionary: `origin` is the dictionary length in
    /// dictionary blocks and `0` otherwise. Distances stay in window
    /// coordinates, so they are unaffected.
    origin: usize,
    /// Chain nodes visited by `find`, for `a measurement probe`. Compiled in
    /// only with the `probe-stats` feature: a release build pays nothing.
    #[cfg(feature = "probe-stats")]
    probes: std::cell::Cell<u64>,
    /// Positions where the 2-byte table produced a candidate at least two bytes
    /// long, behind the same feature gate.
    ///
    /// This is the number the short table's *sizing* has to be read against: the
    /// table is one slot per bucket and its width is a fixed 16 bits whatever the
    /// block size, so on an 8 MiB block a bucket is shared by ~128 positions and only
    /// the newest survives. A hit rate near 1 says the newest entry is a real
    /// repeat nearly every time; a low rate says the interesting entry was evicted.
    #[cfg(feature = "probe-stats")]
    short_hits: std::cell::Cell<u64>,
}

impl MatchFinder {
    pub fn new(len: usize, window: usize, depth: u32, nice_len: usize) -> Self {
        Self::with_origin(len, window, depth, nice_len, 0)
    }

    /// Like [`MatchFinder::new`], but positions before `origin` are never
    /// inserted or searched: used when a dictionary supplies those matches
    /// through a [`DictIndex`], so the per-block arrays only cover the block.
    pub fn with_origin(
        len: usize,
        window: usize,
        depth: u32,
        nice_len: usize,
        origin: usize,
    ) -> Self {
        // Arrays cover the indexable part only: the block, when a dictionary is
        // indexed separately. Sizing the hash tables from `span` (not from the
        // window) is what keeps a dictionary block from clearing tens of megabytes
        // of tables per block.
        let span = len.saturating_sub(origin).max(1);
        let mut hash_bits = 16u32;
        while (1usize << hash_bits) < span.saturating_mul(2) && hash_bits < 22 {
            hash_bits += 1;
        }
        let short_bits = 16;
        // One bit more than the 4-byte table, capped at 21 (2 Mi slots = 8 MiB):
        // the 8-byte chain only serves long matches, where a bucket shared by a few
        // positions costs one extra probe rather than a worse match.
        let long_bits = (hash_bits + 1).min(21);
        Self {
            head: vec![NO_POS; 1 << hash_bits],
            short: vec![NO_POS; 1 << short_bits],
            prev: vec![NO_POS; span],
            head_long: vec![NO_POS; 1 << long_bits],
            prev_long: vec![NO_POS; span],
            hash_bits,
            long_bits,
            short_bits,
            depth,
            long_depth: (depth / 4).clamp(8, 64),
            h4_dist: usize::MAX,
            nice_len,
            max_dist: window,
            inserted: origin,
            ahead: None,
            origin,
            #[cfg(feature = "probe-stats")]
            probes: std::cell::Cell::new(0),
            #[cfg(feature = "probe-stats")]
            short_hits: std::cell::Cell::new(0),
        }
    }

    /// Chain nodes visited so far (see the `probe-stats` feature).
    #[cfg(feature = "probe-stats")]
    pub fn probe_count(&self) -> u64 {
        self.probes.get()
    }

    /// Positions where the 2-byte table produced a candidate (same feature gate).
    #[cfg(feature = "probe-stats")]
    pub fn short_hit_count(&self) -> u64 {
        self.short_hits.get()
    }

    /// The next node of the 4-byte chain, or `NO_POS` at the end of it.
    ///
    /// `get` rather than `[]`: a chain link is the one index in this file that comes
    /// from a previous *load*, and `link` only ever stores positions at or above
    /// `origin`, so the fallback here is a guard on an invariant rather than a
    /// behaviour - but this codec's contract is no panic, and an underflowing
    /// subtraction is exactly how that would be lost.
    #[inline]
    fn prev_of(&self, cand: u32) -> u32 {
        let i = cand as usize;
        if i < self.origin {
            return NO_POS;
        }
        self.prev.get(i - self.origin).copied().unwrap_or(NO_POS)
    }

    /// The next node of the 8-byte chain (see `prev_of`).
    #[inline]
    fn prev_long_of(&self, cand: u32) -> u32 {
        let i = cand as usize;
        if i < self.origin {
            return NO_POS;
        }
        self.prev_long.get(i - self.origin).copied().unwrap_or(NO_POS)
    }

    /// Issue the three table reads the *next* search will make.
    ///
    /// Why: at the shipped depths a chain walk is 2-8 nodes, so a search costs about
    /// ten dependent cache misses and very little arithmetic - the head loads come
    /// before anything else can start and each waits out a full miss. Reading them a
    /// position early puts those misses under this position's work instead.
    ///
    /// `black_box` is load-bearing: the result is deliberately unobserved, and the
    /// optimiser would otherwise delete the read. It is also the only prefetch
    /// available in this crate - `_mm_prefetch` needs `unsafe`, which `src/lib.rs`
    /// forbids.
    #[inline]
    fn prefetch(&self, buckets: (Option<usize>, Option<usize>, Option<usize>)) {
        let (h2, h8, h4) = buckets;
        if let Some(h) = h2 {
            std::hint::black_box(self.short[h]);
        }
        if let Some(h) = h8 {
            std::hint::black_box(self.head_long[h]);
        }
        if let Some(h) = h4 {
            std::hint::black_box(self.head[h]);
        }
    }

    #[inline]
    pub(crate) fn hash4(data: &[u8], pos: usize) -> u32 {
        let v = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        // Multiply-shift hashing; deterministic and endian-explicit.
        (v.wrapping_mul(0x9E37_79B1) >> 8) & 0x3FF_FFFF
    }

    #[inline]
    pub(crate) fn hash8(data: &[u8], pos: usize) -> u32 {
        let a = u64::from_le_bytes([
            data[pos],
            data[pos + 1],
            data[pos + 2],
            data[pos + 3],
            data[pos + 4],
            data[pos + 5],
            data[pos + 6],
            data[pos + 7],
        ]);
        // Fibonacci-style multiplicative hash; high bits carry the entropy.
        ((a.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 24) & 0x3FFF_FFFF) as u32
    }

    #[inline]
    pub(crate) fn hash2(data: &[u8], pos: usize) -> u32 {
        let v = u16::from_le_bytes([data[pos], data[pos + 1]]) as u32;
        (v.wrapping_mul(0x9E37) >> 8) & 0xFFFF
    }

    /// Insert `pos` into the chain structures. Positions must be inserted in
    /// increasing order, and never before the last search that should see it.
    pub fn insert(&mut self, data: &[u8], pos: usize) {
        if pos < self.inserted {
            // Insertion is monotone; re-inserting would create a self-cycle in
            // the chain and hang the search.
            return;
        }
        // Chain arrays are indexed by `pos - origin`; heads store window
        // positions so distances need no adjustment.
        let i = pos - self.origin;
        if pos + 4 <= data.len() {
            let h = (Self::hash4(data, pos) & ((1 << self.hash_bits) - 1)) as usize;
            self.prev[i] = self.head[h];
            self.head[h] = pos as u32;
        }
        if pos + 8 <= data.len() {
            let h = (Self::hash8(data, pos) & ((1 << self.long_bits) - 1)) as usize;
            self.prev_long[i] = self.head_long[h];
            self.head_long[h] = pos as u32;
        }
        if pos + 2 <= data.len() {
            let h = (Self::hash2(data, pos) & ((1 << self.short_bits) - 1)) as usize;
            self.short[h] = pos as u32;
        }
        self.inserted = self.inserted.max(pos + 1);
    }

    pub fn inserted(&self) -> usize {
        self.inserted
    }

    /// Override the sparse-chain depth (see `LzParams::long_depth`).
    pub fn set_long_depth(&mut self, long_depth: u32) {
        self.long_depth = long_depth.clamp(1, 1024);
    }

    /// Longest distance the 4-byte chain is walked (see [`Self::h4_dist`]).
    pub fn set_h4_dist(&mut self, h4_dist: usize) {
        self.h4_dist = h4_dist;
    }

    /// Is the candidate at `c` plausibly longer than `best_len` (1-based `best_len >= 1`)?
    ///
    /// The walk may only skip a node whose match cannot beat `best_len`. To beat it
    /// the candidate must agree with `pos` on every byte `0..=best_len`, so the two
    /// bytes *ending* at `best_len` are a necessary condition - and rejecting on a
    /// disagreement there is sound. The classic one-byte test at `best_len` (LZMA's
    /// `HC4`) proves the same thing only when that single byte happens to differ, and
    /// on text the same byte recurs constantly, so it lets a full length compare
    /// through on most nodes. The second byte is one more load from the cache line
    /// the first one already touched, and the compare is one `u16` per side.
    ///
    /// Widening the window *forward* instead (`best_len + 1`) is unsound and was
    /// measured as such: the byte after `best_len` may differ while the match is
    /// still longer, and rejecting on it cost 0.56 % of the archive on a 4 MiB
    /// enwik8 block. Backwards is the direction that is a necessary condition.
    ///
    /// `best_len == 1` tests bytes 0 and 1, which for a two-byte minimum match is not
    /// merely necessary but exact, so the same expression covers it (`at = 0`).
    #[inline]
    fn beats(data: &[u8], c: usize, pos: usize, best_len: usize, limit: usize) -> bool {
        // The clamp is load-bearing: the 2-byte table's candidate can be `limit` long
        // (a match that runs to the end of the block), and `best_len == limit` would
        // otherwise index one past the slice. With `best_len >= limit` no node can
        // beat it, so any answer here is sound.
        let bl = best_len.min(limit - 1);
        let at = bl - 1;
        u16::from_le_bytes([data[c + at], data[c + at + 1]])
            == u16::from_le_bytes([data[pos + at], data[pos + at + 1]])
    }

    #[inline]
    pub(crate) fn match_len(data: &[u8], a: usize, b: usize, limit: usize) -> usize {
        // `a < b`; both start at their own offsets, compare forward. The chain walk
        // visits ~45 nodes per position on repetitive input and every one that clears
        // the length check compares a whole match (46 bytes on average), so this is one
        // of the parser's larger costs. [`common_prefix_from`] answers it four `u64`
        // words a round; the answer is identical, so the token stream cannot move.
        // Bounds hold because `a < b` and the slice is capped at `data.len() - b`.
        let max = limit.min(data.len() - b);
        crate::lz::common_prefix_from(&data[a..], &data[b..], 0, max)
    }
    /// Hash buckets for `pos` in all three tables, or `None` where the position is
    /// too close to the end to be indexed.
    #[inline]
    fn buckets(&self, data: &[u8], pos: usize) -> (Option<usize>, Option<usize>, Option<usize>) {
        let h4 = if pos + 4 <= data.len() {
            Some((Self::hash4(data, pos) & ((1 << self.hash_bits) - 1)) as usize)
        } else {
            None
        };
        let h8 = if pos + 8 <= data.len() {
            Some((Self::hash8(data, pos) & ((1 << self.long_bits) - 1)) as usize)
        } else {
            None
        };
        let h2 = if pos + 2 <= data.len() {
            Some((Self::hash2(data, pos) & ((1 << self.short_bits) - 1)) as usize)
        } else {
            None
        };
        (h2, h8, h4)
    }

    /// Link `pos` into the chains through buckets already computed by
    /// [`MatchFinder::buckets`].
    #[inline]
    fn link(
        &mut self,
        pos: usize,
        buckets: (Option<usize>, Option<usize>, Option<usize>),
    ) {
        let (h2, h8, h4) = buckets;
        let i = pos - self.origin;
        if let Some(h) = h4 {
            self.prev[i] = self.head[h];
            self.head[h] = pos as u32;
        }
        if let Some(h) = h8 {
            self.prev_long[i] = self.head_long[h];
            self.head_long[h] = pos as u32;
        }
        if let Some(h) = h2 {
            self.short[h] = pos as u32;
        }
    }

    /// Collect the Pareto frontier of matches at `pos` into `out`
    /// (strictly increasing length *and* distance; length in `2..=max_len` - and
    /// never above 273 or `nice_len`, whichever comes first - distance `>= 1`).
    ///
    /// Both bounds are enforced by the walk, not by the caller: `max_len` is capped
    /// at `data.len() - pos` and 273 inside, and anything below 2 returns no
    /// candidates rather than indexing with `limit - 1`.
    pub fn find(&self, data: &[u8], pos: usize, max_len: usize, out: &mut Vec<(u32, u32)>) {
        self.find_hashed(data, pos, max_len, out, self.buckets(data, pos));
    }

    /// Search for matches at `pos` and then insert it, hashing once.
    ///
    /// `find` followed by `insert` hashes the same position twice: six hash
    /// computations and six random table accesses for every byte the parser visits,
    /// which is the finder's fixed cost on input whose chains are short. Reading the
    /// heads once, searching from them, and then writing those same heads back is
    /// one pass. The frontier cannot change: the chain `find` walks is the chain
    /// before `pos` was linked, which is exactly what this sees, and `pos` is linked
    /// afterwards exactly as `insert` would have.
    pub fn find_and_insert(
        &mut self,
        data: &[u8],
        pos: usize,
        max_len: usize,
        out: &mut Vec<(u32, u32)>,
    ) {
        if pos < self.inserted {
            out.clear();
            return;
        }
        let buckets = match self.ahead.take() {
            Some((ahead, b)) if ahead == pos => b,
            _ => self.buckets(data, pos),
        };
        self.find_hashed(data, pos, max_len, out, buckets);
        self.link(pos, buckets);
        self.inserted = self.inserted.max(pos + 1);
        // Hoist the next position's hashes and warm its three heads. The parser calls
        // this once per position in increasing order, so `pos + 1` is the next search
        // whenever nothing was skipped; after a skip the cache simply misses.
        if pos + 1 < data.len() {
            let next = self.buckets(data, pos + 1);
            self.prefetch(next);
            self.ahead = Some((pos + 1, next));
        }
    }

    /// The search itself, over bucket indices the caller already computed.
    fn find_hashed(
        &self,
        data: &[u8],
        pos: usize,
        max_len: usize,
        out: &mut Vec<(u32, u32)>,
        buckets: (Option<usize>, Option<usize>, Option<usize>),
    ) {
        let (h2, h8, h4) = buckets;
        out.clear();
        if pos + 2 > data.len() {
            return;
        }
        let limit = max_len.min(data.len() - pos).min(273);
        // Nothing shorter than `MIN_MATCH` is a match, and `limit - 1` below is the
        // index of the last byte a candidate may reach: at `limit == 0` that
        // subtraction wrapped and the cheap-reject read `data[c + 1]` for a caller
        // that asked for zero length. `max_len` is a public argument (and
        // `finder_stats` passes `nice_len`), so it is checked, as `BtFinder::find`
        // already checked it.
        if limit < 2 {
            return;
        }

        // Short match first: newest position sharing the 2-byte prefix.
        let mut best_len = 1usize;
        #[cfg(feature = "probe-stats")]
        let mut hit = false;
        if let Some(h) = h2 {
            let cand = self.short[h];
            if cand != NO_POS && (cand as usize) < pos {
                let d = pos - cand as usize;
                if d <= self.max_dist
                    && data[cand as usize] == data[pos]
                    && data[cand as usize + 1] == data[pos + 1]
                {
                    let len = Self::match_len(data, cand as usize, pos, limit);
                    if len >= 2 {
                        out.push((len as u32, d as u32));
                        best_len = len;
                        #[cfg(feature = "probe-stats")]
                        {
                            hit = true;
                        }
                    }
                }
            }
        }

        #[cfg(feature = "probe-stats")]
        if hit {
            self.short_hits.set(self.short_hits.get() + 1);
        }
        if pos + 4 > data.len() {
            return;
        }
        // Long-hash chain first: it reaches the distant long matches that a
        // 4-byte chain buries under thousands of nearer short ones.
        if let Some(h) = h8 {
            let mut cand = self.head_long[h];
            let mut remaining = self.long_depth;
            // The link for node k+1 is read before node k is compared, so its miss is
            // in flight under the comparison instead of after it. `prev_long` is
            // read-only here, so this observes exactly what the old order did.
            let mut link = if cand != NO_POS {
                self.prev_long_of(cand)
            } else {
                NO_POS
            };
            while cand != NO_POS && remaining > 0 {
                crate::stats::bump(crate::stats::Counter::FinderSteps, 1);
                #[cfg(feature = "probe-stats")]
                {
                    self.probes.set(self.probes.get() + 1);
                }
                let c = cand as usize;
                if c >= pos {
                    break;
                }
                let d = pos - c;
                if d > self.max_dist {
                    break;
                }
                if Self::beats(data, c, pos, best_len, limit) {
                    let len = Self::match_len(data, c, pos, limit);
                    crate::stats::bump(crate::stats::Counter::FinderCmpBytes, len as u64);
                    if len > best_len {
                        out.push((len as u32, d as u32));
                        best_len = len;
                        if best_len >= limit || best_len >= self.nice_len {
                            return;
                        }
                    }
                }
                cand = link;
                link = if cand != NO_POS {
                    self.prev_long_of(cand)
                } else {
                    NO_POS
                };
                remaining -= 1;
            }
        }
        let h4 = match h4 {
            Some(h) => h,
            None => return,
        };
        let mut cand = self.head[h4];
        let mut remaining = self.depth;
        let mut link = if cand != NO_POS {
            self.prev_of(cand)
        } else {
            NO_POS
        };
        while cand != NO_POS && remaining > 0 {
            crate::stats::bump(crate::stats::Counter::FinderSteps, 1);
            #[cfg(feature = "probe-stats")]
            {
                self.probes.set(self.probes.get() + 1);
            }
            let c = cand as usize;
            if c >= pos {
                break;
            }
            let d = pos - c;
            if d > self.max_dist {
                break;
            }
            if d > self.h4_dist {
                break;
            }
            // Cheap reject: hash collision or too short to beat the frontier.
            if Self::beats(data, c, pos, best_len, limit) {
                let len = Self::match_len(data, c, pos, limit);
                crate::stats::bump(crate::stats::Counter::FinderCmpBytes, len as u64);
                if len > best_len {
                    // Chain candidates get older as we walk, so both length
                    // and distance grow: every entry is Pareto-relevant.
                    out.push((len as u32, d as u32));
                    best_len = len;
                    if best_len >= limit || best_len >= self.nice_len {
                        break;
                    }
                }
            }
            cand = link;
            link = if cand != NO_POS {
                self.prev_of(cand)
            } else {
                NO_POS
            };
            remaining -= 1;
        }
    }

    /// Length of a match at a fixed distance (used for repeat-offset checks).
    ///
    /// `pos` is the position being coded and must lie inside `data`: `len_at_dist`
    /// is a public entry point, and the subtraction below used to wrap when it did
    /// not - a `pos` past the end of the block then panicked the whole process on a
    /// slice index (`range start index 17 out of range for slice of length 16`),
    /// which is exactly what this codec's no-panic contract forbids. A position
    /// outside the block has no match at any distance, so the answer is 0.
    pub fn len_at_dist(data: &[u8], pos: usize, dist: usize, max_len: usize) -> usize {
        if dist == 0 || dist > pos || pos > data.len() {
            return 0;
        }
        let limit = max_len.min(data.len() - pos).min(273);
        Self::match_len(data, pos - dist, pos, limit)
    }
}

/// A match index over a *dictionary* (Milestone D), built once and reused for
/// every block that shares it.
///
/// Why this exists: dictionary blocks used to warm a fresh [`MatchFinder`] with
/// every dictionary position, so each block paid O(dictionary) before coding a
/// byte (measured 0.11 MiB/s on 4 KiB blocks with a 256 KiB dictionary, and the
/// cost was linear in the dictionary size). The dictionary is the same bytes for
/// every block, so its chains are built once here and only *queried* per block;
/// block-local chains stay in the per-block [`MatchFinder`].
///
/// Positions are absolute offsets in the window `dictionary ++ block`: the
/// dictionary always occupies `0..len`, which is why the same window slice can be
/// passed to both search paths.
#[derive(Debug)]
pub struct DictIndex {
    head: Vec<u32>,
    prev: Vec<u32>,
    head_long: Vec<u32>,
    prev_long: Vec<u32>,
    head_short: Vec<u32>,
    hash_bits: u32,
    long_bits: u32,
    depth: u32,
    long_depth: u32,
    nice_len: usize,
    len: usize,
    /// FNV-1a of the dictionary bytes. Callers key their scratch windows on this
    /// so a reused allocation cannot serve a window built from another
    /// dictionary (see `DICT_WINDOW` in `mod.rs`).
    fingerprint: u64,
}

impl DictIndex {
    /// Build the index over `dict`. `depth` and `nice_len` should match the
    /// `LzParams` of the lane that will query it, so dictionary matches are
    /// searched as deeply as block-local ones.
    pub fn build(dict: &[u8], depth: u32, nice_len: usize) -> Self {
        let len = dict.len();
        let mut fingerprint = 0xcbf2_9ce4_8422_2325u64;
        for &b in dict {
            fingerprint ^= b as u64;
            fingerprint = fingerprint.wrapping_mul(0x100_0000_01b3);
        }
        let mut hash_bits = 16u32;
        while (1usize << hash_bits) < len.saturating_mul(2) && hash_bits < 22 {
            hash_bits += 1;
        }
        // One bit more than the 4-byte table, capped at 21 (2 Mi slots = 8 MiB):
        // the 8-byte chain only serves long matches, where a bucket shared by a few
        // positions costs one extra probe rather than a worse match.
        let long_bits = (hash_bits + 1).min(21);
        let mut this = Self {
            head: vec![NO_POS; 1 << hash_bits],
            prev: vec![NO_POS; len.max(1)],
            head_long: vec![NO_POS; 1 << long_bits],
            prev_long: vec![NO_POS; len.max(1)],
            head_short: vec![NO_POS; 1 << 16],
            hash_bits,
            long_bits,
            depth,
            long_depth: (depth / 4).clamp(8, 64),
            nice_len,
            len,
            fingerprint,
        };
        for pos in 0..len {
            if pos + 4 <= len {
                let h = (MatchFinder::hash4(dict, pos) & ((1 << this.hash_bits) - 1)) as usize;
                this.prev[pos] = this.head[h];
                this.head[h] = pos as u32;
            }
            if pos + 8 <= len {
                let h = (MatchFinder::hash8(dict, pos) & ((1 << this.long_bits) - 1)) as usize;
                this.prev_long[pos] = this.head_long[h];
                this.head_long[h] = pos as u32;
            }
            if pos + 2 <= len {
                let h = (MatchFinder::hash2(dict, pos) & 0xFFFF) as usize;
                this.head_short[h] = pos as u32;
            }
        }
        this
    }

    /// Dictionary length in bytes: the window offset of the first block byte.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Fingerprint of the dictionary bytes this index was built from.
    pub fn fingerprint(&self) -> u64 {
        self.fingerprint
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Append dictionary candidates at `pos` to `out`, in the same
    /// `(length, distance)` form `MatchFinder::find` produces. `data` is the
    /// window `dictionary ++ block` and `max_dist` the lane's window.
    ///
    /// Appends rather than clears, because the parser merges these with the
    /// block-local candidates and does not care about order; the greedy path sorts
    /// once when it needs the frontier order back.
    pub fn find(
        &self,
        data: &[u8],
        pos: usize,
        max_len: usize,
        max_dist: usize,
        out: &mut Vec<(u32, u32)>,
    ) {
        if self.len == 0 || pos + 2 > data.len() || pos < self.len {
            return;
        }
        let limit = max_len.min(data.len() - pos).min(273);
        // See `MatchFinder::find_hashed`: `limit < 2` cannot describe a match, and
        // the `limit - 1` below is the last byte a candidate may reach.
        if limit < 2 {
            return;
        }
        let mut best_len = out.iter().map(|&(l, _)| l as usize).max().unwrap_or(1);

        // Short match: newest dictionary position with the same 2-byte prefix.
        {
            let h = (MatchFinder::hash2(data, pos) & 0xFFFF) as usize;
            let cand = self.head_short[h];
            if cand != NO_POS {
                let c = cand as usize;
                let d = pos - c;
                if c < self.len && d <= max_dist {
                    let len = MatchFinder::match_len(data, c, pos, limit);
                    if len >= 2 {
                        out.push((len as u32, d as u32));
                        best_len = best_len.max(len);
                    }
                }
            }
        }
        if pos + 4 > data.len() {
            return;
        }
        // Long chain first, mirroring `MatchFinder::find`: it reaches the distant
        // matches a 4-byte chain buries under nearer short ones.
        if pos + 8 <= data.len() {
            let mut cand = self.head_long
                [(MatchFinder::hash8(data, pos) & ((1 << self.long_bits) - 1)) as usize];
            let mut remaining = self.long_depth;
            while cand != NO_POS && remaining > 0 {
                let c = cand as usize;
                let d = pos - c;
                if c >= self.len || d > max_dist {
                    break;
                }
                if data[c + best_len.min(limit - 1)] == data[pos + best_len.min(limit - 1)] {
                    let len = MatchFinder::match_len(data, c, pos, limit);
                    if len > best_len {
                        out.push((len as u32, d as u32));
                        best_len = len;
                        if best_len >= limit || best_len >= self.nice_len {
                            return;
                        }
                    }
                }
                cand = self.prev_long[c];
                remaining -= 1;
            }
        }
        let mut cand =
            self.head[(MatchFinder::hash4(data, pos) & ((1 << self.hash_bits) - 1)) as usize];
        let mut remaining = self.depth;
        while cand != NO_POS && remaining > 0 {
            let c = cand as usize;
            let d = pos - c;
            if c >= self.len || d > max_dist {
                break;
            }
            if data[c + best_len.min(limit - 1)] == data[pos + best_len.min(limit - 1)] {
                let len = MatchFinder::match_len(data, c, pos, limit);
                if len > best_len {
                    out.push((len as u32, d as u32));
                    best_len = len;
                    if best_len >= limit || best_len >= self.nice_len {
                        break;
                    }
                }
            }
            cand = self.prev[c];
            remaining -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_repeat_and_reports_distance() {
        let data = b"abcdefgh_abcdefgh_abcdefgh";
        let mut mf = MatchFinder::new(data.len(), 1 << 20, 64, 64);
        let mut out = Vec::new();
        let mut at9 = Vec::new();
        for pos in 0..data.len() {
            mf.find(data, pos, 273, &mut out);
            if pos == 9 {
                at9 = out.clone();
            }
            mf.insert(data, pos);
        }
        // At pos 9 the string "abcdefgh" repeats at distance 9.
        assert!(at9.iter().any(|&(l, d)| l >= 8 && d == 9), "got {at9:?}");
    }

    #[test]
    fn frontier_is_monotone() {
        let mut data = Vec::new();
        for i in 0..2000u32 {
            data.extend_from_slice(&(i % 17).to_le_bytes());
        }
        let data = &data[..];
        let mut mf = MatchFinder::new(data.len(), 1 << 16, 128, 273);
        let mut out = Vec::new();
        for pos in 0..data.len() {
            mf.find(data, pos, 273, &mut out);
            let mut last_len = 0;
            let mut last_dist = 0u32;
            for &(l, d) in out.iter() {
                assert!(l > last_len as u32, "lengths not strictly increasing");
                assert!(d > last_dist, "distances not strictly increasing");
                assert!(d >= 1 && d as usize <= pos);
                last_len = l as usize;
                last_dist = d;
            }
            mf.insert(data, pos);
        }
    }

    #[test]
    fn dict_index_finds_dictionary_matches_only() {
        let dict = b"the quick brown fox jumps over the lazy dog. ".repeat(8);
        let mut data = dict.clone();
        data.extend_from_slice(b"the quick brown fox jumps over the lazy dog. and again");
        let idx = DictIndex::build(&dict, 64, 273);
        assert_eq!(idx.len(), dict.len());
        assert!(!idx.is_empty());
        let mut out = Vec::new();
        let pos = dict.len();
        idx.find(&data, pos, 273, 1 << 20, &mut out);
        assert!(
            out.iter().any(|&(l, d)| l >= 24 && d == 45),
            "expected the 45-byte phrase at distance 45, got {out:?}"
        );
        for &(_, d) in out.iter() {
            assert!(d as usize <= pos, "distance past the block start");
        }
        // Positions inside the dictionary are not block positions: no candidates.
        let mut inside = Vec::new();
        idx.find(&data, 10, 273, 1 << 20, &mut inside);
        assert!(inside.is_empty());
    }

    #[test]
    fn dict_index_respects_the_window() {
        let dict = b"abcdefghij".repeat(100);
        let mut data = dict.clone();
        data.extend_from_slice(b"abcdefghij");
        let idx = DictIndex::build(&dict, 64, 273);
        let mut out = Vec::new();
        idx.find(&data, dict.len(), 273, 5, &mut out);
        assert!(
            out.iter().all(|&(_, d)| d as usize <= 5),
            "window not respected: {out:?}"
        );
    }

    #[test]
    fn respects_window() {
        let data = vec![b'a'; 5000];
        let mut mf = MatchFinder::new(data.len(), 16, 64, 273);
        let mut out = Vec::new();
        for pos in 0..data.len() {
            mf.find(&data, pos, 273, &mut out);
            for &(_, d) in out.iter() {
                assert!(d as usize <= 16);
            }
            mf.insert(&data, pos);
        }
    }

    /// The two-byte cheap reject can only skip a node that cannot beat `best_len`.
    ///
    /// That is the whole claim behind the change, so it is checked directly rather
    /// than trusted: over deterministic pseudo-random data and every (position,
    /// candidate, best_len) triple, a `false` from `beats` must be followed by a true
    /// match length of at most `best_len`. If that ever failed, `find` would drop a
    /// candidate and the archive would move - which is exactly what the forward-wide
    /// version of this test did (0.56 % of bytes on a 4 MiB enwik8 block).
    #[test]
    fn the_cheap_reject_never_hides_a_longer_match() {
        // A small xorshift, so the corpus is fixed but not a run of one byte.
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut byte = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 33) as u8
        };
        // Shared prefixes on purpose: a reject that is wrong only on repeats is a
        // reject that is wrong on text, which is where this codec is used.
        let mut data: Vec<u8> = Vec::new();
        while data.len() < 192 {
            if data.len() > 32 && byte() % 3 == 0 {
                let from = (byte() as usize) % (data.len() - 8);
                let n = 4 + (byte() as usize) % 24;
                let chunk: Vec<u8> = data[from..(from + n).min(data.len() - 8)].to_vec();
                data.extend_from_slice(&chunk);
            } else {
                data.push(byte());
            }
        }
        let n = data.len();
        let mut checked = 0u32;
        for pos in 1..n {
            for c in 0..pos {
                let max = (n - pos).min(64);
                for best_len in 1..max {
                    let limit = max.max(2);
                    if best_len >= limit {
                        continue;
                    }
                    if !MatchFinder::beats(&data, c, pos, best_len, limit) {
                        let len = MatchFinder::match_len(&data, c, pos, limit);
                        assert!(
                            len <= best_len,
                            "reject hid a longer match at pos {pos}, cand {c},                              best_len {best_len}: len {len}"
                        );
                        checked += 1;
                    }
                }
            }
        }
        assert!(checked > 1000, "the sweep rejected too few to prove anything");
    }

    /// `beats` is asked with `best_len == limit` (a two-byte candidate that runs to
    /// the end of the block) and must not read past the slice.
    #[test]
    fn the_cheap_reject_survives_best_len_at_the_limit() {
        let data: Vec<u8> = (0..64u8).collect();
        for limit in 2..=8usize {
            for pos in 1..data.len() {
                let limit = limit.min(data.len() - pos);
                if limit < 2 {
                    continue;
                }
                for c in 0..pos {
                    // The full-length case: best_len == limit.
                    let _ = MatchFinder::beats(&data, c, pos, limit, limit);
                    let _ = MatchFinder::beats(&data, c, pos, limit + 7, limit);
                }
            }
        }
    }

    /// The `probe-stats` counters count the chain walk, and compiling them in
    /// changes no candidate.
    ///
    /// 2 KiB of a 16-byte cycle, so every position from 16 on has a real match at
    /// distance 16 that the *2-byte* table alone can serve: the newest position with
    /// the same two-byte prefix is exactly `pos - 16`, in every phase, and the true
    /// length there is long. That makes both the frontier and the short-hit count
    /// exactly predictable, which is what a counter needs before it can be trusted to
    /// size a table: a hit is "the newest bucket entry was a real repeat", not "the
    /// bucket was occupied".
    #[test]
    fn probe_counters_count_the_walk_and_change_no_candidate() {
        let data: Vec<u8> = (0..2048).map(|i| (i % 16) as u8).collect();
        let mut mf = MatchFinder::new(data.len(), 1 << 20, 64, 273);
        let mut out = Vec::new();
        let mut with_candidate = 0usize;
        let mut at_32 = None;
        for pos in 0..data.len() {
            mf.find_and_insert(&data, pos, 273, &mut out);
            if !out.is_empty() {
                with_candidate += 1;
            }
            if pos == 32 {
                at_32 = Some(out.clone());
            }
            // The frontier is strictly increasing in length and distance, and every
            // entry is a match that really is there.
            let mut last = (0u32, 0u32);
            for &(l, d) in out.iter() {
                assert!(l > last.0 && d > last.1, "frontier not monotone at {pos}: {out:?}");
                assert!(d as usize <= pos, "distance past the start at {pos}");
                let n = MatchFinder::match_len(&data, pos - d as usize, pos, 273);
                assert_eq!(n, l as usize, "candidate does not hold at {pos}: {l} at {d}");
                last = (l, d);
            }
        }
        // Positions 0..16 have no history; 2047 cannot be indexed by the 2-byte
        // table (it needs two bytes and 2047 is the last one); everything between has
        // the distance-16 match, including 2046 where the length is clamped to 2.
        assert_eq!(with_candidate, 2048 - 16 - 1);
        let at_32 = at_32.expect("pos 32 has a candidate");
        assert!(
            at_32.iter().any(|&(l, d)| d == 16 && l >= 16),
            "expected the 16-byte cycle at distance 16, got {at_32:?}"
        );

        #[cfg(feature = "probe-stats")]
        {
            assert!(mf.probe_count() > 0, "the chain walk visited no nodes");
            assert_eq!(
                mf.short_hit_count(),
                with_candidate as u64,
                "every position with a candidate here is served by the 2-byte table"
            );
        }
    }

    /// The pipelined walk and the `ahead` cache change no candidate.
    ///
    /// `find` + `insert` is the un-pipelined path: it hashes twice and reads every
    /// link at the bottom of its loop. `find_and_insert` is what the DP calls, and
    /// what this change gave a one-node-ahead link load and a hoisted bucket
    /// computation. The two must produce the same frontier at every position, which is
    /// the whole reason the change can be claimed byte-identical.
    ///
    /// The middle of the walk inserts a run of positions without searching them - what
    /// the parser's skip does - so the cached buckets no longer describe the next
    /// position. A cache trusted one position past its own would show up here.
    #[test]
    fn pipelined_search_is_the_same_search() {
        let mut data = Vec::new();
        while data.len() < 4096 {
            data.extend_from_slice(b"the quick brown fox jumps over the lazy dog. ");
            let n = data.len();
            data.extend_from_slice(&[b'0' + (n % 7) as u8, b' ']);
        }
        let data = &data[..];
        let mut plain = MatchFinder::new(data.len(), 1 << 16, 64, 273);
        let mut piped = MatchFinder::new(data.len(), 1 << 16, 64, 273);
        let (mut fa, mut fb) = (Vec::new(), Vec::new());
        let mut pos = 0usize;
        while pos < data.len() {
            if pos == 2000 {
                for skipped in 2001..2006 {
                    plain.insert(data, skipped);
                    piped.insert(data, skipped);
                }
                pos = 2006;
                continue;
            }
            let limit = 273.min(data.len() - pos);
            plain.find(data, pos, limit, &mut fa);
            plain.insert(data, pos);
            piped.find_and_insert(data, pos, limit, &mut fb);
            assert_eq!(fa, fb, "frontier differs at {pos}");
            pos += 1;
        }
        assert_eq!(plain.inserted(), piped.inserted());
    }
}
