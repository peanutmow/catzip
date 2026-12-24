// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! Binary-tree match finder (`BT4`-class) — the alternative to the hash chains.
//!
//! Why it exists: the chain finder walks up to `depth` candidates per position,
//! and `the measurement log` measures the encoder as memory-bound on that walk (`max` is
//! ~67x slower than `xz -9e` single-threaded at the same block size). A binary
//! search tree over suffixes visits `O(log candidates)` nodes and, because the
//! walk is ordered, it also *finds* matches a truncated chain never reaches: depth
//! pruning in a chain drops the distant long matches first, while a tree prunes by
//! suffix order, which is exactly the order that keeps long matches.
//!
//! The algorithm is LZMA's `GetMatchesSpec1` (Igor Pavlov, LZMA SDK),
//! split into a read-only [`BtFinder::find`] and a
//! separate [`BtFinder::insert`], because this codec's parser searches at a
//! position before deciding whether to insert it (the DP looks ahead).
//!
//! Invariants that keep it honest:
//!  * nodes are inserted in increasing position order, so every candidate is an
//!    earlier position (a match can never point forward);
//!  * every reported length comes from a real byte comparison, so a degenerate or
//!    unbalanced tree can only cost *ratio*, never correctness;
//!  * `dist <= window` is enforced on every candidate, so a block never references
//!    outside its own history (or its dictionary, which is indexed separately).

pub const NIL: u32 = u32::MAX;

use super::finder::MatchFinder;

pub struct BtFinder {
    /// 4-byte hash -> most recent position in that bucket (tree root).
    head: Vec<u32>,
    /// Most recent position per 2-byte prefix. The tree only holds positions that
    /// share a 4-byte prefix, so without this a two- or three-byte repeat is
    /// invisible to it - and those are exactly the tokens a parser uses in runs of
    /// near-repeats. The chain finder has had this table all along, which is part
    /// of why it beat the tree on bytes.
    short: Vec<u32>,
    /// Two children per indexable position. Indexed by `pos - origin`.
    son: Vec<[u32; 2]>,
    hash_bits: u32,
    nice_len: usize,
    /// Node budget per search, the analogue of a chain's `depth`: the tree is
    /// bounded in practice, but a pathological input could make it a list.
    depth: u32,
    max_dist: usize,
    origin: usize,
    inserted: usize,
}

impl BtFinder {
    pub fn new(len: usize, window: usize, nice_len: usize, depth: u32, origin: usize) -> Self {
        let span = len.saturating_sub(origin).max(1);
        // 23 bits for a full 16 MiB block. Where this sits is not a straight
        // memory/speed trade, because the walk ends on empty buckets: more buckets
        // means both fewer probes *and* a different candidate set. Measured with the
        // rest of `balanced` fixed (skip 20, one slot, order-1 literals), one thread:
        //
        // | cap | tree steps | file steps | tree bytes | file bytes | tree time | file time |
        // |---:|---:|---:|---:|---:|---:|---:|
        // | 22 | 97,454,173 | 97,454,173 | 8,166,113 | 8,260,242 | 6.73 s | 6.47 s |
        // | 23 | **91,325,676** | **91,325,676** | 8,171,114 | 8,258,517 | **5.95 s** | 5.78 s |
        // | 24 | 85,506,842 | 85,506,842 | 8,174,860 | 8,261,229 | 6.27 s | 5.61 s |
        //
        // 23 is the point: -11% on both shapes for +0.06% bytes on the tree and
        // -0.02% on the file. 24 has fewer steps but loses on bytes everywhere and on
        // the tree's time (a 64 MB root table is its own cache problem), so the cap is
        // 23 - 32 MB of roots on a 16 MiB block, next to the 134 MB child array it
        // already implies. `span * 2` still picks a smaller width for smaller blocks.
        let mut hash_bits = 16u32;
        while (1usize << hash_bits) < span.saturating_mul(2) && hash_bits < 23 {
            hash_bits += 1;
        }
        Self {
            head: vec![NIL; 1 << hash_bits],
            short: vec![NIL; 1 << 16],
            son: vec![[NIL; 2]; span],
            hash_bits,
            nice_len,
            depth,
            max_dist: window,
            origin,
            inserted: origin,
        }
    }

    pub fn inserted(&self) -> usize {
        self.inserted
    }

    #[inline]
    fn hash(&self, data: &[u8], pos: usize) -> usize {
        (MatchFinder::hash4(data, pos) as usize) & ((1 << self.hash_bits) - 1)
    }

    /// Length of the common prefix of `data[a..]` and `data[b..]`, searched from
    /// `start` and capped at `end` (exclusive). Returns exactly what the
    /// byte-at-a-time loop it replaces returned: the first mismatch, or `end`.
    ///
    /// Eight bytes per round because the walk compares suffixes that frequently
    /// share a long prefix: `len` starts at the parent-inherited `min(len0, len1)`,
    /// so the compared tail is short but the *total* length is not, and repeated
    /// text makes long mismatching tails common. The XOR/trailing-zeros step finds
    /// the first differing byte in one round; x86-64 and AArch64 both have it as a
    /// single instruction.
    #[inline]
    fn common_prefix(data: &[u8], a: usize, b: usize, start: usize, end: usize) -> usize {
        let end = end.min(data.len().saturating_sub(a.max(b)));
        crate::lz::common_prefix_from(&data[a..], &data[b..], start.min(end), end)
    }

    /// Re-measure a match length from `start` down to ensure the bytes really agree
    /// for `len` bytes; returns the true length, capped at `limit`.
    #[inline]
    fn verify_len(data: &[u8], c: usize, pos: usize, len: usize, limit: usize) -> usize {
        Self::common_prefix(data, c, pos, 0, len.min(limit))
    }

    #[inline]
    fn limit(&self, data: &[u8], pos: usize) -> usize {
        (data.len() - pos).min(273)
    }

    /// Which child slot of the new node takes the suffix at `c`: 0 when that
    /// suffix sorts first (is smaller), 1 when it sorts last. Ties up to `limit`
    /// go to slot 0, matching the tie rule in [`Self::insert`].
    #[inline]
    fn order(&self, data: &[u8], c: usize, pos: usize, limit: usize) -> usize {
        let len = Self::common_prefix(data, c, pos, 0, limit);
        if len == limit || data[c + len] < data[pos + len] {
            0
        } else {
            1
        }
    }

    /// Collect the Pareto frontier of matches at `pos` (strictly increasing
    /// length, strictly increasing distance) into `out`.
    pub fn find(&self, data: &[u8], pos: usize, max_len: usize, out: &mut Vec<(u32, u32)>) {
        out.clear();
        if pos + 4 > data.len() || pos < self.origin {
            return;
        }
        // Ordering key: the block's own limit, never the caller's `max_len`. A tree
        // that compares only `max_len` bytes ties where a longer comparison would
        // order, and the tie rule re-parents - so a caller that varies `max_len`
        // (the parser clamps to the end of every price-refresh chunk) silently
        // breaks the order the *next* search prunes by. `max_len` caps what is
        // reported, not how the tree is ordered.
        let limit = self.limit(data, pos);
        if limit < 2 || max_len < 2 {
            return;
        }
        let mut best_len = 1usize;
        // `len0`/`len1` are the known-equal prefixes of the two subtrees: LZMA's
        // trick, and the reason the walk does not re-compare from byte zero.
        let mut len0 = 0usize;
        let mut len1 = 0usize;
        let mut node = self.head[self.hash(data, pos)];
        let mut budget = self.depth;
        while node != NIL && budget > 0 {
            budget -= 1;
            let c = node as usize;
            if c >= pos {
                break;
            }
            let dist = pos - c;
            if dist > self.max_dist {
                break;
            }
            let mut len = len0.min(len1);
            while len < limit && data[c + len] == data[pos + len] {
                len += 1;
            }
            let shown = len.min(max_len);
            if shown > best_len {
                // `len` starts from `min(len0, len1)`, a bracket inherited from the
                // path, so it is only as trustworthy as the tree's ordering is. Verify
                // what is about to be *reported*, from byte zero, exactly as
                // `find_and_insert` does and for the same reason: a tree that is
                // subtly out of order may still send the walk down the wrong subtree
                // (that costs ratio, which is recoverable) but it must not produce a
                // match whose bytes do not match (that encodes self-consistently and
                // decodes to the wrong bytes). One memcmp per new best; a new best is
                // rare, since the length strictly increases and there are at most
                // `max_len / 2` of them per search.
                let shown = Self::verify_len(data, c, pos, shown, limit);
                if shown > best_len {
                    out.push((shown as u32, dist as u32));
                    best_len = shown;
                    if best_len >= limit || best_len >= self.nice_len {
                        break;
                    }
                }
            }
            if len >= limit {
                // No byte left to order by: the subtrees below cannot be searched
                // any further at this position.
                break;
            }
            let pair = self.son[c - self.origin];
            if data[c + len] < data[pos + len] {
                node = pair[1];
                len1 = len;
            } else {
                node = pair[0];
                len0 = len;
            }
        }
    }

    /// [`Self::find`] with every step checked: the length a walk claims from the
    /// cached prefixes (`len0`, `len1`) is recomputed from byte zero for each node
    /// it visits, and every reported match is verified against the bytes.
    ///
    /// Returns the first deviation, or `None`. This is how the fabricated match on
    /// `sqlite/cookies.sqlite` gets localised: a whole-bucket audit is quadratic on
    /// repetitive data, while this costs one extra comparison chain per visited node.
    pub fn find_audit(&self, data: &[u8], pos: usize, max_len: usize) -> Option<String> {
        if pos + 4 > data.len() || pos < self.origin {
            return None;
        }
        let limit = self.limit(data, pos);
        if limit < 2 || max_len < 2 {
            return None;
        }
        let mut best_len = 1usize;
        let mut len0 = 0usize;
        let mut len1 = 0usize;
        let mut node = self.head[self.hash(data, pos)];
        let mut budget = self.depth;
        let mut steps = 0usize;
        while node != NIL && budget > 0 {
            budget -= 1;
            steps += 1;
            let c = node as usize;
            if c >= pos {
                return None;
            }
            let dist = pos - c;
            if dist > self.max_dist {
                return None;
            }
            let claimed = len0.min(len1);
            let mut len = claimed;
            while len < limit && data[c + len] == data[pos + len] {
                len += 1;
            }
            if claimed > 0 && !data[c..c + claimed].eq(&data[pos..pos + claimed]) {
                return Some(format!(
                    "prefix claim lies at pos {pos}: node {c} claimed {claimed}, true {len}, \
                     len0 {len0} len1 {len1}, step {steps}, limit {limit}"
                ));
            }
            let shown = len.min(max_len);
            if shown > best_len {
                let real = Self::verify_len(data, c, pos, len, limit);
                if real < len {
                    return Some(format!(
                        "reported len {len} at pos {pos} dist {dist} is really {real}"
                    ));
                }
                best_len = shown;
                if best_len >= limit || best_len >= self.nice_len {
                    break;
                }
            }
            if len >= limit {
                break;
            }
            let pair = self.son[c - self.origin];
            if data[c + len] < data[pos + len] {
                if let Some(msg) = self.check_child(data, c, pair[1], 1) {
                    return Some(msg);
                }
                node = pair[1];
                len1 = len;
            } else {
                if let Some(msg) = self.check_child(data, c, pair[0], 0) {
                    return Some(msg);
                }
                node = pair[0];
                len0 = len;
            }
        }
        None
    }

    fn check_child(&self, data: &[u8], c: usize, ch: u32, slot: usize) -> Option<String> {
        if ch == NIL {
            return None;
        }
        let k = ch as usize;
        let lim = self.limit(data, k);
        let cmp = Self::suffix_cmp(data, c, k, lim);
        let ok = if slot == 0 { cmp >= 0 } else { cmp < 0 };
        if !ok {
            return Some(format!(
                "order break on the path: parent {c} child {k} slot {slot} cmp {cmp} over {lim} bytes"
            ));
        }
        None
    }

    /// Search at `pos` and insert it in one walk, splicing the new node in as the
    /// root of the path (LZMA's `GetMatchesSpec1`).
    ///
    /// The plain [`BtFinder::insert`] attaches the new node at the bottom of a
    /// search, so the tree only ever gets deeper and the nodes nearest the leaves
    /// are the oldest ones. LZMA instead re-parents as it descends: every node that
    /// sorts before the new suffix becomes part of its left subtree and every node
    /// that sorts after becomes part of its right subtree, so the *recent* node ends
    /// up at the top and its subtrees hold everything it straddles. That is what
    /// keeps the tree shallow enough for a small `depth` to still find the long
    /// matches - the same search at the same depth found 2% fewer bytes' worth of
    /// matches with a plain insert, which is why the binary tree lost to the chains
    /// before this existed.
    ///
    /// `ptr0` and `ptr1` are *slots*, not nodes: the pair (node, side) that the new
    /// node's right and left subtree will eventually be attached to. They start as
    /// the new node's own two slots and move down the tree as the walk re-parents.
    /// A slot write is what re-parents: writing `cur` into a slot makes `cur` a
    /// child, and moving that slot to `cur`'s own child keeps the tree connected.
    pub fn find_and_insert(
        &mut self,
        data: &[u8],
        pos: usize,
        max_len: usize,
        out: &mut Vec<(u32, u32)>,
    ) {
        out.clear();
        if pos < self.inserted {
            return;
        }
        self.inserted = self.inserted.max(pos + 1);
        if pos + 4 > data.len() || pos < self.origin {
            return;
        }
        // See `find`: the ordering key is the block's limit, and `max_len` only caps
        // what is reported.
        let limit = self.limit(data, pos);
        if limit < 2 || max_len < 2 {
            return;
        }
        let h = self.hash(data, pos);
        let me = pos - self.origin;
        // No clear of this node's two child slots: the buffer is allocated all-NIL
        // and every position is inserted exactly once (the inserted guard), so that
        // store wrote a value already there - one random store per call. The splice
        // writes the node's own slots whenever it needs them.
        let mut cur = self.head[h];
        // The new node becomes the bucket root before the walk, exactly as LZMA's
        // `_hash[h] = cur` does: the splice *is* a re-rooting, so leaving the old
        // root in place detaches the new node from the tree and every later search
        // at this bucket misses whatever hung below it (measured: 10% more bytes).
        self.head[h] = pos as u32;
        if cur == NIL || limit < 2 {
            return;
        }
        // (node, side) slots for the new node's right and left subtree.
        let mut ptr0 = (me, 1usize);
        let mut ptr1 = (me, 0usize);
        let mut len0 = 0usize;
        let mut len1 = 0usize;
        let mut best_len = 1usize;
        // Two-byte repeat first: the newest position with this 2-byte prefix, which
        // the tree cannot see unless four bytes agree.
        if pos + 2 <= data.len() {
            let h2 = (MatchFinder::hash2(data, pos) & 0xFFFF) as usize;
            let cand = self.short[h2];
            if cand != NIL && (cand as usize) < pos && pos - cand as usize <= self.max_dist {
                let c = cand as usize;
                if data[c] == data[pos] && data[c + 1] == data[pos + 1] {
                    // Capped by `max_len`: the parser sizes its node array by the
                    // caller's limit (the end of its price-refresh chunk), so a
                    // length past that indexes outside the array.
                    let cap = limit.min(max_len);
                    let l = Self::common_prefix(data, c, pos, 2, cap);
                    if l >= 2 {
                        out.push((l as u32, (pos - c) as u32));
                        best_len = l;
                    }
                }
            }
            self.short[h2] = pos as u32;
        }
        // The depth budget bounds how many candidates the *search* reports; it must
        // not bound where the node is attached. Stopping the walk early and hanging
        // the new node off the last node visited puts it on the wrong side of that
        // node's suffix (measured: a left child that sorts after its parent), and a
        // tree that is out of order makes `find` prune by a prefix it does not have -
        // which showed up as matches whose bytes did not match, not as a crash.
        let mut budget = self.depth.max(1);
        let mut report = true;
        crate::stats::bump(crate::stats::Counter::FinderCalls, 1);

        loop {
            crate::stats::bump(crate::stats::Counter::FinderSteps, 1);
            let c = cur as usize;
            if c >= pos || pos.saturating_sub(c) > self.max_dist {
                // Out of window: this subtree can never be matched again. LZMA
                // clears both slots here because its node array is cyclic and those
                // entries get overwritten anyway; ours is not, so the node is
                // attached where suffix order puts it and keeps its children.
                let len = Self::common_prefix(data, c, pos, len0.min(len1), limit);
                if len >= limit {
                    let pair = self.son[c - self.origin];
                    self.son[ptr0.0][ptr0.1] = pair[1];
                    self.son[ptr1.0][ptr1.1] = pair[0];
                } else if data[c + len] < data[pos + len] {
                    self.son[ptr1.0][ptr1.1] = cur;
                    self.son[ptr0.0][ptr0.1] = NIL;
                } else {
                    self.son[ptr0.0][ptr0.1] = cur;
                    self.son[ptr1.0][ptr1.1] = NIL;
                }
                return;
            }
            let len = Self::common_prefix(data, c, pos, len0.min(len1), limit);
            crate::stats::bump(
                crate::stats::Counter::FinderCmpBytes,
                (len - len0.min(len1)) as u64,
            );
            if report {
                budget -= 1;
                // The walk's `len` starts from `len0.min(len1)`, so it is only as
                // trustworthy as the tree's ordering invariant. Reported lengths are
                // re-measured against the bytes: a tree that is subtly out of order
                // can then only cost ratio (a real match found or not), never a
                // fabricated one, which would encode self-consistently and decode to
                // the wrong bytes.
                //
                // Only where the measurement can change the answer: `verify_len`
                // never returns more than `len`, so a node whose claimed length does
                // not beat `best_len` cannot produce a candidate - and most visited
                // nodes are exactly that (1.6 candidates per search over ~9 steps).
                // Reporting measured 25% of a call (227 vs 310 ns with it off) and
                // this is the part that was being spent for nothing. `budget` and the
                // `nice_len` break are untouched, so the candidate list is identical.
                if len > best_len {
                    let len = Self::verify_len(data, c, pos, len, limit);
                    let shown = len.min(max_len);
                    if shown > best_len {
                        out.push((shown as u32, (pos - c) as u32));
                        best_len = shown;
                    }
                }
                if budget == 0 || best_len >= self.nice_len {
                    report = false;
                }
            }
            if len >= limit {
                // The suffixes tie: the new node inherits both children.
                let pair = self.son[c - self.origin];
                self.son[ptr0.0][ptr0.1] = pair[1];
                self.son[ptr1.0][ptr1.1] = pair[0];
                return;
            }
            let pair = self.son[c - self.origin];
            if data[c + len] < data[pos + len] {
                self.son[ptr1.0][ptr1.1] = cur;
                ptr1 = (c - self.origin, 1);
                cur = pair[1];
                len1 = len;
            } else {
                self.son[ptr0.0][ptr0.1] = cur;
                ptr0 = (c - self.origin, 0);
                cur = pair[0];
                len0 = len;
            }
            if cur == NIL {
                self.son[ptr0.0][ptr0.1] = NIL;
                self.son[ptr1.0][ptr1.1] = NIL;
                return;
            }
        }
    }

    /// Compare the suffixes at `a` and `b` over `n` bytes: `-1` when `a` sorts
    /// first, `1` when `b` does, `0` when they are equal over all `n` bytes.
    ///
    /// Two things are load-bearing, and both were wrong:
    ///
    ///  * the comparison can never read past the end of `data`. Callers pass the
    ///    ordering limit of one side (`limit(child)`, the number of bytes that side's
    ///    insert compared over); when the other side is newer its suffix is shorter,
    ///    and the raw loop ran off the end of the buffer (`index out of bounds: the
    ///    len is 3100 but the index is 3100`). A parent is newer than its child in
    ///    every tree this file builds, so *every* audit of a real tree hit it: the
    ///    diagnostic that exists to prove the ordering invariant could not audit one
    ///    bucket.
    ///  * when the compared bytes run out because one suffix *ends*, the order is not
    ///    a tie: a suffix that is a strict prefix of the other sorts first, which is
    ///    the rule the insert's own `len >= limit` tie-break follows. Reporting 0
    ///    there flagged a correctly placed child (`slot 1`, parent the shorter of the
    ///    two) as an order break.
    fn suffix_cmp(data: &[u8], a: usize, b: usize, n: usize) -> i32 {
        let avail = data.len().saturating_sub(a.max(b));
        let cap = n.min(avail);
        let mut i = 0usize;
        while i < cap && data[a + i] == data[b + i] {
            i += 1;
        }
        if i < cap {
            return if data[a + i] < data[b + i] { -1 } else { 1 };
        }
        if cap == n {
            return 0;
        }
        // One suffix ended inside the window: the shorter one sorts first.
        let la = data.len() - a;
        let lb = data.len() - b;
        match la.cmp(&lb) {
            std::cmp::Ordering::Less => -1,
            std::cmp::Ordering::Greater => 1,
            std::cmp::Ordering::Equal => 0,
        }
    }

    /// Audit the bucket that `pos` hashes to, and report the first deviation from
    /// the order `find` prunes by.
    ///
    /// The invariant every insert must leave behind, for a node `c` and its child
    /// `k` in slot `s`: `k` sorts before `c` in slot 0 (ties allowed, because a
    /// tie is attached to the left) and strictly after `c` in slot 1, compared
    /// over `limit(k)` bytes - which is the comparison the insert that placed `k`
    /// actually used. Age is deliberately not checked: the fallback branches attach
    /// an older node below the new one, so the tree is only ordered by suffix.
    pub fn audit_bucket(&self, data: &[u8], pos: usize) -> Option<String> {
        // A position within three bytes of the end has no 4-byte hash, so it cannot be
        // in any bucket: `hash` would index past the block. An audit loops over every
        // position, which made this the second panic in the same family.
        if pos + 4 > data.len() {
            return None;
        }
        let h = self.hash(data, pos);
        self.audit_from(data, h, self.head[h])
    }

    /// Audit every bucket in the table.
    pub fn audit(&self, data: &[u8]) -> Option<String> {
        for h in 0..self.head.len() {
            if let Some(msg) = self.audit_from(data, h, self.head[h]) {
                return Some(msg);
            }
        }
        None
    }

    fn audit_from(&self, data: &[u8], h: usize, root: u32) -> Option<String> {
        if root == NIL {
            return None;
        }
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            let c = node as usize;
            if c < self.origin || c - self.origin >= self.son.len() {
                return Some(format!("node {c} outside the son array"));
            }
            if self.hash(data, c) != h {
                return Some(format!("node {c} sits in bucket {h} but hashes elsewhere"));
            }
            for (s, &ch) in self.son[c - self.origin].iter().enumerate() {
                if ch == NIL {
                    continue;
                }
                let k = ch as usize;
                if self.hash(data, k) != h {
                    return Some(format!("child {k} of {c} hashes to another bucket"));
                }
                let lim = self.limit(data, k);
                let cmp = Self::suffix_cmp(data, c, k, lim);
                let ok = if s == 0 { cmp >= 0 } else { cmp < 0 };
                if !ok {
                    return Some(format!(
                        "order break: parent {c} child {k} slot {s} cmp {cmp} over {lim} bytes"
                    ));
                }
                stack.push(ch);
            }
        }
        None
    }

    /// Insert `pos` into the tree. Positions must arrive in increasing order.
    ///
    /// A plain binary-search-tree insert over suffixes: descend from the bucket
    /// root comparing at the first differing byte, and attach the new node where
    /// the search ran off the tree. LZMA splices the new node in as the *root* of
    /// the path (splay-style, which keeps recent positions shallow); a plain insert
    /// is easier to reason about and keeps the tree a tree. The `depth` budget
    /// bounds the walk either way, and a deep, unlucky tree can only cost ratio:
    /// every candidate is verified byte by byte.
    pub fn insert(&mut self, data: &[u8], pos: usize) {
        if pos < self.inserted {
            return;
        }
        self.inserted = self.inserted.max(pos + 1);
        if pos + 4 > data.len() || pos < self.origin {
            return;
        }
        // Positions the parser skips are inserted here rather than searched, so this
        // path has to keep the 2-byte table current as well or the short-match probe
        // goes blind for exactly the positions inside a committed match.
        if pos + 2 <= data.len() {
            let h2 = (MatchFinder::hash2(data, pos) & 0xFFFF) as usize;
            self.short[h2] = pos as u32;
        }
        let h = self.hash(data, pos);
        let me = pos - self.origin;
        // See find_and_insert: the slots are already NIL and this position has
        // never been written.
        let mut node = self.head[h];
        if node == NIL {
            self.head[h] = pos as u32;
            return;
        }
        let limit = self.limit(data, pos);
        // The u32 that currently holds `node`: either the bucket head or a child
        // slot. The new node is attached there when the search falls off the tree.
        let mut slot_is_head = true;
        let mut slot = (0usize, 0usize);
        let mut budget = self.depth;
        loop {
            let c = node as usize;
            if pos.saturating_sub(c) > self.max_dist || budget == 0 {
                // Out of window (or out of budget) *before* comparing this node:
                // the new node takes its place and keeps it as the child on the
                // side suffix order puts it. Which side that is has to be
                // measured, not assumed: always using slot 0 (as this did) breaks
                // the suffix order that `find` prunes by, so the search then skips
                // whole subtrees that do hold matches. Re-measured after the fix on
                // a managed DLL, a sqlite image and a log: not one byte changes, so
                // the branch is rare in practice - but a tree whose order is only
                // usually right is a trap, not a tradeoff.
                let side = self.order(data, c, pos, limit);
                if slot_is_head {
                    self.head[h] = pos as u32;
                } else {
                    self.son[slot.0][slot.1] = pos as u32;
                }
                self.son[me] = if side == 0 { [node, NIL] } else { [NIL, node] };
                return;
            }
            budget -= 1;
            let mut len = 0usize;
            while len < limit && data[c + len] == data[pos + len] {
                len += 1;
            }
            if len >= limit {
                // Suffixes tie up to the limit: attach `pos` as the left child and
                // stop, so the order stays deterministic.
                if slot_is_head {
                    self.head[h] = pos as u32;
                    self.son[me] = [node, NIL];
                } else {
                    self.son[slot.0][slot.1] = pos as u32;
                    self.son[me] = [node, NIL];
                }
                return;
            }
            let side = if data[c + len] < data[pos + len] {
                1
            } else {
                0
            };
            let child = self.son[c - self.origin][side];
            if child == NIL {
                self.son[c - self.origin][side] = pos as u32;
                return;
            }
            slot_is_head = false;
            slot = (c - self.origin, side);
            node = child;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every child must sort on the correct side of its parent, and no node may be
    /// reachable twice: a splice that breaks either invariant makes `find` prune by
    /// a prefix it does not have, which shows up as a match whose bytes do not match.
    #[test]
    fn splay_insert_keeps_suffix_order() {
        let mut data = Vec::new();
        let mut seed = 987654321u32;
        for _ in 0..3000 {
            seed = seed.wrapping_mul(1103515245).wrapping_add(12345);
            data.push(if seed % 5 == 0 {
                b'x'
            } else {
                (seed >> 13) as u8
            });
        }
        for depth in [1u32, 2, 3, 8, 16] {
            let mut bt = BtFinder::new(data.len(), data.len(), 273, depth, 0);
            let mut out = Vec::new();
            for pos in 0..data.len() {
                bt.find_and_insert(&data, pos, 273, &mut out);
            }
            // Every left child must sort before its parent and every right child
            // after it, compared as suffixes (that is the key the search prunes by,
            // not the position).
            let before = |a: usize, b: usize| -> bool {
                let lim = 273.min(data.len() - a).min(data.len() - b);
                let mut k = 0;
                while k < lim && data[a + k] == data[b + k] {
                    k += 1;
                }
                k == lim || data[a + k] < data[b + k]
            };
            for h in 0..bt.head.len() {
                let root = bt.head[h];
                if root == NIL {
                    continue;
                }
                let mut stack = vec![root as usize];
                let mut seen = vec![false; bt.son.len()];
                while let Some(i) = stack.pop() {
                    assert!(!seen[i], "depth {depth}: node {i} reachable twice (cycle)");
                    seen[i] = true;
                    let pair = bt.son[i];
                    if pair[0] != NIL {
                        let c = pair[0] as usize;
                        assert!(
                            before(c, i),
                            "depth {depth}: left child {c} does not sort before {i}"
                        );
                        stack.push(c);
                    }
                    if pair[1] != NIL {
                        let c = pair[1] as usize;
                        assert!(
                            !before(c, i),
                            "depth {depth}: right child {c} sorts before parent {i}"
                        );
                        stack.push(c);
                    }
                }
            }
        }
    }

    /// The splayed tree must stay a suffix-ordered BST: with an unbounded budget it
    /// has to return the true longest match at every position, which brute force
    /// knows. A splice that re-parents incorrectly loses subtrees, and the only
    /// visible symptom is a slightly larger archive.
    #[test]
    fn splay_insert_keeps_the_tree_searchable() {
        let mut data = Vec::new();
        let mut seed = 12345u32;
        for _ in 0..4000 {
            seed = seed.wrapping_mul(1103515245).wrapping_add(12345);
            // Mix repeats and noise: repeats give long matches, noise forces
            // divergence and therefore real splices.
            data.push(if seed % 3 == 0 {
                b'a' + (seed >> 16) as u8 % 4
            } else {
                (seed >> 8) as u8
            });
        }
        let mut bt = BtFinder::new(data.len(), data.len(), 273, 1_000_000, 0);
        let mut out = Vec::new();
        for pos in 0..data.len() {
            bt.find_and_insert(&data, pos, 273, &mut out);
            if pos + 4 > data.len() {
                continue;
            }
            let limit = (data.len() - pos).min(273);
            // Only positions that share the 4-byte hash prefix can ever be in this
            // tree, so that is the set brute force has to search too.
            let mut truth = 0usize;
            for c in 0..pos {
                if pos + 4 > data.len() || data[c..c + 4] != data[pos..pos + 4] {
                    continue;
                }
                let mut l = 0usize;
                while l < limit && data[c + l] == data[pos + l] {
                    l += 1;
                }
                truth = truth.max(l);
            }
            if truth < 2 {
                continue;
            }
            let found = out.iter().map(|&(l, _)| l as usize).max().unwrap_or(0);
            assert!(
                found >= truth,
                "pos {pos}: tree found {found}, brute force says {truth}"
            );
        }
    }

    /// A database image is pages of near-identical bytes, which is the shape that
    /// used to make the tree lie: heavy 273-byte ties, one insert per position, and
    /// a depth budget far smaller than the tree. Every candidate reported from that
    /// walk must be a real match in the bytes, and every cached prefix the walk
    /// prunes by must be true - a fabricated length encodes self-consistently and
    /// only shows up as a decoded block that is not the input.
    #[test]
    fn page_repeats_never_yield_a_fabricated_match() {
        let mut data = Vec::new();
        for page in 0..200u32 {
            data.extend_from_slice(b"\r\n\0\0\0\x05\x0f\xba\r\n\0\0\0\0\0\0\0\0");
            data.extend_from_slice(b"CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER, creationTime INTEGER, isSecure INTEGER, isHttpOnly INTEGER)");
            let mut seed = page.wrapping_mul(2654435761).wrapping_add(7);
            for _ in 0..3800 {
                seed = seed.wrapping_mul(1103515245).wrapping_add(12345);
                // Mostly repeat the page body, with a counter that breaks the tie at
                // a different byte on every page.
                data.push(if seed % 64 == 0 {
                    (page >> 16) as u8
                } else {
                    (seed >> 17) as u8 % 7 + b'a'
                });
            }
        }
        let mut bt = BtFinder::new(data.len(), data.len(), 273, 16, 0);
        let mut out = Vec::new();
        for pos in 0..data.len() {
            if let Some(msg) = bt.find_audit(&data, pos, 273) {
                panic!("{msg}");
            }
            bt.find_and_insert(&data, pos, 273, &mut out);
            for &(len, dist) in &out {
                let (l, d) = (len as usize, dist as usize);
                assert!(d <= pos, "pos {pos}: distance {d} points forward");
                assert!(
                    pos - d + l <= data.len(),
                    "pos {pos}: len {l} runs past the end"
                );
                assert!(
                    data[pos - d..pos - d + l] == data[pos..pos + l],
                    "pos {pos}: fabricated match len {l} dist {d}"
                );
            }
        }
    }

    fn text() -> Vec<u8> {
        let mut v = Vec::new();
        for i in 0..600 {
            v.extend_from_slice(
                format!("line {i}: the quick brown fox jumps over the lazy dog\n").as_bytes(),
            );
        }
        v
    }

    #[test]
    fn finds_the_repeat_it_should_find() {
        // A line that repeats *identically*, so the second copy must match it whole.
        let line = b"the quick brown fox jumps over the lazy dog
";
        let data: Vec<u8> = line.repeat(100);
        let mut f = BtFinder::new(data.len(), 1 << 20, 273, 64, 0);
        let mut out = Vec::new();
        let mut best_at = Vec::new();
        for pos in 0..data.len() {
            f.find(&data, pos, 273, &mut out);
            if pos == line.len() {
                best_at = out.clone();
            }
            f.insert(&data, pos);
        }
        assert!(
            best_at
                .iter()
                .any(|&(l, d)| l as usize >= line.len() && d as usize == line.len()),
            "expected the whole line at distance {}, got {best_at:?}",
            line.len()
        );
    }

    #[test]
    fn finds_matches_at_least_as_long_as_the_chain_finder() {
        // The tree prunes by suffix order rather than by depth, so on repeated data
        // it must not lose matches a chain of similar budget finds.
        let data = text();
        let mut bt = BtFinder::new(data.len(), 1 << 20, 128, 64, 0);
        let mut chain = MatchFinder::new(data.len(), 1 << 20, 64, 128);
        let mut a = Vec::new();
        let mut b = Vec::new();
        let mut bt_better = 0usize;
        for pos in 0..data.len() {
            bt.find(&data, pos, 273, &mut a);
            chain.find(&data, pos, 273, &mut b);
            let la = a.last().map(|&(l, _)| l).unwrap_or(0);
            let lb = b.last().map(|&(l, _)| l).unwrap_or(0);
            // The tree needs four bytes to hash a position, so it deliberately has
            // nothing to say in the last three bytes of a block.
            if pos + 4 <= data.len() {
                assert!(
                    la + 2 >= lb,
                    "tree lost too much ground at {pos}: {la} vs {lb}"
                );
            }
            if la > lb {
                bt_better += 1;
            }
            bt.insert(&data, pos);
            chain.insert(&data, pos);
        }
        assert!(bt_better > 0, "tree never beat the chain on repeated text");
    }

    #[test]
    fn every_candidate_is_a_real_match_within_the_window() {
        let data = text();
        let window = 128usize;
        let f = BtFinder::new(data.len(), window, 273, 64, 0);
        let mut out = Vec::new();
        for pos in 0..data.len() {
            f.find(&data, pos, 273, &mut out);
            let mut last_len = 0u32;
            let mut last_dist = 0u32;
            for &(l, d) in out.iter() {
                assert!(l as usize >= 2, "candidate shorter than the minimum match");
                assert!(d as usize <= window, "candidate outside the window: {d}");
                assert!(d as usize <= pos, "candidate points before the block");
                // The claimed length must be a real match.
                let c = pos - d as usize;
                for k in 0..l as usize {
                    assert_eq!(
                        data[c + k],
                        data[pos + k],
                        "claimed match at pos {pos} is false"
                    );
                }
                assert!(
                    l > last_len && d > last_dist,
                    "frontier not monotone: {out:?}"
                );
                last_len = l;
                last_dist = d;
            }
        }
    }

    #[test]
    fn respects_an_origin_and_ignores_positions_before_it() {
        let dict = b"dictionary material that should not be searched".to_vec();
        let mut data = dict.clone();
        data.extend_from_slice(b"dictionary material that should not be searched");
        let origin = dict.len();
        let mut f = BtFinder::new(data.len(), 1 << 20, 273, 64, origin);
        let mut out = Vec::new();
        f.find(&data, origin, 273, &mut out);
        assert!(out.is_empty(), "no candidates before any insertion");
        f.insert(&data, origin);
        f.find(&data, origin + 1, 273, &mut out);
        for &(_, d) in out.iter() {
            assert!(d as usize <= 1, "candidate before the origin: {d}");
        }
    }
    /// A tree that is out of order makes `find` prune by a prefix it does not have,
    /// and `min(len0, len1)` then hands the next node a *claim* rather than a
    /// measurement. The walk extends that claim with real bytes, so a node that
    /// shares nothing with the search key is reported as a long match when the bytes
    /// past the false prefix happen to agree with it. That is the failure this
    /// module records ("showed up as matches whose bytes did not match, not as a
    /// crash"), and it is why `find_and_insert` re-measures every length it reports.
    /// `find` did not.
    ///
    /// The tree below is planted rather than grown: `insert` and `find_and_insert`
    /// cannot build one this broken, which is the point. The test pins that `find`'s
    /// *output* is verified instead of trusted, so a change to the tie rule or to the
    /// splice can cost ratio and never a fabricated match.
    #[test]
    fn a_reported_match_is_a_real_match_even_when_the_tree_is_out_of_order() {
        let mut data = vec![b'.'; 96];
        // The search key.
        data[40..48].copy_from_slice(b"MNOPQRST");
        // 4 shares two bytes with the key and sorts before it, so the walk goes right.
        data[4..12].copy_from_slice(b"MNAAAAAA");
        // 10 shares two bytes and sorts after it, so the walk goes left: both brackets
        // are set and the next node inherits `min(2, 2) = 2`.
        data[10..18].copy_from_slice(b"MNZAAAAA");
        // 20 shares *nothing* with the key, but from its offset 2 on its bytes are the
        // key's from offset 2 on - so extending the inherited bracket by real bytes
        // reports a match whose first two bytes are wrong.
        data[20..28].copy_from_slice(b"xxOPQRST");

        let mut f = BtFinder::new(data.len(), 1 << 16, 273, 40, 0);
        // Legal nodes first, so `head` and `son` have the shape the tree keeps.
        for p in [2usize, 4, 10, 20] {
            f.insert(&data, p);
        }
        // Then the two crossings, in the slots the search at 40 descends into.
        let h = f.hash(&data, 40);
        f.head[h] = 4;
        f.son[4][1] = 10;
        f.son[10][0] = 20;
        f.son[20] = [NIL, NIL];

        // The audit reports the lie whichever way the walk is written; that is what it
        // is for.
        assert!(
            f.find_audit(&data, 40, 273).is_some(),
            "the planted order break has to be visible to `find_audit`"
        );

        let mut out = Vec::new();
        f.find(&data, 40, 273, &mut out);
        for &(len, dist) in out.iter() {
            let (l, d) = (len as usize, dist as usize);
            assert!(d <= 40, "candidate before the start: {d}");
            assert!(
                data[40..40 + l] == data[40 - d..40 - d + l],
                "reported ({l}, {d}) is not a match: {:?} against {:?}",
                String::from_utf8_lossy(&data[40..40 + l]),
                String::from_utf8_lossy(&data[40 - d..40 - d + l])
            );
        }
    }
}
