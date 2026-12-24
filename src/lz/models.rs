// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! Adaptive model set for the LZ + range-coding codec.
//!
//! Layout follows the published LZMA model (Igor Pavlov, LZMA SDK, 1999;
//! described in D. Salomon & G. Motta, *Handbook of Data Compression*, 2010,
//! ch. 4) with three deliberate departures, each measured in `the measurement log`:
//!  * the distance "low" trees are indexed by slot only (4 KiB, simpler than
//!    LZMA's overlapping `SpecPos` layout);
//!  * length coders keep LZMA's low/mid/high split, but `mid` is shared across
//!    position states for the fast token codec (see `LenModel::mid_shared`);
//!  * the literal coder uses 6 context bits (`lc=6`, the top 6 bits of the
//!    previous byte), 2 position bits (`pb=2`) and no `lp` bits. 7-Zip's LZMA
//!    default is `lc=3`. Measured on the 30-item corpus: `lc=6` is 0.50%
//!    smaller than `lc=3` and 0.21% smaller than `lc=4` at no measurable
//!    encode-time cost (the extra 34 KiB of tables still fit in L2, and a
//!    41 MiB subset packed in 109 s at `lc=6` versus 113 s at `lc=4`);
//!    `lc=7` and `lc=8` are worse again (0.05% and 0.06% larger than `lc=6`).
//!
//! Everything here is integer-only and allocation-free at decode time.

use crate::rc::{prices, Prob, RangeDecoder, RangeEncoder, PROB_INIT, PROB_TOTAL};

pub const NUM_STATES: usize = 12;
pub const POS_BITS: u32 = 2;
pub const POS_STATES: usize = 1 << POS_BITS;

/// Literal context bits used by payloads that do not declare their own: the
/// method ids 1/3/5/6 shipped in v1.0 archives were coded with `lc=3` and stay
/// decodable by pinning exactly that here. **Never change this value** - it is
/// what keeps old archives readable (`METHOD_LZ_SELF` payloads carry their own).
pub const LEGACY_LIT_CTX_BITS: u32 = 3;
/// What new payloads declare in their parameters byte.
pub const SHIPPED_LIT_CTX_BITS: u32 = 6;
/// Largest context count a payload may declare (8 bits of previous byte).
pub const MAX_LIT_CTX_BITS: u32 = 8;
/// Largest number of literal position bits a payload may declare.
pub const MAX_LIT_POS_BITS: u32 = 3;
/// Literal model bytes per context: 0x100 for the "no match byte" tree plus
/// 0x100 each for match-bit 0 and 1 (LZMA's matched-literal trick).
pub const LIT_SIZE: usize = 0x300;
/// Order-2 literal contexts: one per value of the byte two positions back.
/// 256 contexts of [`LIT_SIZE`] probabilities is 384 KiB, small enough to stay
/// in cache next to the order-1 model.
pub const PAIR_CTXS: usize = 256;
/// Contexts of the *joint* literal model: four bits of each preceding byte.
pub const JOINT_CTXS: usize = 256;

/// Joint literal context: four bits of each preceding byte.
#[inline]
pub fn joint_offset(prev1: u8, prev2: u8) -> usize {
    (((prev1 as usize) & 0xF0) | ((prev2 as usize) >> 4)) * LIT_SIZE
}

/// Inputs of the probability-domain literal mixture: 2 (order-1 + order-2) or 3
/// (plus the joint context). The count travels with the payload - method 27 is
/// the three-input mixture, method 28 the two-input one - because the two trade
/// differently: three inputs buy 0.12% on the folder for 30% more decode time,
/// two buy 0.07% for none, so `max` takes the first and `balanced` the second.
pub const PMIX_SHIFT: u32 = 15;

/// Learned blend of two or three literal models in the **probability** domain.
///
/// An earlier sweep measured that mixing these counters in the logit domain loses (3.2%
/// on a managed DLL, 40% on a sqlite image) because uncalibrated, often
/// confident probabilities get sharpened by a logit average. So the weights live
/// on the probabilities themselves: `p = (w1 p1 + w2 p2 + w3 p3) / 256` with
/// `w3 = 256 - w1 - w2`, which keeps the divisor constant - no division, one
/// multiply-add per input - and makes the shipped 1:1 average the starting point
/// (`w1 = w2 = 128`). The gradient of the log loss with respect to `w_i` is
/// proportional to `(bit - p)(p_i - p)`, so each weight moves toward the model
/// that was right.
pub struct ProbMix {
    /// `n - 1` free weights per bit-tree node; the last input takes the remainder
    /// so the divisor stays 256 (one multiply-add per input, no division).
    w: Vec<u16>,
    /// 2 or 3, from the payload's method id. `pub(crate)` so the coders can read
    /// it without a second parameter.
    pub(crate) n: usize,
}

impl ProbMix {
    pub fn new(contexts: usize, n: usize) -> Self {
        let n = n.clamp(2, 3);
        // An even start: 85/85/86 for three inputs, 128/128 for two.
        let w = vec![256 / n as u16; contexts * (n - 1)];
        Self { w, n }
    }

    /// Two-input blend. Separate from [`Self::blend3`] so the coders can pick at
    /// the call site and the `n` branch leaves the per-bit loop: `balanced` is a
    /// two-input mixture, and the branch plus the third model's load and bounds
    /// check were being paid for eight times per literal for a value the blend
    /// never used.
    #[inline]
    pub fn blend2(&self, ctx: usize, p1: u32, p2: u32) -> u32 {
        let w1 = self.w[ctx] as u32;
        let w2 = 256 - w1;
        (((w1 * p1 + w2 * p2) >> 8) << 1).clamp(1, 4095)
    }

    /// Three-input blend; `w3` takes the remainder so the divisor stays 256.
    #[inline]
    pub fn blend3(&self, ctx: usize, p1: u32, p2: u32, p3: u32) -> u32 {
        let w1 = self.w[ctx * 2] as u32;
        let w2 = self.w[ctx * 2 + 1] as u32;
        let w3 = 256u32.saturating_sub(w1 + w2).max(1);
        (((w1 * p1 + w2 * p2 + w3 * p3) >> 8) << 1).clamp(1, 4095)
    }

    /// Blend the inputs' 11-bit probabilities into one 12-bit probability.
    #[inline]
    pub fn blend(&self, ctx: usize, p1: u32, p2: u32, p3: u32) -> u32 {
        if self.n == 3 {
            let w1 = self.w[ctx * 2] as u32;
            let w2 = self.w[ctx * 2 + 1] as u32;
            let w3 = 256u32.saturating_sub(w1 + w2).max(1);
            (((w1 * p1 + w2 * p2 + w3 * p3) >> 8) << 1).clamp(1, 4095)
        } else {
            let w1 = self.w[ctx] as u32;
            let w2 = 256 - w1;
            (((w1 * p1 + w2 * p2) >> 8) << 1).clamp(1, 4095)
        }
    }

    /// Two-input weight update, the counterpart of [`Self::blend2`].
    #[inline]
    pub fn learn2(&mut self, ctx: usize, bit: u32, out: u32, p1: u32, p2: u32) {
        let err = if bit == 0 { 4096i32 } else { 0 } - out as i32;
        let w1 = self.w[ctx] as i32;
        let d = (err * (p1 as i32 - p2 as i32)) >> PMIX_SHIFT;
        self.w[ctx] = (w1 + d).clamp(16, 240) as u16;
    }

    /// Three-input weight update, the counterpart of [`Self::blend3`].
    #[inline]
    pub fn learn3(&mut self, ctx: usize, bit: u32, out: u32, p1: u32, p2: u32, p3: u32) {
        let err = if bit == 0 { 4096i32 } else { 0 } - out as i32;
        let w1 = self.w[ctx * 2] as i32;
        let w2 = self.w[ctx * 2 + 1] as i32;
        let d1 = (err * (p1 as i32 - p3 as i32)) >> PMIX_SHIFT;
        let d2 = (err * (p2 as i32 - p3 as i32)) >> PMIX_SHIFT;
        let n1 = (w1 + d1).clamp(16, 224);
        let n2 = (w2 + d2).clamp(16, (240 - n1).max(16));
        self.w[ctx * 2] = n1 as u16;
        self.w[ctx * 2 + 1] = n2 as u16;
    }

    /// Move the weights along the log-loss gradient.
    #[inline]
    pub fn learn(&mut self, ctx: usize, bit: u32, out: u32, p1: u32, p2: u32, p3: u32) {
        // Positive when P(zero) was under-estimated.
        let err = if bit == 0 { 4096i32 } else { 0 } - out as i32;
        if self.n == 3 {
            let w1 = self.w[ctx * 2] as i32;
            let w2 = self.w[ctx * 2 + 1] as i32;
            let d1 = (err * (p1 as i32 - p3 as i32)) >> PMIX_SHIFT;
            let d2 = (err * (p2 as i32 - p3 as i32)) >> PMIX_SHIFT;
            let n1 = (w1 + d1).clamp(16, 224);
            let n2 = (w2 + d2).clamp(16, (240 - n1).max(16));
            self.w[ctx * 2] = n1 as u16;
            self.w[ctx * 2 + 1] = n2 as u16;
        } else {
            let w1 = self.w[ctx] as i32;
            let d = (err * (p1 as i32 - p2 as i32)) >> PMIX_SHIFT;
            self.w[ctx] = (w1 + d).clamp(16, 240) as u16;
        }
    }
}

impl Default for ProbMix {
    fn default() -> Self {
        Self::new(256, 3)
    }
}

pub const MATCH_LEN_MIN: usize = 2;
pub const MATCH_LEN_MAX: usize = 273;
pub const DIST_SLOTS: usize = 64;
pub const DIST_MODEL_START: usize = 4;
pub const DIST_MODEL_END: usize = 14;

#[inline]
pub fn state_update_char(state: usize) -> usize {
    if state < 4 {
        0
    } else if state < 10 {
        state - 3
    } else {
        state - 6
    }
}

#[inline]
pub fn state_update_match(state: usize) -> usize {
    if state < 7 {
        7
    } else {
        10
    }
}

#[inline]
pub fn state_update_rep(state: usize) -> usize {
    if state < 7 {
        8
    } else {
        11
    }
}

#[inline]
pub fn state_update_short_rep(state: usize) -> usize {
    if state < 7 {
        9
    } else {
        11
    }
}

#[derive(Clone, Copy)]
pub struct LenModel {
    pub choice: Prob,
    pub choice2: Prob,
    /// 8 symbols (len 0..7 -> match length 2..9) per position state.
    pub low: [[Prob; 8]; POS_STATES],
    /// 8 symbols per position state (len 8..15 -> match length 10..17).
    pub mid: [[Prob; 8]; POS_STATES],
    /// 256 symbols for match length >= 18.
    pub high: [Prob; 256],
}

impl Default for LenModel {
    fn default() -> Self {
        Self::new()
    }
}

impl LenModel {
    pub fn new() -> Self {
        Self {
            choice: PROB_INIT,
            choice2: PROB_INIT,
            low: [[PROB_INIT; 8]; POS_STATES],
            mid: [[PROB_INIT; 8]; POS_STATES],
            high: [PROB_INIT; 256],
        }
    }
}

#[derive(Clone, Copy)]
pub struct DistModel {
    pub slot: [Prob; DIST_SLOTS],
    /// Per-slot reverse trees for distances whose slot is in `4..14`.
    pub low: [[Prob; 32]; DIST_MODEL_END],
    pub align: [Prob; 16],
}

impl Default for DistModel {
    fn default() -> Self {
        Self::new()
    }
}

impl DistModel {
    pub fn new() -> Self {
        Self {
            slot: [PROB_INIT; DIST_SLOTS],
            low: [[PROB_INIT; 32]; DIST_MODEL_END],
            align: [PROB_INIT; 16],
        }
    }
}

pub struct LzModels {
    /// Literal context bits this model instance was built for; read from the
    /// payload for self-describing methods, [`LEGACY_LIT_CTX_BITS`] otherwise.
    pub lit_ctx_bits: u32,
    pub is_match: [[Prob; POS_STATES]; NUM_STATES],
    pub is_rep: [Prob; NUM_STATES],
    pub is_rep_g0: [Prob; NUM_STATES],
    pub is_rep_g1: [Prob; NUM_STATES],
    pub is_rep_g2: [Prob; NUM_STATES],
    pub is_rep0_long: [[Prob; POS_STATES]; NUM_STATES],
    pub lit: Vec<Prob>,
    /// Literal *position* context bits (`lp`), 0 today. [`LzModels::lit_offset_at`]
    /// mixes `pos & ((1 << lp) - 1)` into the literal context, which is the one
    /// LZMA2 literal feature this model does not use yet.
    pub lit_pos_bits: u32,
    /// Order-2 literal model, filled only when the payload enables mixed
    /// literals. Empty otherwise, and outside the parser's per-chunk model
    /// snapshot on purpose: the parser prices with `lit` alone.
    pub lit2: Vec<Prob>,
    /// Third literal model: a *joint* context over both preceding bytes.
    pub lit3: Vec<Prob>,
    pub len: LenModel,
    pub rep_len: LenModel,
    pub dist: DistModel,
}

impl Default for LzModels {
    fn default() -> Self {
        Self::new()
    }
}

impl LzModels {
    /// The model set for a legacy payload: `lc=3`, as every v1.0 archive was coded.
    pub fn new() -> Self {
        Self::with_lit_ctx_bits(LEGACY_LIT_CTX_BITS)
    }

    /// The model set for `lc` literal context bits. `lc` is validated by the
    /// caller (payload decode checks the declared value against
    /// [`MAX_LIT_CTX_BITS`] before calling), so this only clamps defensively.
    pub fn with_lit_ctx_bits(lc: u32) -> Self {
        Self::with_lit_ctx_bits_lp(lc, 0)
    }

    /// The model set for `lc` literal context bits and `lp` literal position bits.
    ///
    /// The table is `LIT_SIZE << (lc + lp)` entries, so `lp` is capped at 3: at
    /// `lc=8, lp=3` that is 786 KiB per decoder, which is the most a per-block model
    /// may reserve without dwarfing the block it decodes.
    pub fn with_lit_ctx_bits_lp(lc: u32, lp: u32) -> Self {
        let lc = lc.min(MAX_LIT_CTX_BITS);
        let lp = lp.min(MAX_LIT_POS_BITS);
        Self {
            lit_pos_bits: lp,
            lit_ctx_bits: lc,
            is_match: [[PROB_INIT; POS_STATES]; NUM_STATES],
            is_rep: [PROB_INIT; NUM_STATES],
            is_rep_g0: [PROB_INIT; NUM_STATES],
            is_rep_g1: [PROB_INIT; NUM_STATES],
            is_rep_g2: [PROB_INIT; NUM_STATES],
            is_rep0_long: [[PROB_INIT; POS_STATES]; NUM_STATES],
            lit: vec![PROB_INIT; LIT_SIZE << (lc + lp)],
            lit2: Vec::new(),
            lit3: Vec::new(),
            len: LenModel::new(),
            rep_len: LenModel::new(),
            dist: DistModel::new(),
        }
    }

    /// Bytes of heap this model set holds, for the declared-memory header.
    pub fn heap_bytes_for_lit_ctx_bits(lc: u32) -> u64 {
        Self::heap_bytes_for_lit_ctx_bits_lp(lc, 0)
    }

    /// The same figure for a model that uses `lp` position bits as well.
    pub fn heap_bytes_for_lit_ctx_bits_lp(lc: u32, lp: u32) -> u64 {
        (std::mem::size_of::<Prob>() * LIT_SIZE) as u64
            * (1u64 << (lc.min(MAX_LIT_CTX_BITS) + lp.min(MAX_LIT_POS_BITS)))
    }

    /// Heap of the extra literal table [`LzModels::with_mixed_literals`] adds.
    pub fn heap_bytes_for_mixed() -> u64 {
        (std::mem::size_of::<Prob>() * LIT_SIZE * PAIR_CTXS) as u64
    }

    /// The same model set, plus an order-2 literal model for
    /// [`encode_literal_mixed`].
    pub fn with_mixed_literals(lc: u32) -> Self {
        Self::with_mixed_literals_lp(lc, 0)
    }

    /// The same model set for `lc` context bits and `lp` position bits.
    pub fn with_mixed_literals_lp(lc: u32, lp: u32) -> Self {
        let mut m = Self::with_lit_ctx_bits_lp(lc, lp);
        m.lit2 = vec![PROB_INIT; PAIR_CTXS * LIT_SIZE];
        m.lit3 = vec![PROB_INIT; JOINT_CTXS * LIT_SIZE];
        m
    }

    /// Index into `lit2` for the order-2 literal tree node `symbol`.
    #[inline]
    pub fn lit2_offset(prev2: u8) -> usize {
        prev2 as usize * LIT_SIZE
    }

    /// Literal context for a byte at block position 0: no position context.
    #[inline]
    pub fn lit_offset(&self, prev_byte: u8) -> usize {
        self.lit_offset_at(prev_byte, 0)
    }

    /// Literal context for `prev_byte` at block position `pos`.
    ///
    /// LZMA2's layout: the low `lp` bits of the position are the *high* part of the
    /// context and the high `lc` bits of the previous byte are the low part, so
    /// `lit_offset_at(prev, pos)` equals [`LzModels::lit_offset`] whenever `lp == 0`.
    /// `lc=0` means "one context for all literals"; shifting a `u32` by 8 is defined
    /// (it yields 0), unlike shifting the `u8` directly.
    #[inline]
    pub fn lit_offset_at(&self, prev_byte: u8, pos: usize) -> usize {
        let lc_ctx = prev_byte as u32 >> (8 - self.lit_ctx_bits);
        if self.lit_pos_bits == 0 {
            return (lc_ctx as usize) * LIT_SIZE;
        }
        let lp_mask = (1u32 << self.lit_pos_bits) - 1;
        let pctx = ((pos as u32) & lp_mask) << self.lit_ctx_bits;
        ((pctx | lc_ctx) as usize) * LIT_SIZE
    }
}

// ---------------------------------------------------------------- lengths

/// Encode a match length (actual length, `>= MATCH_LEN_MIN`).
pub fn encode_len(rc: &mut RangeEncoder<'_>, m: &mut LenModel, pos_state: usize, len: usize) {
    let l = len - MATCH_LEN_MIN;
    if l < 8 {
        rc.encode_bit(&mut m.choice, 0);
        rc.encode_tree(&mut m.low[pos_state], 3, l as u32);
    } else {
        rc.encode_bit(&mut m.choice, 1);
        if l < 16 {
            rc.encode_bit(&mut m.choice2, 0);
            rc.encode_tree(&mut m.mid[pos_state], 3, (l - 8) as u32);
        } else {
            rc.encode_bit(&mut m.choice2, 1);
            rc.encode_tree(&mut m.high, 8, (l - 16) as u32);
        }
    }
}

pub fn decode_len(rc: &mut RangeDecoder<'_>, m: &mut LenModel, pos_state: usize) -> usize {
    if rc.decode_bit(&mut m.choice) == 0 {
        MATCH_LEN_MIN + rc.decode_tree(&mut m.low[pos_state], 3) as usize
    } else if rc.decode_bit(&mut m.choice2) == 0 {
        MATCH_LEN_MIN + 8 + rc.decode_tree(&mut m.mid[pos_state], 3) as usize
    } else {
        MATCH_LEN_MIN + 16 + rc.decode_tree(&mut m.high, 8) as usize
    }
}

pub fn price_len(m: &LenModel, pos_state: usize, len: usize) -> u32 {
    let p = prices();
    let l = len - MATCH_LEN_MIN;
    let mut c = 0;
    if l < 8 {
        c += p.price(m.choice, 0);
        c += p.price_tree(&m.low[pos_state], 3, l as u32);
    } else {
        c += p.price(m.choice, 1);
        if l < 16 {
            c += p.price(m.choice2, 0);
            c += p.price_tree(&m.mid[pos_state], 3, (l - 8) as u32);
        } else {
            c += p.price(m.choice2, 1);
            c += p.price_tree(&m.high, 8, (l - 16) as u32);
        }
    }
    c
}

// -------------------------------------------------------------- distances

#[inline]
pub fn dist_slot(dist: u32) -> u32 {
    if dist < 4 {
        dist
    } else {
        let n = 31 - dist.leading_zeros();
        (n << 1) + ((dist >> (n - 1)) & 1)
    }
}

pub fn encode_dist(rc: &mut RangeEncoder<'_>, m: &mut DistModel, dist: u32) {
    let slot = dist_slot(dist);
    rc.encode_tree(&mut m.slot, 6, slot);
    if slot >= DIST_MODEL_START as u32 {
        let num_direct = (slot >> 1) - 1;
        let base = (2 | (slot & 1)) << num_direct;
        let offset = dist - base;
        if (slot as usize) < DIST_MODEL_END {
            rc.encode_tree_reverse(&mut m.low[slot as usize], num_direct, offset);
        } else {
            rc.encode_direct_bits(offset >> 4, num_direct - 4);
            rc.encode_tree_reverse(&mut m.align, 4, offset & 15);
        }
    }
}

pub fn decode_dist(rc: &mut RangeDecoder<'_>, m: &mut DistModel) -> u32 {
    let slot = rc.decode_tree(&mut m.slot, 6);
    if slot < DIST_MODEL_START as u32 {
        return slot;
    }
    let num_direct = (slot >> 1) - 1;
    let base = (2 | (slot & 1)) << num_direct;
    let offset = if (slot as usize) < DIST_MODEL_END {
        rc.decode_tree_reverse(&mut m.low[slot as usize], num_direct)
    } else {
        let hi = rc.decode_direct_bits(num_direct - 4);
        let lo = rc.decode_tree_reverse(&mut m.align, 4);
        (hi << 4) | lo
    };
    base + offset
}

pub fn price_dist(m: &DistModel, dist: u32, bias: u32) -> u32 {
    let p = prices();
    let slot = dist_slot(dist);
    let mut c = p.price_tree(&m.slot, 6, slot);
    if slot >= DIST_MODEL_START as u32 {
        let num_direct = (slot >> 1) - 1;
        let base = (2 | (slot & 1)) << num_direct;
        let offset = dist - base;
        if (slot as usize) < DIST_MODEL_END {
            c += tree_price_reverse(&m.low[slot as usize], num_direct, offset);
        } else {
            // The direct-bit term, plus a per-lane **bias** the caller passes in.
            //
            // The coder emits `num_direct - 4` direct bits plus four through the align
            // tree (`encode_dist`, above), so `bias = 0` is the arithmetic price of the
            // symbol as this coder codes it. That honest term is what `balanced` now
            // ships, and the measurement says it is right *there* - because the same
            // lane also prices its literal through the coder it actually runs
            // (`price_literal_pmix`) and charges that price its own cost
            // (`literal_price_percent` = 100). They are one balance: with the literal
            // side priced exactly, a correct distance price stops making far matches
            // look cheap. An earlier sweep measured the grid on the harness's quick-tier slices
            // at `balanced`, pooled archive bytes over the ten tuning corpora, against
            // 14,260,156 B for the shipped (120, 64):
            //
            // | multiplier | bias 0 | bias 16 | bias 64 |
            // |---:|---:|---:|---:|
            // | 90 | 14,197,682 | | |
            // | 95 | 14,182,420 | | |
            // | 100 | **14,179,779** | 14,178,865 | 14,311,918 |
            // | 105 | 14,175,825 | | |
            // | 110 | 14,221,408 | | 14,267,914 |
            // | 120 | 14,317,229 | | 14,260,156 |
            //
            // (100, 0) is -0.564 % there. 105 and bias 16 are 0.03 % and 0.006 % smaller
            // and split by corpus, which is noise; see
            // the earlier notes for the per-corpus table.
            //
            // 64 is the historical four-bit over-charge (`num_direct * 16`), which every
            // other lane still uses: `LzParams::max`, the greedy parser and the
            // dictionary path price their literals through one table or a two-table sum,
            // and for *that* parse the over-charge is load-bearing. `adv/lanes` measured
            // it: with the multiplier at 120 and the over-charge removed, enwik8 goes
            // 2,436,132 -> 2,441,721 on the same slices. Removing it alone was the
            // mistake; removing it together with the literal over-charge is the fix.
            // Re-tune these two together or not at all.
            c += num_direct.saturating_sub(4) * 16 + bias;
            c += tree_price_reverse(&m.align, 4, offset & 15);
        }
    }
    c
}

fn tree_price_reverse(tree: &[Prob], nbits: u32, symbol: u32) -> u32 {
    let p = prices();
    let mut m = 1usize;
    let mut total = 0;
    for i in 0..nbits {
        let bit = (symbol >> i) & 1;
        total += p.price(tree[m], bit);
        m = (m << 1) | bit as usize;
    }
    total
}

// --------------------------------------------------------------- literals

/// Encode one literal. `match_byte` is the byte at the rep0 distance when
/// the previous symbol was a match (LZMA's matched-literal predictor).
pub fn encode_literal(
    rc: &mut RangeEncoder<'_>,
    probs: &mut [Prob],
    match_byte: Option<u8>,
    byte: u8,
) {
    let mut symbol: usize = 1;
    match match_byte {
        None => {
            for i in (0..8).rev() {
                let bit = ((byte >> i) & 1) as u32;
                rc.encode_bit(&mut probs[symbol], bit);
                symbol = (symbol << 1) | bit as usize;
            }
        }
        Some(mb) => {
            let mut matched = true;
            for i in (0..8).rev() {
                let match_bit = ((mb >> i) & 1) as usize;
                let bit = ((byte >> i) & 1) as u32;
                if matched {
                    let off = ((1 + match_bit) << 8) + symbol;
                    rc.encode_bit(&mut probs[off], bit);
                    if bit as usize != match_bit {
                        matched = false;
                    }
                } else {
                    rc.encode_bit(&mut probs[symbol], bit);
                }
                symbol = (symbol << 1) | bit as usize;
            }
        }
    }
}

pub fn decode_literal(rc: &mut RangeDecoder<'_>, probs: &mut [Prob], match_byte: Option<u8>) -> u8 {
    let mut symbol: usize = 1;
    match match_byte {
        None => {
            while symbol < 0x100 {
                let bit = rc.decode_bit(&mut probs[symbol]) as usize;
                symbol = (symbol << 1) | bit;
            }
        }
        Some(mb) => {
            let mut matched = true;
            for i in (0..8).rev() {
                let match_bit = ((mb >> i) & 1) as usize;
                if matched {
                    let off = ((1 + match_bit) << 8) + symbol;
                    let bit = rc.decode_bit(&mut probs[off]) as usize;
                    if bit != match_bit {
                        matched = false;
                    }
                    symbol = (symbol << 1) | bit;
                } else {
                    let bit = rc.decode_bit(&mut probs[symbol]) as usize;
                    symbol = (symbol << 1) | bit;
                }
            }
        }
    }
    (symbol & 0xFF) as u8
}

/// Bit-tree literal coder that averages an order-1 model with a byte-two-back
/// model.
///
/// Both probabilities are 11-bit counts of zero bits out of 2048, so their sum
/// is already a probability out of 4096, which is what
/// [`RangeEncoder::encode_bit_prob`] takes: no division, no table. Both models
/// learn from every coded bit, so the second one converges without a selector.
/// Only the plain tree is coded this way (no matched-literal contexts).
///
/// A logistic mixer over the same two inputs was implemented and rejected: a
/// learned version needs weights, and with these fast (shift-5) counters every
/// learning rate tried made the output 6-18% *larger*, while the fixed average
/// in the logistic domain was within 0.06% of the fixed average in the
/// probability domain. The simple version wins on measurement, not on taste.
#[inline]
fn mix(p1: u32, p2: u32) -> u32 {
    (p1 + p2).clamp(1, 4095)
}

#[inline]
fn update_prob(p: &mut Prob, bit: u32) {
    const RATE: u32 = 5;
    let pv = *p as u32;
    let next = if bit == 0 {
        pv + ((PROB_TOTAL - pv) >> RATE)
    } else {
        pv - (pv >> RATE)
    };
    *p = next as Prob;
}

pub fn encode_literal_mixed(
    rc: &mut RangeEncoder<'_>,
    probs: &mut [Prob],
    lit2: &mut [Prob],
    byte: u8,
) {
    let mut symbol: usize = 1;
    for i in (0..8).rev() {
        let bit = ((byte >> i) & 1) as u32;
        let p = mix(probs[symbol] as u32, lit2[symbol] as u32);
        rc.encode_bit_prob(p, bit);
        update_prob(&mut probs[symbol], bit);
        update_prob(&mut lit2[symbol], bit);
        symbol = (symbol << 1) | bit as usize;
    }
}

pub fn decode_literal_mixed(
    rc: &mut RangeDecoder<'_>,
    probs: &mut [Prob],
    lit2: &mut [Prob],
) -> u8 {
    let mut symbol: usize = 1;
    while symbol < 0x100 {
        let p = mix(probs[symbol] as u32, lit2[symbol] as u32);
        let bit = rc.decode_bit_prob(p);
        update_prob(&mut probs[symbol], bit);
        update_prob(&mut lit2[symbol], bit);
        symbol = (symbol << 1) | bit as usize;
    }
    (symbol & 0xFF) as u8
}

/// Literal coder whose three models are blended by [`ProbMix`].
/// Interpolation points per APM row, over 12-bit probability (128 apart).
const APM_BUCKETS: usize = 33;

/// Secondary symbol estimation over the literal mixture's output.
///
/// The mixture ([`ProbMix`]) and the trees under it are shift-5 counters: they
/// follow the last few bits so closely that their probability is always a
/// little noisy, and one rate cannot be both fast enough to track and slow
/// enough to be calibrated. An APM adds the second timescale. It maps the
/// mixture's 12-bit probability through a row of `33` cells that are linear in
/// probability, interpolating between the two neighbours, and learns those
/// cells at `1/64` — twice as slow as the counters, so it converges on the
/// *bias* of the mixture rather than on the bits.
///
/// The row is the tree node, four nodes to a row: the sharpen-only-along-the-
/// path structure of the primary model is kept, and adjacent nodes share cells
/// so a row still sees enough bits to learn. Initialised to the identity, so a
/// cold row predicts exactly what the mixture said and can only improve on it.
///
/// Costs per coded bit: one multiply-add pair to interpolate, two to update.
/// At 8 bits per literal that is nothing against the match search, and it is
/// paid on the decode path too — measured cost is in `the measurement log`.
pub struct Apm {
    c: Vec<u16>,
}

/// Adaptation shift of an APM cell: a full-weight update moves the cell by
/// `1/64` of its error, twice as slow as the shift-5 trees under it.
const APM_SHIFT: u32 = 13;

/// Tree-node bits dropped from the row index: four nodes share a row.
const APM_ROW_SHIFT: u32 = 2;

impl Apm {
    pub fn new() -> Self {
        let rows = 256usize >> APM_ROW_SHIFT;
        let mut c = vec![0u16; rows * APM_BUCKETS];
        for row in 0..rows {
            for i in 0..APM_BUCKETS {
                // The identity map over 12-bit probability: cell `i` is `p = i * 128`.
                let v = ((i as u32) * 4096 / (APM_BUCKETS as u32 - 1)).min(4095) as u16;
                c[row * APM_BUCKETS + i] = v;
            }
        }
        Self { c }
    }

    /// Refined probability for the tree node `symbol`'s bit, 12-bit like the
    /// mixture's output. `p` is what the primary model said.
    #[inline]
    pub fn predict(&self, symbol: usize, p: u32) -> u32 {
        let s = p.min(4095);
        let i = (symbol >> APM_ROW_SHIFT) * APM_BUCKETS + (s >> 7) as usize;
        let w = s & 127;
        let a = self.c[i] as u32;
        let d = self.c[i + 1] as u32;
        (((a * (128 - w) + d * w) >> 7).clamp(1, 4095)) as u32
    }

    /// Learn both cells the prediction interpolated, each by its share of the
    /// interpolation weight, so the pair moves toward the bit as a unit.
    #[inline]
    pub fn update(&mut self, symbol: usize, p: u32, bit: u32) {
        let s = p.min(4095);
        let i = (symbol >> APM_ROW_SHIFT) * APM_BUCKETS + (s >> 7) as usize;
        let w = (s & 127) as i32;
        let target = if bit == 0 { 4095 } else { 0 };
        let a = self.c[i] as i32;
        let d = self.c[i + 1] as i32;
        let na = a + (((target - a) * (128 - w)) >> APM_SHIFT);
        let nd = d + (((target - d) * w) >> APM_SHIFT);
        self.c[i] = na.clamp(0, 4095) as u16;
        self.c[i + 1] = nd.clamp(0, 4095) as u16;
    }
}

impl Default for Apm {
    fn default() -> Self {
        Self::new()
    }
}

/// One literal through the probability-domain mixture, with the input count a
/// compile-time constant.
///
/// `N = 2` never touches `m3`: the third model is not part of the blend, so its
/// load and bounds check were pure cost - eight times per literal, for every
/// literal in the stream. The three models are `&mut [Prob; LIT_SIZE]` rather than
/// slices so the per-bit index (`symbol < 0x100`) is provably in range and the
/// bounds check leaves the loop as well.
pub(crate) fn encode_literal_pmix<const N: usize, const SSE: bool>(
    rc: &mut RangeEncoder<'_>,
    m1: &mut [Prob; LIT_SIZE],
    m2: &mut [Prob; LIT_SIZE],
    m3: &mut [Prob; LIT_SIZE],
    mx: &mut ProbMix,
    apm: &mut Apm,
    byte: u8,
) {
    let mut symbol: usize = 1;
    for i in (0..8).rev() {
        let bit = ((byte >> i) & 1) as u32;
        let p1 = m1[symbol] as u32;
        let p2 = m2[symbol] as u32;
        if N == 3 {
            let p3 = m3[symbol] as u32;
            let p = mx.blend3(symbol, p1, p2, p3);
            let q = if SSE { apm.predict(symbol, p) } else { p };
            rc.encode_bit_prob(q, bit);
            if SSE {
                apm.update(symbol, p, bit);
            }
            update_prob(&mut m3[symbol], bit);
            mx.learn3(symbol, bit, p, p1, p2, p3);
        } else {
            let p = mx.blend2(symbol, p1, p2);
            let q = if SSE { apm.predict(symbol, p) } else { p };
            rc.encode_bit_prob(q, bit);
            if SSE {
                apm.update(symbol, p, bit);
            }
            mx.learn2(symbol, bit, p, p1, p2);
        }
        update_prob(&mut m1[symbol], bit);
        update_prob(&mut m2[symbol], bit);
        symbol = (symbol << 1) | bit as usize;
    }
}

/// Decoder counterpart of [`encode_literal_pmix`].
/// Decoder counterpart of [`encode_literal_pmix`], specialized the same way.
pub(crate) fn decode_literal_pmix<const N: usize, const SSE: bool>(
    rc: &mut RangeDecoder<'_>,
    m1: &mut [Prob; LIT_SIZE],
    m2: &mut [Prob; LIT_SIZE],
    m3: &mut [Prob; LIT_SIZE],
    mx: &mut ProbMix,
    apm: &mut Apm,
) -> u8 {
    let mut symbol: usize = 1;
    while symbol < 0x100 {
        let p1 = m1[symbol] as u32;
        let p2 = m2[symbol] as u32;
        let bit;
        if N == 3 {
            let p3 = m3[symbol] as u32;
            let p = mx.blend3(symbol, p1, p2, p3);
            let q = if SSE { apm.predict(symbol, p) } else { p };
            bit = rc.decode_bit_prob(q);
            if SSE {
                apm.update(symbol, p, bit);
            }
            update_prob(&mut m3[symbol], bit);
            mx.learn3(symbol, bit, p, p1, p2, p3);
        } else {
            let p = mx.blend2(symbol, p1, p2);
            let q = if SSE { apm.predict(symbol, p) } else { p };
            bit = rc.decode_bit_prob(q);
            if SSE {
                apm.update(symbol, p, bit);
            }
            mx.learn2(symbol, bit, p, p1, p2);
        }
        update_prob(&mut m1[symbol], bit);
        update_prob(&mut m2[symbol], bit);
        symbol = (symbol << 1) | bit as usize;
    }
    (symbol & 0xFF) as u8
}

pub fn price_literal(probs: &[Prob], match_byte: Option<u8>, byte: u8) -> u32 {
    let p = prices();
    let mut symbol: usize = 1;
    let mut total = 0;
    match match_byte {
        None => {
            for i in (0..8).rev() {
                let bit = ((byte >> i) & 1) as u32;
                total += p.price(probs[symbol], bit);
                symbol = (symbol << 1) | bit as usize;
            }
        }
        Some(mb) => {
            let mut matched = true;
            for i in (0..8).rev() {
                let match_bit = ((mb >> i) & 1) as usize;
                let bit = ((byte >> i) & 1) as u32;
                if matched {
                    let off = ((1 + match_bit) << 8) + symbol;
                    total += p.price(probs[off], bit);
                    if bit as usize != match_bit {
                        matched = false;
                    }
                } else {
                    total += p.price(probs[symbol], bit);
                }
                symbol = (symbol << 1) | bit as usize;
            }
        }
    }
    total
}

/// Price of one literal through the historical two-table `mix` coder
/// ([`encode_literal_mixed`]).
///
/// The blend is the *sum* of two 11-bit probabilities - the same event's
/// probability on the 12-bit scale the range coder takes, since `PROB_TOTAL` is
/// 2048 and the mixture is coded on 4096 - so the blend and its price collapse
/// into one bucket index and one load ([`Prices::price12_sum`]). It used to spend
/// three clamps and a select per coded bit on values only the ends can
/// distinguish.
///
/// This is the two-table lane: `LzParams::balanced()` (`src/lz/mod.rs`), which
/// the dictionary path uses, and nothing that `--profile balanced` ships. That
/// profile runs `codec::lz_balanced()`, whose `lit_mix`/`lit_sse` flags select
/// [`price_literal_pmix`] with three inputs and the APM, so the fold above buys
/// that lane nothing. What both lanes get from here is the row type.
///
/// The rows are `&[Prob; LIT_SIZE]` rather than slices, so the per-bit index
/// (`symbol < 0x100`) is provably in range and the bounds check leaves the loop -
/// the same reason [`encode_literal_pmix`] takes arrays.
pub fn price_literal_mixed(m1: &[Prob; LIT_SIZE], m2: &[Prob; LIT_SIZE], byte: u8) -> u32 {
    let p = prices();
    let mut symbol: usize = 1;
    let mut total = 0;
    for i in (0..8).rev() {
        let bit = ((byte >> i) & 1) as u32;
        let s = m1[symbol] as u32 + m2[symbol] as u32;
        total += p.price12_sum(s, bit);
        symbol = (symbol << 1) | bit as usize;
    }
    total
}

/// Price of one literal through the mixture the coder actually emits.
///
/// [`encode_literal_pmix`] blends `N` literal tables in the probability domain and
/// optionally refines the blend through the APM. This is the same arithmetic with a
/// price lookup instead of a range-coder call, so an optimal parser can price the
/// literal the decoder will decode rather than one of its inputs. The tables, the
/// mixer and the APM are read-only here, exactly as the per-chunk snapshot reads
/// them: the chunk this prices is encoded after the parse.
pub fn price_literal_pmix<const N: usize>(
    m1: &[Prob; LIT_SIZE],
    m2: &[Prob; LIT_SIZE],
    m3: &[Prob; LIT_SIZE],
    pmix: &ProbMix,
    apm: Option<&Apm>,
    byte: u8,
) -> u32 {
    let p = prices();
    let mut symbol: usize = 1;
    let mut total = 0;
    for i in (0..8).rev() {
        let bit = ((byte >> i) & 1) as u32;
        let (a, b, c) = (m1[symbol] as u32, m2[symbol] as u32, m3[symbol] as u32);
        let blended = if N == 3 {
            pmix.blend3(symbol, a, b, c)
        } else {
            pmix.blend2(symbol, a, b)
        };
        let q = match apm {
            Some(apm) => apm.predict(symbol, blended),
            None => blended,
        };
        total += p.price12(q, bit);
        symbol = (symbol << 1) | bit as usize;
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_machine_matches_published_lzma_transitions() {
        // LZMA's state table, as documented in the SDK's LzmaDec.c.
        assert_eq!(state_update_char(0), 0);
        assert_eq!(state_update_char(7), 4);
        assert_eq!(state_update_char(10), 4);
        assert_eq!(state_update_match(0), 7);
        assert_eq!(state_update_match(7), 10);
        assert_eq!(state_update_rep(0), 8);
        assert_eq!(state_update_rep(7), 11);
        assert_eq!(state_update_short_rep(3), 9);
        assert_eq!(state_update_short_rep(11), 11);
    }

    #[test]
    fn dist_slots_roundtrip() {
        for dist in [
            0u32,
            1,
            2,
            3,
            4,
            5,
            7,
            8,
            15,
            16,
            1000,
            1 << 20,
            (1 << 27) - 1,
        ] {
            let slot = dist_slot(dist);
            assert!(slot < DIST_SLOTS as u32, "dist {dist} slot {slot}");
            if dist < 4 {
                assert_eq!(slot, dist);
            } else {
                let num_direct = (slot >> 1) - 1;
                let base = (2 | (slot & 1)) << num_direct;
                assert!(
                    dist >= base && dist < base + (1 << num_direct),
                    "dist {dist} slot {slot}"
                );
            }
        }
    }

    #[test]
    fn position_bits_compose_the_context_lzma2_way() {
        // lp == 0 must reproduce the historical offset exactly: the position may not
        // leak into the context of an archive that declares no position bits.
        let plain = LzModels::with_lit_ctx_bits(6);
        for prev in [0u8, 1, 0x5A, 0xFF] {
            for pos in [0usize, 1, 7, 1000] {
                assert_eq!(plain.lit_offset_at(prev, pos), plain.lit_offset(prev));
            }
        }
        // With lp = 2 the low two position bits are the *high* part of the context and
        // the top six bits of the previous byte are the low part, so a new position
        // bit steps the offset by `1 << lc` contexts, not by one.
        let lp2 = LzModels::with_lit_ctx_bits_lp(6, 2);
        let prev_ctx = (0xABu32 >> 2) as usize;
        for pos in 0..4usize {
            let want = (((pos as u32) << 6) | prev_ctx as u32) as usize * LIT_SIZE;
            assert_eq!(lp2.lit_offset_at(0xAB, pos), want, "pos {pos}");
        }
        assert_eq!(
            lp2.lit_offset_at(0xAB, 4),
            lp2.lit_offset_at(0xAB, 0),
            "position wraps at 1 << lp"
        );
        // And the table is big enough for every context it can produce.
        assert_eq!(lp2.lit.len(), LIT_SIZE << 8);
        for pos in 0..16usize {
            assert!(lp2.lit_offset_at(0xFF, pos) + LIT_SIZE <= lp2.lit.len());
        }
    }

    #[test]
    fn literal_roundtrip_with_and_without_match_byte() {
        let probs = vec![PROB_INIT; LIT_SIZE];
        for &mb in &[None, Some(0x00u8), Some(0xFF), Some(0x5A)] {
            for byte in [0x00u8, 0xFF, 0x5A, 0xA5, 0x01] {
                let mut out = Vec::new();
                {
                    let mut p = probs.clone();
                    let mut enc = RangeEncoder::new(&mut out);
                    for _ in 0..3 {
                        encode_literal(&mut enc, &mut p, mb, byte);
                    }
                    enc.finish();
                }
                let mut p = probs.clone();
                let mut dec = RangeDecoder::new(&out).unwrap();
                for _ in 0..3 {
                    assert_eq!(decode_literal(&mut dec, &mut p, mb), byte);
                }
            }
        }
    }

    #[test]
    fn apm_is_the_identity_until_it_learns() {
        let mut apm = Apm::new();
        // A cold row must reproduce the mixture exactly: the stage can only improve on
        // the primary model, never shift it.
        for p in [1u32, 37, 512, 2047, 2048, 3000, 4095] {
            for symbol in [1usize, 3, 127, 255] {
                let q = apm.predict(symbol, p);
                // Exact, except at the very top: the last cell is clamped to 4095, so
                // the interpolation there loses one unit and nothing else.
                assert!(
                    q == p.min(4095) || q + 1 == p.min(4095),
                    "identity at {p}: {q}"
                );
            }
        }
        // Learned cells move toward the coded bit and stay inside the 12-bit range.
        let symbol = 5usize;
        let p = 2048u32;
        for _ in 0..2000 {
            let q = apm.predict(symbol, p);
            assert!(q >= 1 && q <= 4095, "prediction out of range: {q}");
            apm.update(symbol, p, 0);
        }
        assert!(
            apm.predict(symbol, p) > 3900,
            "a row that only sees zero bits must approach certainty: {}",
            apm.predict(symbol, p)
        );
        for _ in 0..2000 {
            apm.update(symbol, p, 1);
        }
        assert!(
            apm.predict(symbol, p) < 200,
            "and move back when the bit flips: {}",
            apm.predict(symbol, p)
        );
        // Rows are independent: learning one must not touch another.
        assert_eq!(apm.predict(symbol + 4, 2048), 2048);
    }

    #[test]
    fn len_and_dist_roundtrip() {
        let mut out = Vec::new();
        let lens = [2usize, 3, 9, 10, 17, 18, 100, 273];
        let dists = [0u32, 3, 4, 5, 300, 70_000, 1 << 22];
        {
            let mut lm = LenModel::new();
            let mut dm = DistModel::new();
            let mut enc = RangeEncoder::new(&mut out);
            for &l in &lens {
                encode_len(&mut enc, &mut lm, 0, l);
            }
            for &d in &dists {
                encode_dist(&mut enc, &mut dm, d);
            }
            enc.finish();
        }
        let mut lm = LenModel::new();
        let mut dm = DistModel::new();
        let mut dec = RangeDecoder::new(&out).unwrap();
        for &l in &lens {
            assert_eq!(decode_len(&mut dec, &mut lm, 0), l);
        }
        for &d in &dists {
            assert_eq!(decode_dist(&mut dec, &mut dm), d);
        }
    }

    /// The mixture price must *degenerate* to the single-table price when the
    /// mixer gives all its weight to that table: otherwise the parser is pricing a
    /// coder it does not run. `blend2` with `w1 = 256` is exactly `p << 1`, and
    /// `price12(p << 1) == price(p)` because the two scales differ by the bucket
    /// width, so this is an identity, not a tolerance.
    #[test]
    fn mixture_price_degenerates_to_the_table_it_reduces_to() {
        let mut m = vec![PROB_INIT; LIT_SIZE];
        for (i, p) in m.iter_mut().enumerate() {
            *p = 200 + ((i * 37) % 1600) as u16;
        }
        let byte = 0xA5;
        let row: &[Prob; LIT_SIZE] = m.as_slice().try_into().expect("one row");
        let single = price_literal(&m, None, byte);
        let mut pm = ProbMix::new(JOINT_CTXS, 2);
        for ctx in 0..JOINT_CTXS {
            pm.w[ctx] = 256;
        }
        assert_eq!(
            price_literal_pmix::<2>(row, row, row, &pm, None, byte),
            single
        );
        // A fresh APM is the identity until it learns (`apm_is_the_identity_until_
        // it_learns`), so including it cannot move the price either.
        let apm = Apm::new();
        assert_eq!(
            price_literal_pmix::<2>(row, row, row, &pm, Some(&apm), byte),
            single
        );
    }

    /// ...and it must *use* the further tables: with a uniform order-1 table and a
    /// skewed order-2 one, the blend the coder emits is not the price of `lit`, so a
    /// parser reading only `lit` is pricing the wrong distribution.
    #[test]
    fn mixture_price_sees_the_tables_the_single_table_price_cannot() {
        let m1 = vec![PROB_INIT; LIT_SIZE];
        let mut m2 = vec![PROB_INIT; LIT_SIZE];
        for (i, p) in m2.iter_mut().enumerate() {
            *p = if i % 3 == 0 { 300 } else { 1800 };
        }
        let byte = 0x3C;
        let row1: &[Prob; LIT_SIZE] = m1.as_slice().try_into().expect("one row");
        let row2: &[Prob; LIT_SIZE] = m2.as_slice().try_into().expect("one row");
        let single = price_literal(&m1, None, byte);
        let pm = ProbMix::new(JOINT_CTXS, 2);
        let mixed = price_literal_pmix::<2>(row1, row2, row1, &pm, None, byte);
        assert_ne!(
            single, mixed,
            "the blended price ignored the order-2 table: {single} == {mixed}"
        );
    }

    /// The parse's literal price, against the arithmetic it is a shortcut for,
    /// spelled out bit by bit: `mix` the two counts, clamp to the coder's 12-bit
    /// scale, then [`Prices::price12`]. The parse may not be cheaper *and*
    /// different - a price that moves one comparison moves the archive - so this
    /// compares whole 8-bit prices over tables that exercise both ends of the
    /// probability range and every tree node.
    #[test]
    fn blended_literal_price_is_the_coder_it_prices() {
        let mut m1 = vec![PROB_INIT; LIT_SIZE];
        let mut m2 = vec![PROB_INIT; LIT_SIZE];
        for i in 0..LIT_SIZE {
            m1[i] = (1 + (i * 7919) % 2047) as u16;
            m2[i] = (1 + (i * 104_729) % 2047) as u16;
        }
        // the ends: a table certain of 0 and one certain of 1, where every clamp
        // in the folded index has to agree with the three it replaced.
        m1[1] = 0;
        m2[1] = PROB_TOTAL as u16;
        m1[2] = PROB_TOTAL as u16;
        m2[2] = 0;
        let row1: &[Prob; LIT_SIZE] = m1.as_slice().try_into().expect("one row");
        let row2: &[Prob; LIT_SIZE] = m2.as_slice().try_into().expect("one row");
        let p = prices();
        for byte in 0..=255u8 {
            let mut want = 0;
            let mut symbol = 1usize;
            for i in (0..8).rev() {
                let bit = ((byte >> i) & 1) as u32;
                want += p.price12(mix(row1[symbol] as u32, row2[symbol] as u32), bit);
                symbol = (symbol << 1) | bit as usize;
            }
            assert_eq!(
                price_literal_mixed(row1, row2, byte),
                want,
                "byte {byte:#04x}: the priced literal is not the blended one"
            );
        }
    }

    #[test]
    fn prices_prefer_likely_symbols() {
        let lm = LenModel::new();
        // Uniform models: all lengths cost the same; ordering sanity only.
        assert_eq!(price_len(&lm, 0, 5), price_len(&lm, 0, 6));
        let dm = DistModel::new();
        assert!(price_dist(&dm, 0, 0) < price_dist(&dm, 1 << 20, 0));
        assert!(price_dist(&dm, 1 << 20, 0) < price_dist(&dm, 1 << 20, 64));
    }

    /// The bias is one addition, on the branch that codes direct bits, and nothing else.
    ///
    /// That is the whole contract `LzParams::dist_price_bias` relies on: 0 is the
    /// coder's own term, 64 is the historical four-bit over-charge, and the two
    /// differ by exactly 64 price units at every distance past 128 bytes. A bias
    /// that leaked into the *short* branch would silently reprice small offsets,
    /// which is the one thing `balanced`'s round-5 grid did not sweep.
    #[test]
    fn the_distance_bias_is_exactly_additive_from_128_bytes() {
        let dm = DistModel::new();
        for dist in [129u32, 255, 256, 1 << 12, 1 << 20, (1 << 25) + 7] {
            assert_eq!(
                price_dist(&dm, dist, 64) - price_dist(&dm, dist, 0),
                64,
                "distance {dist}: the bias is not one addition"
            );
        }
        // The short branch (`slot < DIST_MODEL_END`, distance < 128) has no direct
        // bits, so no bias may reach it.
        for dist in [0u32, 1, 4, 64, 127] {
            assert_eq!(
                price_dist(&dm, dist, 64),
                price_dist(&dm, dist, 0),
                "distance {dist}: the bias reached a distance that codes no direct bits"
            );
        }
    }
}
