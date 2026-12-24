// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! The PAQ-class model: few strong contexts, indirect estimation, learned
//! refinement.
//!
//! Every shipped lane in [`crate::cm`] feeds a *direct* probability counter per
//! context and lets the mixer weigh them. This module is the other architecture,
//! the one `lpaq`/`zpaq` use and the reason a five-context model there beats an
//! eighteen-context model here (`the measurement log` section 26): a context remembers
//! *which bit history* it is in, a per-context `StateMap` turns that state into a
//! probability, an `ISSE` refines it against the previous stage in the stretch
//! domain under two learned weights, and only then does a logistic mixer combine
//! the stages.
//!
//! Lineage, and what is deliberately faithful to it:
//!
//! * `StateMap`, `ISSE`, the mixer update and the APM chain follow M. Mahoney's
//!   `lpaq1` (2007) and "Adaptive Weighting of Context Models for Lossless Data
//!   Compression" (2005): the state map learns at `1/(2n+3)` with `n` the state's
//!   bit count, and `ISSE` mixes `stretch(p_icm)` with `stretch(p_prev)`.
//! * The context set is `zpaq`'s text shape (`-m4`/`-m5`): orders 1, 2, 3, 4, 6 and
//!   a word context, plus a match model - the shape being measured against.
//! * A slot is one byte holding `(n0 << 4) | n1` capped at 15 each, which is
//!   `zpaq`'s ICM slot layout; once a count fills, the opposite count halves, so a
//!   context can forget a stale history instead of averaging over it forever.
//!
//! Encode and decode share one loop ([`code_into`]) that takes a [`Coder`]:
//! encoding hands the bit in, decoding reads it out. Every bit of model state is
//! therefore updated by the same code on both sides, which is a correctness
//! property rather than a style choice.

use crate::cm::{tables, P_MAX};
use crate::error::{Error, Result};
use crate::rc::{RangeDecoder, RangeEncoder};

/// Method byte for a PAQ-class payload: `[50][uvar mem_bits][uvar raw_len][stream]`.
///
/// Frozen once written: a decoder that meets 50 decodes it exactly this way, so
/// any model change needs a new byte, as with every method in `cm`.
pub const METHOD_PQ: u8 = 50;
/// PAQ-class payload **primed with the previous block's raw bytes** (method 54).
///
/// `[54][uvar mem_bits][uvar raw_len][uvar dict_len][stream]`. Before coding its first byte the model is
/// fed the predecessor's bytes exactly as if they had been coded - the same tables, the
/// same state maps, the same match models - and the coder is not touched, so the prefix
/// costs decode time and not one bit of payload. This is the one thing `zpaq -m5` gets for
/// free and CAT does not: a single model over the whole input instead of a reset every
/// block. It is the counterpart of `crate::cm`'s `METHOD_CM_DICT`, carried in the block
/// flag the container already has, so the decoder walks the same history chain the LZ
/// dictionary method does.
///
/// A reader that does not know 54 refuses the payload instead of decoding it unprimed.
pub const METHOD_PQ_PRIMED: u8 = 54;

/// The most history a primed payload trains on, taken from the end of the predecessor.
///
/// The gain keeps growing with the tail (`enwik8`, 2 MiB block: cold 502,315 B, 4 MiB
/// tail 464,666 B, 8 MiB tail 457,700 B) and so does the cost, which is one full model
/// pass over the tail at decode time. Sixteen MiB is where the CM lane's own prime tail
/// already sits, so both candidates look at the same history.
pub const PQ_PRIME_TAIL_MAX: usize = 16 << 20;

/// Byte orders the model keeps, `zpaq -m4`'s text set.
const ORDERS: [usize; 5] = [1, 2, 3, 4, 6];
/// Contexts: the orders, two word contexts and order-0.
///
/// A sparse context (bytes at distance 2, 3, 4) was measured here and dropped: 4.126
/// against 4.128 on the text slice, for 0.5 % more time. Adding *orders* was worse
/// still (8 and 12 gave 3.937 against 3.981), so what earns a context in this lane is
/// information the orders cannot see, not more of the same.
const NCTX: usize = ORDERS.len() + 3;
/// Mixer inputs: one per context, both match inputs and a bias.
const NINPUTS: usize = NCTX + 3;
/// Mixer weight sets, selected per bit by `sel`. Named because `declared_bytes` charges
/// this table and the two must not drift.
const MIX_SETS: usize = 2048;
/// Counts above this sum are halved on the next update: the nonstationary rule that
/// lets a context forget evidence that has stopped predicting (`zpaq` calls the same
/// idea a discount, `lpaq` bakes it into its state table).
const LIMIT: u32 = 40;
/// States a slot can hold, as `((n0 * (LIMIT+1) + n1) << 3) | last_three_bits`.
///
/// The pair alone collapses "010" and "110" into one state and then reads as order-1
/// evidence; the last bit is the cheapest part of the bit history that separates them,
/// and the sum cap is what keeps the state set finite (882 values) instead of growing
/// without bound as a context is visited.
const NSTATES: usize = (((LIMIT + 1) * (LIMIT + 1)) * 16) as usize;
/// Adapting probability, 22 bits, shared by `StateMap` and `ISSE`.
type Prob22 = i32;

/// One adaptive probability per state, in `lpaq1`'s form: the entry carries its own
/// visit count, and the learning rate is `1/(n+2)` up to [`SM_LIMIT`] visits.
///
/// The count must live here rather than in the slot: a slot count saturates at 15, so
/// a map driven by it can never learn slower than 1/17 and never converges on a
/// frequent context. Measured with the slot count instead: 3.055 against 4.292 (the
/// shipped V11 lane) on a 2 MiB text slice - the whole of the first version's deficit.
/// Visits after which a state map stops slowing down.
const SM_LIMIT: u32 = 1023;

/// Learning-rate shifts, swept on an 8 MiB text slice (see `the measurement log`
/// section 27). The mixer step is `err*x >> MIX_SHIFT`, the refinement's
/// `err*x >> ISSE_SHIFT`; slower than these loses 1-2 % of ratio, faster loses more.
const MIX_SHIFT: u32 = 12;
const ISSE_SHIFT: u32 = 17;

#[inline]
fn sm_p(t: &[u32], cx: usize) -> u32 {
    // The entry holds a 22-bit probability above the count, so the 12-bit domain the
    // coder and `stretch` use is two shifts down, not one.
    ((t[cx] >> 20) as u32).clamp(1, P_MAX - 1)
}

#[inline]
fn sm_update(t: &mut [u32], cx: usize, bit: u32) {
    let v = t[cx];
    let mut p = (v >> 10) as i32;
    let mut n = v & 1023;
    if n < SM_LIMIT {
        n += 1;
    }
    let target: Prob22 = if bit == 1 { 1 << 22 } else { 0 };
    p += ((((target - p) as i64) * (65536 / (n as i64 + 2))) >> 16) as i32;
    t[cx] = ((p.clamp(0, (1 << 22) - 1) as u32) << 10) | n;
}

/// Indirect refinement of one stage against the previous (`lpaq1`'s ISSE): two
/// learned weights on `stretch(p_stage)` and `stretch(p_prev)`, per context.
///
/// `w` is `16.16` fixed point and starts at "copy the stage, ignore the previous
/// stage", so an untrained ISSE is an identity and can only be taught otherwise.
struct Isse {
    w: Vec<i32>,
}

impl Isse {
    fn new(sets: usize) -> Self {
        let mut w = Vec::with_capacity(sets * 2);
        for _ in 0..sets {
            w.push(1 << 16);
            w.push(0);
        }
        Isse { w }
    }

    #[inline]
    fn p(&self, cx: usize, x_stage: i32, x_prev: i32) -> u32 {
        // `w` is clamped to +-2^20 and a stretch to +-2047, so *one* product already
        // sits at 2.1e9 - 99.95 % of `i32::MAX` - and the sum of two same-signed
        // products overflows it. In debug that panics inside the decoder; in release
        // it wraps and silently destroys the top of the weight range. `Mixer::p`
        // accumulates the same shape in `i64`, which is the fix this was missing.
        let dot = (((self.w[cx * 2] as i64) * x_stage as i64)
            + ((self.w[cx * 2 + 1] as i64) * x_prev as i64))
            >> 16;
        tables().squash(dot.clamp(i32::MIN as i64, i32::MAX as i64) as i32)
    }

    #[inline]
    fn update(&mut self, cx: usize, x_stage: i32, x_prev: i32, p: u32, bit: u32) {
        let err = ((bit as i32) << 12) - (p as i32);
        self.w[cx * 2] =
            (self.w[cx * 2] + ((err * x_stage) >> ISSE_SHIFT)).clamp(-(1 << 20), 1 << 20);
        self.w[cx * 2 + 1] =
            (self.w[cx * 2 + 1] + ((err * x_prev) >> ISSE_SHIFT)).clamp(-(1 << 20), 1 << 20);
    }
}

/// Logistic mixer over stretch-domain inputs with weight sets selected by a small
/// context, as in `lpaq`: `p = squash(sum(w[i] * x[i]) >> 16)`.
struct Mixer {
    w: Vec<i32>,
    inputs: Vec<i32>,
    n: usize,
    base: usize,
}

impl Mixer {
    fn new(n: usize, sets: usize) -> Self {
        Mixer {
            w: vec![1 << 14; n * sets],
            inputs: Vec::with_capacity(n),
            n,
            base: 0,
        }
    }

    #[inline]
    fn add(&mut self, x: i32) {
        if self.inputs.len() < self.n {
            self.inputs.push(x);
        }
    }

    #[inline]
    fn p(&mut self, sel: usize) -> u32 {
        let sets = self.w.len() / self.n;
        self.base = (sel % sets) * self.n;
        let mut dot: i64 = 0;
        for (i, &x) in self.inputs.iter().enumerate() {
            dot += (self.w[self.base + i] as i64) * (x as i64);
        }
        tables().squash((dot >> 16) as i32)
    }

    #[inline]
    fn update(&mut self, bit: u32, p: u32) {
        let err = ((bit as i32) << 12) - (p as i32);
        for i in 0..self.inputs.len() {
            let step = ((err as i64 * self.inputs[i] as i64) >> MIX_SHIFT) as i32;
            self.w[self.base + i] = (self.w[self.base + i] + step).clamp(-(1 << 22), 1 << 22);
        }
        self.inputs.clear();
    }
}

/// `lpaq`'s match model: a hash of the last six bytes finds the most recent
/// position with the same history, the byte that followed it is the prediction and
/// the verified match length is the confidence. This is how one input carries a
/// long repeat that a counter table would have to relearn bit by bit.
struct MatchModel {
    ht: Vec<u32>,
    mask: usize,
    /// Bytes hashed to look up a candidate: 6 finds short repeats, 12 only long ones,
    /// and the second is worth its own mixer input because it is wrong far less often.
    order: usize,
    ptr: usize,
    len: u32,
    expected: u8,
    bitpos: u32,
}

impl MatchModel {
    fn new(bits: u32, order: usize) -> Self {
        let n = 1usize << bits;
        MatchModel {
            ht: vec![0; n],
            mask: n - 1,
            order,
            ptr: 0,
            len: 0,
            expected: 0,
            bitpos: 0,
        }
    }

    fn hash(&self, data: &[u8], pos: usize) -> usize {
        let mut h: u64 = (self.order as u64).wrapping_mul(0x2545_F491_4F6C_DD1D);
        for i in 0..self.order {
            h = h.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (data[pos - i - 1] as u64 + 1);
        }
        (h >> 20) as usize
    }

    /// Called at every byte boundary: resolve the byte that just finished, then
    /// look for a match for the one starting at `pos`.
    fn new_byte(&mut self, data: &[u8], pos: usize) {
        self.bitpos = 0;
        if self.len > 0 {
            if pos > 0 && data[pos - 1] == self.expected {
                self.ptr += 1;
                self.len += 1;
            } else {
                self.len = 0;
            }
        }
        if self.len == 0 && pos >= self.order {
            let h = self.hash(data, pos) & self.mask;
            let cand = self.ht[h] as usize;
            self.ht[h] = pos as u32;
            if cand > 0 && cand < pos {
                // Verify backwards: the longer the verified run, the more the
                // prediction is worth. Capped so one long repeat cannot monopolise
                // the search.
                let mut l = 0u32;
                while (l as usize) < 40
                    && cand > l as usize
                    && pos > l as usize
                    && data[cand - 1 - l as usize] == data[pos - 1 - l as usize]
                {
                    l += 1;
                }
                if l >= 6 {
                    self.ptr = cand;
                    self.len = l;
                }
            }
        }
        if self.len > 0 {
            match data.get(self.ptr) {
                Some(&b) => self.expected = b,
                None => self.len = 0,
            }
        }
    }

    /// Stretch-domain input for the current bit; zero when no match is live.
    #[inline]
    fn predict(&self) -> i32 {
        if self.len == 0 || self.bitpos >= 8 {
            return 0;
        }
        let bit = (self.expected >> (7 - self.bitpos)) & 1;
        let strength = (self.len.min(32) as i32) * 64;
        if bit == 1 {
            strength
        } else {
            -strength
        }
    }

    #[inline]
    fn update(&mut self, bit: u32) {
        if self.len == 0 {
            return;
        }
        let bit_now = ((self.expected >> (7 - self.bitpos)) & 1) as u32;
        if bit_now != bit {
            self.len = 0;
        }
        self.bitpos += 1;
    }
}

/// All model state for one payload.
struct Pq {
    /// The per-context prediction maps, flattened for the same reason as the blocks:
    /// `ctx * NSTATES + state` is one address calculation, not two loads.
    sm: Vec<u32>,
    isse: Isse,
    mix: Mixer,
    /// `n` slots laid out as blocks of 16, one block per (context hash, nibble), with one
    /// check byte per block. The nibble's own path indexes inside the block, so the per-bit
    /// cost is an add instead of a hash and a probe; the check byte is 1/16 of a byte per
    /// slot instead of the 2 bytes that made the earlier tagged-bucket attempt lose more to
    /// footprint than it gained (section 27).
    /// One allocation for all contexts, addressed as `ctx * per + idx`. A vector of
    /// vectors costs two dependent loads per context per bit just to find the table
    /// (section 35); a stride costs one multiply that the compiler folds into the
    /// addressing. `per` is the context's slot count and `per_tag` its block count.
    blocks: Vec<u16>,
    tags: Vec<u8>,
    per: usize,
    per_tag: usize,
    mask: usize,
    mm: MatchModel,
    mm2: MatchModel,
    /// Per-byte context hashes, refreshed at every byte boundary.
    base: [usize; NCTX],
    /// The byte being coded, with a leading 1 (1..=255).
    c0: u32,
    /// Per-bit state: the slot index, the state, and the probabilities the update
    /// pass must see again, so predict and update cannot disagree.
    idx: [usize; NCTX],
    /// Chosen block base and its check byte for each context, refreshed at the nibble
    /// boundary; `hit` records whether the block was already ours.
    blk: [usize; NCTX],
    tag: [u8; NCTX],
    hit: [bool; NCTX],
    /// Partial path inside the current nibble, 1..=15.
    path: usize,
    p_sm: [u32; NCTX],
    x_sm: [i32; NCTX],
    p_is: [u32; NCTX],
    x_is: [i32; NCTX],
    sel: usize,
    /// The mixer's own output, which is what trains its weights.
    p_mix: u32,
    p_final: u32,
}

impl Pq {
    fn new(mem_bits: u32) -> Self {
        let per = (1usize << mem_bits) / NCTX;
        let bits = (per.max(1 << 12)).next_power_of_two().trailing_zeros() as usize;
        let n = 1usize << bits;
        Pq {
            sm: vec![(1 << 21) << 10; NSTATES * NCTX],
            // One weight pair per (context, bit position): a shared set averages the
            // refinement over orders, which is the one thing an ISSE must not do.
            isse: Isse::new(NCTX * 256),
            mix: Mixer::new(NINPUTS, MIX_SETS),
            blocks: vec![0u16; n * NCTX],
            tags: vec![0u8; (n / 16).max(1) * NCTX],
            per: n,
            per_tag: n / 16,
            mask: (n / 16).max(1) - 1,
            mm: MatchModel::new(mem_bits.min(20), 6),
            mm2: MatchModel::new(mem_bits.min(20), 12),
            base: [0; NCTX],
            c0: 1,
            idx: [0; NCTX],
            blk: [0; NCTX],
            tag: [0; NCTX],
            hit: [false; NCTX],
            path: 1,
            p_sm: [P_MAX / 2; NCTX],
            x_sm: [0; NCTX],
            p_is: [P_MAX / 2; NCTX],
            x_is: [0; NCTX],
            sel: 0,
            p_mix: P_MAX / 2,
            p_final: P_MAX / 2,
        }
    }

    /// Recompute each context's 16-slot block for the nibble starting now.
    #[inline]
    fn new_nibble(&mut self, nib: u64) {
        self.path = 1;
        for ctx in 0..NCTX {
            let h = (self.base[ctx] as u64).wrapping_add(nib.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let h = h.wrapping_mul(0x2545_F491_4F6C_DD1D);
            // Two candidate blocks, as `zpaq` gives each hash a pair of slots: without a
            // second chance a collision evicts a live context every time.
            let t = ((h >> 56) as u8) | 1;
            let b0 = (((h >> 20) as usize) & self.mask) * 16;
            let b1 = (((h >> 36) as usize) & self.mask) * 16;
            let (blk, hit) = if self.tags[ctx * self.per_tag + b0 / 16] == t {
                (b0, true)
            } else if self.tags[ctx * self.per_tag + b1 / 16] == t {
                (b1, true)
            } else {
                // Neither is ours: take the one whose state at this path is weaker, so a
                // spent context goes before a fresh one.
                let a = self.blocks[ctx * self.per + b0 + self.path.min(15)];
                let b = self.blocks[ctx * self.per + b1 + self.path.min(15)];
                let ca = ((a >> 5) & 15) + ((a >> 1) & 15);
                let cb = ((b >> 5) & 15) + ((b >> 1) & 15);
                (if ca <= cb { b0 } else { b1 }, false)
            };
            self.blk[ctx] = blk;
            self.tag[ctx] = t;
            self.hit[ctx] = hit;
        }
    }

    /// Refresh the per-byte context hashes for the byte starting at `pos`.
    fn new_byte(&mut self, data: &[u8], pos: usize) {
        self.c0 = 1;
        self.mm.new_byte(data, pos);
        self.mm2.new_byte(data, pos);
        for (i, &k) in ORDERS.iter().enumerate() {
            let mut h: u64 = (k as u64).wrapping_mul(0x2545_F491_4F6C_DD1D);
            for j in 0..k {
                let b = if pos > j { data[pos - j - 1] } else { 0 };
                h = h.wrapping_mul(0x100_0000_01B3) ^ (b as u64 + 1);
            }
            self.base[i] = (h >> 20) as usize;
        }
        // Word context: everything since the last non-alphanumeric byte.
        let mut h: u64 = 0x9E37_79B9;
        let mut j = 0usize;
        while j < 24 && pos > j {
            let b = data[pos - j - 1];
            if !b.is_ascii_alphanumeric() {
                break;
            }
            h = h.wrapping_mul(0x100_0000_01B3) ^ (b as u64);
            j += 1;
        }
        self.base[ORDERS.len()] = (h >> 20) as usize;
        // The word before this one, joined to the current word: "of the" and "in the"
        // are the same bytes to a 12-byte context only when the preceding words match.
        let mut h2: u64 = h.wrapping_mul(0x2545_F491_4F6C_DD1D);
        let mut k = j;
        while k < 48 && pos > k {
            let b = data[pos - k - 1];
            if !b.is_ascii_alphanumeric() {
                if h2 != 0 {
                    break;
                }
            } else {
                h2 = h2.wrapping_mul(0x100_0000_01B3) ^ (b as u64);
            }
            k += 1;
        }
        self.base[ORDERS.len() + 1] = (h2 >> 20) as usize;
        // Order-0: the bits of the byte in progress and nothing else, so its slot
        // index is derived from `c0` alone and `base` must stay zero.
        self.base[NCTX - 1] = 0;
    }
}

#[inline]
fn counts_of(state: u16) -> (u32, u32) {
    let pair = (state >> 4) as u32;
    (pair / (LIMIT + 1), pair % (LIMIT + 1))
}

#[inline]
fn state_id(n0: u32, n1: u32, last: u32) -> u16 {
    (((n0 * (LIMIT + 1) + n1) << 4) | last) as u16
}

#[inline]
fn next_state(state: u16, bit: u32) -> u16 {
    let (mut n0, mut n1) = counts_of(state);
    if bit == 1 {
        n1 += 1;
    } else {
        n0 += 1;
    }
    if n0 + n1 > LIMIT {
        // Discount both counts, never below one for the bit just seen.
        n0 = (n0 + 1) / 2;
        n1 = (n1 + 1) / 2;
    }
    // Keep the last four bits. The run structure inside a byte is what a count pair
    // cannot show: 1, 2, 3, 4 and 5 history bits measured 4.144 / 4.152 / 4.157 /
    // 4.160 / 4.162 on the text slice and 8.452 / 8.540 / 8.584 / 8.610 / 8.641 on csv,
    // so four is the last one that pays for itself (five costs 7 % more time for
    // 0.05 %). With four bits kept, the discount threshold was re-tuned: 16 4.146,
    // 24 4.160, 32 4.164, 40 4.165, 56 4.163, so `LIMIT` is 40.
    let rec = ((state & 15) << 1) | bit as u16;
    state_id(n0, n1, (rec & 15) as u32)
}

// ---------------------------------------------------------------- shared loop

/// One bit of the shared loop: encoding hands the bit in, decoding reads it out.
trait Coder {
    fn bit(&mut self, p_one: u32, bit: Option<u32>) -> Result<u32>;
}

struct Enc<'a, 'b> {
    rc: &'a mut RangeEncoder<'b>,
}

impl Coder for Enc<'_, '_> {
    #[inline]
    fn bit(&mut self, p_one: u32, bit: Option<u32>) -> Result<u32> {
        let b = bit.ok_or(Error::Corrupt("encoder without a bit"))?;
        self.rc.encode_bit_prob(P_MAX - p_one, b);
        Ok(b)
    }
}

struct Dec<'a, 'b> {
    rc: &'a mut RangeDecoder<'b>,
}

impl Coder for Dec<'_, '_> {
    #[inline]
    fn bit(&mut self, p_one: u32, _bit: Option<u32>) -> Result<u32> {
        Ok(self.rc.decode_bit_prob(P_MAX - p_one))
    }
}

/// Bytes of decoder memory a pq payload declares.
///
/// The reader bounds how many blocks it decodes at once by this figure, so a crafted
/// archive cannot ask for the table size times the thread count. A payload that cannot
/// be parsed reports the ceiling rather than zero, so a malformed prefix can only reduce
/// concurrency.
///
/// The figure covers the tables *and* the two block-sized buffers the model codes through
/// (`acc`, and the output vector those bytes are copied out of), which is why it needs the
/// header's raw length: a 64 MiB block holds 128 MiB beyond its tables, and a declaration
/// that ignored that ran the reader over budget on every large block. Header order is
/// `[50][mem][raw]` or `[54][mem][raw][dict]` (SPEC §5.1.4).
pub fn declared_memory(payload: &[u8]) -> u64 {
    let mut hpos = 1usize;
    let Ok(bits) = crate::varint::read_varint(payload, &mut hpos) else {
        return u64::MAX;
    };
    if !(16..=30).contains(&bits) {
        return u64::MAX;
    }
    let Ok(raw_len) = crate::varint::read_varint(payload, &mut hpos) else {
        return u64::MAX;
    };
    let dict_len = if payload.first() == Some(&METHOD_PQ_PRIMED) {
        match crate::varint::read_varint(payload, &mut hpos) {
            Ok(v) => v,
            // The reader hands in a 12-byte prefix and a primed header can be longer, so
            // an unparseable history length falls back to the priming ceiling instead of
            // to the ceiling of all numbers: over-charging costs concurrency, not safety.
            Err(_) => PQ_PRIME_TAIL_MAX as u64,
        }
    } else {
        0
    };
    declared_bytes(bits as u32, raw_len.saturating_add(dict_len))
}

/// What a model at `mem_bits` actually allocates to hold `held` raw bytes (the block plus
/// any history prefix), which is what the reader divides its budget by.
///
/// `Pq::new` rounds the per-context slot count *up* to a power of two, and at the
/// 2^30 ceiling that rounding doubles the table: `(2^30 / NCTX)` is already a power of
/// two only for some `NCTX`. Reporting `2^bits` understated the real figure by up to
/// 2.3x, so a crafted archive got that much more concurrency than the budget allows.
///
/// Three terms this function used to get wrong, all of them under-reporting: the state map
/// is `NSTATES * NCTX` **u32** entries (a 22-bit probability above a 10-bit count) and was
/// charged at two bytes each; the mixer's weight table was missing entirely; and the two
/// block-sized working vectors were not charged at all. The values here are pinned against
/// the real `Pq` fields by `declared_bytes_is_what_the_model_allocates`.
///
/// `pub(crate)` so the *writer's* charge (`codec::pq_block_memory`) prices the lane with
/// this function rather than a second copy of the arithmetic: one figure for the pool and
/// for the decoder's budget.
pub(crate) fn declared_bytes(mem_bits: u32, held: u64) -> u64 {
    let per = (1usize << mem_bits) / NCTX;
    let bits = (per.max(1 << 12)).next_power_of_two().trailing_zeros() as usize;
    let n = 1u64 << bits;
    let blocks = n * NCTX as u64 * 2; // u16 counters
    let tags = (n / 16).max(1) * NCTX as u64;
    let states = (NSTATES * NCTX) as u64 * 4; // u32, not u16
    let isse = NCTX as u64 * 256 * 2 * 4;
    let mix = (NINPUTS * MIX_SETS) as u64 * 4;
    let match_tables = 2 * (1u64 << mem_bits.min(20)) * 4;
    // `acc` (history for the contexts) and the decoded vector the payload is copied out of.
    let working = held.saturating_mul(2);
    blocks + tags + states + isse + mix + match_tables + working + 64 * 1024
}

/// Encode `data` with the PAQ-class model at `mem_bits` of context memory.
/// Encode `data` with the model primed on `dict` (method 54).
///
/// The prefix trains every table exactly as if its bytes had been coded, and the coder is
/// not called for them, so it costs decode time and not one bit of payload.
pub fn encode_block_primed(data: &[u8], mem_bits: u32, dict: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() / 3 + 64);
    if data.len() < 32 || dict.is_empty() {
        return encode_block(data, mem_bits);
    }
    crate::archive::progress::work_plan(data.len() as u64);
    // The caller hands in whatever history it has; the payload records how much of it was
    // used, exactly as the CM dictionary method does, so the decoder can take the same
    // suffix of the history *it* has instead of having to be handed an identical slice.
    let dict = &dict[dict.len().saturating_sub(PQ_PRIME_TAIL_MAX)..];
    out.push(METHOD_PQ_PRIMED);
    crate::varint::write_varint(&mut out, mem_bits as u64);
    crate::varint::write_varint(&mut out, data.len() as u64);
    crate::varint::write_varint(&mut out, dict.len() as u64);
    let mut body: Vec<u8> = Vec::with_capacity(data.len());
    let mut rc = RangeEncoder::new(&mut out);
    {
        let mut c = Enc { rc: &mut rc };
        let _ = code_into(
            data.len(),
            mem_bits,
            &mut c,
            &mut body,
            Some(data),
            Some(dict),
        );
    }
    rc.finish();
    out
}

pub fn encode_block(data: &[u8], mem_bits: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() / 3 + 64);
    if data.len() < 32 {
        out.push(crate::lz::METHOD_STORED);
        out.extend_from_slice(data);
        return out;
    }
    crate::archive::progress::work_plan(data.len() as u64);
    out.push(METHOD_PQ);
    crate::varint::write_varint(&mut out, mem_bits as u64);
    // The raw length travels in the payload, not only in the container header. The
    // range decoder zero-fills once it runs off the stream, so without this a decode
    // asked for one byte too many would happily produce it; with it, the model layer
    // rejects a mismatch instead of leaning on the container's digest.
    crate::varint::write_varint(&mut out, data.len() as u64);
    let mut body: Vec<u8> = Vec::with_capacity(data.len());
    let mut rc = RangeEncoder::new(&mut out);
    {
        let mut c = Enc { rc: &mut rc };
        let _ = code_into(data.len(), mem_bits, &mut c, &mut body, Some(data), None);
    }
    rc.finish();
    out
}

/// Decode a PAQ-class payload into `out`, which must grow by exactly `expected`.
pub fn decode_block(payload: &[u8], out: &mut Vec<u8>, expected: usize) -> Result<()> {
    decode_block_primed(payload, out, expected, None)
}

/// Decode a payload that may be primed by `dict` (method 54). Without a dictionary a
/// primed payload is a hard error: decoding it cold would produce different bytes.
pub fn decode_block_primed(
    payload: &[u8],
    out: &mut Vec<u8>,
    expected: usize,
    dict: Option<&[u8]>,
) -> Result<()> {
    let mut hpos = 0usize;
    match payload.first() {
        Some(&METHOD_PQ) => hpos += 1,
        Some(&METHOD_PQ_PRIMED) => {
            if dict.is_none() {
                return Err(Error::Corrupt("primed pq payload without its history"));
            }
            hpos += 1;
        }
        Some(&crate::lz::METHOD_STORED) => {
            let body = &payload[1..];
            if body.len() != expected {
                return Err(Error::LengthMismatch {
                    expected,
                    actual: body.len(),
                });
            }
            out.extend_from_slice(body);
            return Ok(());
        }
        _ => return Err(Error::Corrupt("not a pq payload")),
    }
    let mem_bits = crate::varint::read_varint(payload, &mut hpos)? as u32;
    // `zpaq -m5` holds 1466 MiB of tables on this corpus, so the ceiling that matters is
    // where the ratio stops paying, not 128 MiB (section 35).
    if !(16..=30).contains(&mem_bits) {
        return Err(Error::Corrupt("pq table size out of range"));
    }
    let declared = crate::varint::read_varint(payload, &mut hpos)? as usize;
    if declared != expected {
        return Err(Error::LengthMismatch {
            expected,
            actual: declared,
        });
    }
    // Only a primed payload may see the history: the same block flag carries both, and a
    // cold payload that was handed a dictionary would be decoded against it. How much of
    // the history the encoder used travels in the payload, so the decoder takes that many
    // bytes off the *end* of what the container gave it - the same rule the CM dictionary
    // method uses, which is what lets both take the previous block whole.
    let dict = match payload.first() {
        Some(&METHOD_PQ_PRIMED) => {
            let used = crate::varint::read_varint(payload, &mut hpos)? as usize;
            let d = match dict {
                Some(d) => d,
                None => return Err(Error::Corrupt("primed pq payload without its history")),
            };
            if d.len() < used {
                return Err(Error::Corrupt(
                    "primed pq history shorter than the payload says",
                ));
            }
            Some(&d[d.len() - used..])
        }
        _ => None,
    };
    let start = out.len();
    let res = (|| -> Result<()> {
        let mut rc = RangeDecoder::new(&payload[hpos..])?;
        let mut decoded: Vec<u8> = Vec::with_capacity(expected.min(1 << 20));
        {
            let mut c = Dec { rc: &mut rc };
            code_into(expected, mem_bits, &mut c, &mut decoded, None, dict)?;
        }
        if decoded.len() != expected {
            return Err(Error::Corrupt("pq length mismatch"));
        }
        if rc.exhausted() {
            return Err(Error::Truncated);
        }
        out.extend_from_slice(&decoded);
        Ok(())
    })();
    if res.is_err() {
        out.truncate(start);
    }
    res
}

/// The single loop both directions run: predict, obtain the bit, update.
///
/// The model is only ever handed the bytes coded so far, so encoding (`src` set)
/// and decoding (`src` `None`) present identical history and identical state.
fn code_into(
    len: usize,
    mem_bits: u32,
    c: &mut dyn Coder,
    out: &mut Vec<u8>,
    src: Option<&[u8]>,
    dict: Option<&[u8]>,
) -> Result<()> {
    let meter = crate::archive::progress::current_meter();
    let mut m = Pq::new(mem_bits);
    let base = dict.map_or(0, |d| d.len());
    let mut acc: Vec<u8> = Vec::with_capacity(base + len.min(1 << 24));
    if let Some(d) = dict {
        // The prefix is history for every context the model has, so it enters the same
        // buffer the contexts read from.
        acc.extend_from_slice(d);
    }
    // The prefix is coded for the *model* and not for the coder: every prefix byte goes
    // through the same predict/update path the body does, so the tables, the state maps,
    // the ISSE weights and both match models are warm before the first body bit. Its
    // bytes are already in `acc`, so the position counter has to start at zero - starting
    // it at `base` (as this did) meant the prefix only ever supplied *context bytes* to
    // the first body byte and never trained anything, which is why priming measured as
    // 0.00 % and was written off as "the model is already warm enough".
    let total = base + len;
    let mut pos = 0usize;
    while pos < total {
        let body = pos >= base;
        m.new_byte(&acc, pos);
        let mut byte = 0u32;
        for i in 0..8u32 {
            if i == 0 {
                m.new_nibble(1);
            } else if i == 4 {
                // The high nibble picks the second block: without it the second nibble's
                // slots are shared by all 16 high nibbles, which cost 12 % of ratio.
                m.new_nibble((m.c0 - 14) as u64);
            }
            let p = predict(&mut m);
            // Inside the dictionary the bit is known and only trains the model; the coder
            // is not called, so the prefix is free in the payload and identical on both
            // sides.
            let bit = if !body {
                ((acc[pos] >> (7 - i)) & 1) as u32
            } else {
                let want = src.map(|s| ((s[pos - base] >> (7 - i)) & 1) as u32);
                c.bit(p, want)?
            };
            update(&mut m, bit);
            byte = (byte << 1) | bit;
            m.c0 = (m.c0 << 1) | bit;
        }
        if body {
            acc.push(byte as u8);
        }
        if src.is_some() && body && pos & 1023 == 1023 {
            if let Some(meter) = &meter {
                meter.tick(1024);
            }
        }
        pos += 1;
    }
    out.extend_from_slice(&acc[base..]);
    Ok(())
}

fn predict(m: &mut Pq) -> u32 {
    let tb = tables();
    let mut x_prev = 0i32;
    for ctx in 0..NCTX {
        let idx = m.blk[ctx] + m.path.min(15);
        m.idx[ctx] = idx;
        let st = if m.hit[ctx] {
            m.blocks[ctx * m.per + idx] as usize
        } else {
            0
        };
        let p = sm_p(&m.sm, ctx * NSTATES + st);
        let x = tb.stretch(p);
        m.p_sm[ctx] = p;
        m.x_sm[ctx] = x;
        // The ISSE sees this stage against the previous context's prediction, so
        // each context refines what the one below it already knows.
        let pi = m.isse.p(ctx * 256 + (m.c0 as usize & 255), x, x_prev);
        m.p_is[ctx] = pi;
        m.x_is[ctx] = tb.stretch(pi);
        x_prev = m.x_is[ctx];
        m.mix.add(m.x_is[ctx]);
    }
    let mi = m.mm.predict();
    m.mix.add(mi);
    m.mix.add(m.mm2.predict());
    m.mix.add(256);
    // The mixer chooses its weights by bit position, order-1 context and match
    // confidence: a mixer that cannot tell a fresh match from a 30-byte one has to
    // hedge, and the match is the strongest single input when it is right.
    let conf = (m.mm.len.min(15) as usize) << 7;
    m.sel = (m.c0 as usize ^ (m.base[0] << 3) ^ conf) & 2047;
    let pm = m.mix.p(m.sel);
    // No SSE stage: both APM variants were measured here and cost ratio (two stages
    // 4.128, one 4.139, none 4.144 on the text slice), which is the opposite of what
    // they do in `lpaq`. The mixer's own output is already well calibrated on this
    // model, and an identity-initialised APM that adapts over 33 buckets only blurs it.
    let p = pm.clamp(1, P_MAX - 1);
    m.p_mix = pm;
    m.p_final = p;
    p
}

fn update(m: &mut Pq, bit: u32) {
    for ctx in 0..NCTX {
        let idx = m.idx[ctx];
        let base = m.blk[ctx];
        let st = if m.hit[ctx] {
            m.blocks[ctx * m.per + idx]
        } else {
            0
        };
        sm_update(&mut m.sm, ctx * NSTATES + st as usize, bit);
        m.isse.update(
            ctx * 256 + (m.c0 as usize & 255),
            m.x_sm[ctx],
            if ctx == 0 { 0 } else { m.x_is[ctx - 1] },
            m.p_is[ctx],
            bit,
        );
        // A block owned by someone else's context is simply taken: the check byte is the
        // ownership record, so a stale block resets instead of polluting a stranger.
        m.blocks[ctx * m.per + idx] = next_state(st, bit);
        m.tags[ctx * m.per_tag + base / 16] = m.tag[ctx];
    }
    m.path = (m.path << 1) | bit as usize;
    m.mix.update(bit, m.p_mix.max(1));
    m.mm.update(bit);
    m.mm2.update(bit);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Priming has to *train* the model, not merely hand the first body byte a few context
    /// bytes. It did the latter for four rounds (the loop started at the body, so the
    /// prefix was never coded into the tables) and the symptom was easy to misread: a
    /// payload primed on its own bytes came out the same size as a cold one. With the loop
    /// fixed, the same payload is a fraction of the cold size, because both match models
    /// are live and every context has been visited.
    #[test]
    fn priming_trains_the_model() {
        let mut data = Vec::new();
        let mut x = 0x51ed_2abcu32;
        while data.len() < 96 << 10 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            data.extend_from_slice(
                format!(
                    "line {} of a file that repeats
",
                    x % 977
                )
                .as_bytes(),
            );
        }
        data.truncate(96 << 10);

        let cold = encode_block(&data, 16);
        let warm = encode_block_primed(&data, 16, &data);
        assert_eq!(warm[0], METHOD_PQ_PRIMED);
        assert!(
            warm.len() * 2 < cold.len(),
            "a payload primed on its own bytes should collapse: {} vs {}",
            warm.len(),
            cold.len()
        );

        let mut out = Vec::new();
        decode_block_primed(&warm, &mut out, data.len(), Some(&data)).unwrap();
        assert_eq!(out, data);

        // The payload says how much history it used; a caller that has less than that has
        // an archive that cannot be decoded, and has to be told so.
        let short = &data[..data.len() / 2];
        assert!(decode_block_primed(&warm, &mut out, data.len(), Some(short)).is_err());
        // A cold payload handed a dictionary is not decoded against it.
        out.clear();
        decode_block_primed(&cold, &mut out, data.len(), Some(&data)).unwrap();
        assert_eq!(out, data);
    }

    #[test]
    fn roundtrip_text() {
        let text = b"the quick brown fox jumps over the lazy dog. ".repeat(200);
        let enc = encode_block(&text, 18);
        assert_eq!(enc[0], METHOD_PQ);
        let mut out = Vec::new();
        decode_block(&enc, &mut out, text.len()).unwrap();
        assert_eq!(out, text);
    }

    #[test]
    fn roundtrip_binary_and_small() {
        let mut x: u64 = 0x1234_5678_9abc_def0;
        let mut data = Vec::with_capacity(40_000);
        for _ in 0..40_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            data.push((x >> 24) as u8);
        }
        for len in [0usize, 1, 31, 32, 1000, 40_000] {
            let slice = &data[..len];
            let enc = encode_block(slice, 18);
            let mut out = Vec::new();
            decode_block(&enc, &mut out, len).unwrap();
            assert_eq!(out, slice, "len {len}");
        }
    }

    /// Mutations of a real payload must either fail cleanly or return exactly the
    /// declared number of bytes: never panic, never leave a partial block behind, never
    /// return the wrong length.
    ///
    /// A payload carries no checksum of its own - the archive's per-block digest is what
    /// detects corruption, and it is verified before any byte is decoded - so a byte
    /// flipped inside the arithmetic-coded stream legitimately decodes to different bytes
    /// of the right length. What must hold here is the part the decoder owns: header
    /// damage is rejected, and nothing is handed back on failure.
    ///
    /// The container's fuzz series cannot reach this decoder - the lane only runs on
    /// blocks of 8 MiB or more - so the payload is mutated directly. Deterministic
    /// xorshift, so a failure reproduces from the seed in the message.
    #[test]
    fn mutated_payloads_fail_cleanly() {
        let text = b"the quick brown fox jumps over the lazy dog, and then some. ".repeat(120);
        let enc = encode_block(&text, 16);
        let mut x: u64 = 0x2020_1228_1a2b_3c4d;
        let mut rnd = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for i in 0..600 {
            let mut m = enc.clone();
            match i % 3 {
                0 => {
                    // Single-byte flip anywhere, headers included.
                    let at = (rnd() as usize) % m.len();
                    m[at] ^= 1 << ((rnd() % 8) as u32);
                }
                1 => {
                    // Random byte.
                    let at = (rnd() as usize) % m.len();
                    m[at] = rnd() as u8;
                }
                _ => {
                    // Truncation.
                    let keep = (rnd() as usize) % m.len();
                    m.truncate(keep);
                }
            }
            let mut out = Vec::new();
            match decode_block(&m, &mut out, text.len()) {
                Ok(()) => assert_eq!(
                    out.len(),
                    text.len(),
                    "mutation {i} returned a wrong length"
                ),
                Err(_) => assert!(out.is_empty(), "mutation {i} left bytes behind on failure"),
            }
        }

        // Header damage is the decoder's own job, and it is rejected.
        for bits in [0u8, 15, 31, 99] {
            let mut bad = enc.clone();
            bad[1] = bits;
            let mut out = Vec::new();
            assert!(
                decode_block(&bad, &mut out, text.len()).is_err(),
                "mem_bits {bits} accepted"
            );
            assert!(out.is_empty());
        }
    }

    #[test]
    fn rejects_bad_memory_and_truncation() {
        let text = b"abcdefgh".repeat(100);
        let enc = encode_block(&text, 18);
        let mut out = Vec::new();
        assert!(decode_block(&enc, &mut out, text.len() + 1).is_err());
        assert!(
            out.is_empty(),
            "a failed decode must not leave bytes behind"
        );

        let mut bad = enc.clone();
        bad[1] = 99; // memory size out of range
        let mut out = Vec::new();
        assert!(decode_block(&bad, &mut out, text.len()).is_err());

        for cut in [1, 2, 3, 5, enc.len() / 2] {
            let mut out = Vec::new();
            let r = decode_block(&enc[..cut], &mut out, text.len());
            assert!(r.is_err() || out.len() <= text.len(), "cut {cut}");
        }
    }

    /// The declaration has to cover what the model actually allocates, or the reader's
    /// concurrency cap is not a cap. Two versions of `declared_bytes` shipped under-reporting
    /// (one byte per slot where the table is `u16`, two bytes per state where the map is
    /// `u32`, and no charge at all for the block-sized buffers), so this pins the formula
    /// against the real `Pq` fields rather than against a comment.
    #[test]
    fn declared_bytes_is_what_the_model_allocates() {
        for bits in [16u32, 20, 24] {
            let m = Pq::new(bits);
            let real = (m.sm.len() * 4
                + m.blocks.len() * 2
                + m.tags.len()
                + m.isse.w.len() * 4
                + m.mix.w.len() * 4
                + m.mm.ht.len() * 4
                + m.mm2.ht.len() * 4) as u64;
            let declared = declared_bytes(bits, 0);
            assert!(
                declared >= real,
                "mem_bits {bits}: declared {declared} is under the real {real}"
            );
            // ...and not by more than the slack, so the figure stays honest in both directions.
            assert!(
                declared - real <= 64 * 1024,
                "mem_bits {bits}: declared {declared} overstates the real {real} by more than the slack"
            );
        }
        // The working buffers scale with what the model holds, and a declaration that ignores
        // them lets a block decode with twice its own size uncounted.
        for len in [1u64 << 20, 8 << 20, 64 << 20] {
            assert_eq!(
                declared_bytes(20, len) - declared_bytes(20, 0),
                2 * len,
                "len {len}: the working buffers are not charged"
            );
        }
        // A real payload declares at least its own tables plus its two buffers.
        let data = b"the declaration must cover the buffers
"
        .repeat(2000);
        let enc = encode_block(&data, 20);
        assert!(declared_memory(&enc) >= declared_bytes(20, data.len() as u64));
        // A header too short to hold its fields, and one whose table size is out of range,
        // both report the ceiling so they can only ever reduce concurrency.
        assert_eq!(
            declared_memory(&[METHOD_PQ]),
            u64::MAX,
            "a header with no fields"
        );
        assert_eq!(
            declared_memory(&[METHOD_PQ, 99, 1]),
            u64::MAX,
            "mem_bits out of range"
        );
    }

    /// SPEC §5.1.4 fixes the method-54 header as `[54][mem][raw][dict]`. The document used to
    /// print the last two the other way round, and a reader built from it would reject every
    /// primed payload, so this pins the order in all three places at once: what the encoder
    /// writes, what the decoder accepts, and what it refuses.
    #[test]
    fn primed_header_is_mem_raw_dict_in_that_order() {
        let data = b"the header order is normative, not cosmetic
"
        .repeat(300);
        let dict = &data[..data.len() / 2];
        assert_ne!(
            dict.len(),
            data.len(),
            "the swapped case has to be distinguishable"
        );

        let enc = encode_block_primed(&data, 16, dict);
        let mut pos = 1usize;
        assert_eq!(enc[0], METHOD_PQ_PRIMED);
        assert_eq!(crate::varint::read_varint(&enc, &mut pos).unwrap(), 16);
        assert_eq!(
            crate::varint::read_varint(&enc, &mut pos).unwrap(),
            data.len() as u64,
            "raw_len must be the second field"
        );
        assert_eq!(
            crate::varint::read_varint(&enc, &mut pos).unwrap(),
            dict.len() as u64,
            "dict_len must be the third field"
        );
        let stream = enc[pos..].to_vec();

        // The same header, built by hand in the documented order, decodes to the same bytes.
        let mut hand = vec![METHOD_PQ_PRIMED];
        crate::varint::write_varint(&mut hand, 16);
        crate::varint::write_varint(&mut hand, data.len() as u64);
        crate::varint::write_varint(&mut hand, dict.len() as u64);
        hand.extend_from_slice(&stream);
        let mut out = Vec::new();
        decode_block_primed(&hand, &mut out, data.len(), Some(dict)).unwrap();
        assert_eq!(out, data);

        // The order the document used to print is refused, not silently accepted.
        let mut swapped = vec![METHOD_PQ_PRIMED];
        crate::varint::write_varint(&mut swapped, 16);
        crate::varint::write_varint(&mut swapped, dict.len() as u64);
        crate::varint::write_varint(&mut swapped, data.len() as u64);
        swapped.extend_from_slice(&stream);
        let mut out = Vec::new();
        assert!(
            decode_block_primed(&swapped, &mut out, data.len(), Some(dict)).is_err(),
            "a dict_len-first header must be a length mismatch, not a decode"
        );
        assert!(
            out.is_empty(),
            "a refused header must not leave bytes behind"
        );
    }

    #[test]
    fn stored_payload_roundtrips() {
        let data = b"tiny".to_vec();
        let enc = encode_block(&data, 18);
        assert_eq!(enc[0], crate::lz::METHOD_STORED);
        let mut out = Vec::new();
        decode_block(&enc, &mut out, data.len()).unwrap();
        assert_eq!(out, data);
    }
}
