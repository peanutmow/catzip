// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! Binary range coder with adaptive bit models (LZMA-style), plus integer
//! price tables used by the optimal parser.
//!
//! The arithmetic coder is the carry-propagating binary range coder used by
//! LZMA (Igor Pavlov, "LZMA SDK", 1999; described in
//! D. Salomon & G. Motta, *Handbook of Data Compression*, 5th ed., 2010,
//! §4.6). Probabilities are 11-bit, updated with a shift of 5, which is the
//! published LZMA operating point.
//!
//! Determinism: encode and decode are pure integer code. No floats are used
//! anywhere on the decode path, and the price tables used by the encoder are
//! integer-only, so parse decisions cannot vary across platforms.

use crate::error::{Error, Result};

pub const TOP: u32 = 1 << 24;
pub const PROB_BITS: u32 = 11;
pub const PROB_TOTAL: u32 = 1 << PROB_BITS; // 2048
pub const MOVE_BITS: u32 = 5;
pub const PROB_INIT: u16 = (PROB_TOTAL / 2) as u16;

/// Adaptive bit model state.
pub type Prob = u16;

#[inline]
pub fn init_probs(models: &mut [Prob]) {
    for p in models.iter_mut() {
        *p = PROB_INIT;
    }
}

pub struct RangeEncoder<'a> {
    low: u64,
    range: u32,
    cache: u8,
    cache_size: u32,
    out: &'a mut Vec<u8>,
}

impl<'a> RangeEncoder<'a> {
    pub fn new(out: &'a mut Vec<u8>) -> Self {
        Self {
            low: 0,
            range: u32::MAX,
            cache: 0,
            cache_size: 1,
            out,
        }
    }

    #[inline]
    fn shift_low(&mut self) {
        let carry = (self.low >> 32) as u8;
        if (self.low as u32) < 0xFF00_0000 || carry != 0 {
            let mut temp = self.cache;
            loop {
                self.out.push(temp.wrapping_add(carry));
                temp = 0xFF;
                self.cache_size -= 1;
                if self.cache_size == 0 {
                    break;
                }
            }
            self.cache = (self.low >> 24) as u8;
        }
        self.cache_size += 1;
        // LZMA keeps `low` as a 32-bit accumulator refilled with zeros; the
        // cast must truncate *before* the shift or already-emitted bits leak
        // into the next carry decision.
        self.low = ((self.low as u32) << 8) as u64;
    }

    #[inline]
    pub fn encode_bit(&mut self, prob: &mut Prob, bit: u32) {
        let bound = (self.range >> PROB_BITS) * (*prob as u32);
        if bit == 0 {
            self.range = bound;
            *prob += ((PROB_TOTAL as u16) - *prob) >> MOVE_BITS;
        } else {
            self.low += bound as u64;
            self.range -= bound;
            *prob -= *prob >> MOVE_BITS;
        }
        while self.range < TOP {
            self.range <<= 8;
            self.shift_low();
        }
    }

    #[inline]
    pub fn encode_direct_bits(&mut self, value: u32, nbits: u32) {
        let mut i = nbits;
        while i > 0 {
            i -= 1;
            self.range >>= 1;
            if (value >> i) & 1 != 0 {
                self.low += self.range as u64;
            }
            if self.range < TOP {
                self.range <<= 8;
                self.shift_low();
            }
        }
    }

    /// Encode one bit with an externally supplied probability of a zero bit,
    /// in 1/4096 units. This is the entry point context-mixing models use: the
    /// coder itself holds no model state, so decode is a pure function of the
    /// probability sequence the model produces.
    #[inline]
    pub fn encode_bit_prob(&mut self, p_zero: u32, bit: u32) {
        let p = p_zero.clamp(1, 4095);
        let bound = (self.range >> 12) * p;
        if bit == 0 {
            self.range = bound;
        } else {
            self.low += bound as u64;
            self.range -= bound;
        }
        while self.range < TOP {
            self.range <<= 8;
            self.shift_low();
        }
    }

    /// MSB-first bit tree, e.g. LZMA's length and distance-slot coders.
    pub fn encode_tree(&mut self, tree: &mut [Prob], nbits: u32, symbol: u32) {
        let mut m = 1usize;
        for i in (0..nbits).rev() {
            let bit = (symbol >> i) & 1;
            self.encode_bit(&mut tree[m], bit);
            m = (m << 1) | bit as usize;
        }
    }

    /// LSB-first bit tree, used by the reverse distance coder.
    pub fn encode_tree_reverse(&mut self, tree: &mut [Prob], nbits: u32, symbol: u32) {
        let mut m = 1usize;
        for i in 0..nbits {
            let bit = (symbol >> i) & 1;
            self.encode_bit(&mut tree[m], bit);
            m = (m << 1) | bit as usize;
        }
    }

    pub fn finish(mut self) {
        for _ in 0..5 {
            self.shift_low();
        }
    }
}

pub struct RangeDecoder<'a> {
    range: u32,
    code: u32,
    input: &'a [u8],
    pos: usize,
    /// A renormalisation asked for a byte the payload no longer has.
    overrun: bool,
}

impl<'a> RangeDecoder<'a> {
    pub fn new(input: &'a [u8]) -> Result<Self> {
        if input.len() < 5 {
            // The encoder always flushes 5 bytes.
            return Err(Error::Truncated);
        }
        if input[0] != 0 {
            return Err(Error::Corrupt("range coder initial byte"));
        }
        let mut code = 0u32;
        for &b in &input[..5] {
            code = (code << 8) | b as u32;
        }
        Ok(Self {
            range: u32::MAX,
            code,
            input,
            pos: 5,
            overrun: false,
        })
    }

    #[inline]
    fn next_byte(&mut self) -> u8 {
        // The zero fill keeps the loop finite (no panic, no unbounded work) on a
        // stream that ends early - but it must not be silent: `overrun` is what
        // lets the decoder report the truncation instead of returning a block of
        // plausible garbage. It is checked once, after the last bit, by
        // `exhausted`.
        match self.input.get(self.pos) {
            Some(&b) => {
                self.pos += 1;
                b
            }
            None => {
                self.overrun = true;
                0
            }
        }
    }

    #[inline]
    pub fn decode_bit(&mut self, prob: &mut Prob) -> u32 {
        let bound = (self.range >> PROB_BITS) * (*prob as u32);

        let bit = if self.code < bound {
            self.range = bound;
            *prob += ((PROB_TOTAL as u16) - *prob) >> MOVE_BITS;
            0
        } else {
            self.code -= bound;
            self.range -= bound;
            *prob -= *prob >> MOVE_BITS;
            1
        };
        while self.range < TOP {
            self.range <<= 8;
            self.code = (self.code << 8) | self.next_byte() as u32;
        }
        bit
    }

    #[inline]
    pub fn decode_direct_bits(&mut self, nbits: u32) -> u32 {
        let mut res = 0u32;
        for _ in 0..nbits {
            self.range >>= 1;
            let bit = if self.code >= self.range {
                self.code -= self.range;
                1
            } else {
                0
            };
            if self.range < TOP {
                self.range <<= 8;
                self.code = (self.code << 8) | self.next_byte() as u32;
            }
            res = (res << 1) | bit;
        }
        res
    }

    /// Decode one bit coded by `encode_bit_prob`.
    #[inline]
    pub fn decode_bit_prob(&mut self, p_zero: u32) -> u32 {
        let p = p_zero.clamp(1, 4095);
        let bound = (self.range >> 12) * p;
        let bit = if self.code < bound {
            self.range = bound;
            0
        } else {
            self.code -= bound;
            self.range -= bound;
            1
        };
        while self.range < TOP {
            self.range <<= 8;
            self.code = (self.code << 8) | self.next_byte() as u32;
        }
        bit
    }

    pub fn decode_tree(&mut self, tree: &mut [Prob], nbits: u32) -> u32 {
        let mut m = 1usize;
        for _ in 0..nbits {
            let bit = self.decode_bit(&mut tree[m]);
            m = (m << 1) | bit as usize;
        }
        (m as u32) - (1 << nbits)
    }

    pub fn decode_tree_reverse(&mut self, tree: &mut [Prob], nbits: u32) -> u32 {
        let mut m = 1usize;
        let mut symbol = 0u32;
        for i in 0..nbits {
            let bit = self.decode_bit(&mut tree[m]);
            m = (m << 1) | bit as usize;
            symbol |= bit << i;
        }
        symbol
    }

    /// True if the decoder consumed no bytes past the payload.
    pub fn consumed_len(&self) -> usize {
        self.pos
    }

    /// True if the stream ended before the decoder finished with it.
    ///
    /// This used to be `pos > input.len()`, which `next_byte` could never make
    /// true - it does not advance past the end - so every caller's truncation
    /// check was dead code and a body cut short decoded to `expected_len` bytes of
    /// zeros-continued garbage and returned `Ok`.
    pub fn exhausted(&self) -> bool {
        self.overrun
    }
}

/// Integer price table in 1/16-bit units.
///
/// Prices are `round(16 * -log2(p / 2048))` computed with pure integer
/// arithmetic (Q16 ratio, four bits by repeated squaring), so the parse
/// decisions they drive are bit-identical on every platform. LZMA ships a
/// similar table built by the same idea (Igor Pavlov, LZMA SDK).
pub struct Prices([u16; 128]);

impl Prices {
    fn build() -> Self {
        let mut table = [0u16; 128];
        for (idx, slot) in table.iter_mut().enumerate() {
            *slot = if idx == 0 {
                // P(p=0) is infinite; clamp to one bit above the smallest
                // representable probability so a "certain" bit never looks free.
                log2_price(16) + 16
            } else {
                log2_price((idx as u32) << 4)
            };
        }
        Self(table)
    }

    pub fn price(&self, prob: Prob, bit: u32) -> u32 {
        let p = if bit == 0 {
            prob.clamp(1, 2047)
        } else {
            (2048 - prob.clamp(0, 2047)).max(1)
        };
        self.0[(p >> 4) as usize & 127] as u32
    }

    /// Price of coding `bit` with a **12-bit** probability, the scale
    /// [`RangeEncoder::encode_bit_prob`] and the literal mixture take.
    ///
    /// The table is built on the 11-bit scale at four bits of precision, and the
    /// two scales differ by exactly the factor the bucket width absorbs: bucket `j`
    /// stands for the probability `j / 128` of the total on both scales, so the same
    /// 128 entries price a 12-bit probability indexed by `p >> 5`. No second table,
    /// and no precision lost relative to the 11-bit path.
    pub fn price12(&self, prob: u32, bit: u32) -> u32 {
        let p = if bit == 0 {
            prob.clamp(1, 4095)
        } else {
            (4096 - prob.clamp(0, 4095)).max(1)
        };
        self.0[(p >> 5) as usize & 127] as u32
    }

    /// Price of coding `bit` when the probabilities the coder blends **sum** to
    /// `s` on the 11-bit scale (`0..=4096`).
    ///
    /// The two-input literal mixture emits exactly that sum (`mix`, which clamps
    /// it to the 12-bit scale), so pricing it used to be a clamp in the blend
    /// followed by `price12`'s own clamp and complement - three clamps and a
    /// select per coded bit, eight times per literal, in the parser's inner loop.
    /// All but one are no-ops at the ends: `s` clamps to `1..=4095` either way, so
    /// the complement can be taken on the raw sum and clamped once.
    ///
    /// Exhaustively equal to `price12(mix(p1, p2), bit)` for every `s` in
    /// `0..=4096` and both bits (`sum_price_folds_the_blend_exactly`), which is
    /// every value the sum can take.
    #[inline]
    pub fn price12_sum(&self, s: u32, bit: u32) -> u32 {
        let p = if bit == 0 { s } else { 4096 - s.min(4096) };
        self.0[((p.clamp(1, 4095) >> 5) as usize) & 127] as u32
    }

    /// Price of coding `symbol` through an MSB-first bit tree.
    pub fn price_tree(&self, tree: &[Prob], nbits: u32, symbol: u32) -> u32 {
        let mut m = 1usize;
        let mut total = 0;
        for i in (0..nbits).rev() {
            let bit = (symbol >> i) & 1;
            total += self.price(tree[m], bit);
            m = (m << 1) | bit as usize;
        }
        total
    }
}

/// Price of one symbol of frequency `p` in a 2048-slot table, in 1/16 bits.
///
/// `rans.rs` uses this to choose between model-header forms per context: the cost
/// of a candidate model is `Σ count·freq_price(f)` plus its own header bytes, and
/// integer-only arithmetic keeps that choice bit-identical on every platform. It is
/// the same table the optimal parser prices with, so the two agree by construction.
pub fn freq_price(p: u32) -> u32 {
    log2_price(p) as u32
}

/// `round(16 * log2(2048 / p))` for `p` in `1..=2048`, integer-only.
///
/// Constant-cost bits are priced by repeated squaring on the *full* mantissa:
/// keeping only the fractional part would drop the `2f` cross term and price
/// mid-range probabilities at nearly zero (a bug that silently ruins an optimal
/// parser, since everything then looks free).
fn log2_price(p: u32) -> u16 {
    if p >= 2048 {
        return 0;
    }
    let den = p.max(1) as u64;
    let ratio_q16 = (((2048u64) << 16) + den / 2) / den; // Q16, >= 65536
    let mut extra = 0u32;
    let mut v = ratio_q16;
    while v >= (1 << 17) {
        v >>= 1;
        extra += 1;
    }
    let mut frac = 0u32;
    for _ in 0..4 {
        v = (v * v) >> 16; // in [65536, 262144)
        frac <<= 1;
        if v >= (1 << 17) {
            v >>= 1;
            frac |= 1;
        }
    }
    ((extra << 4) + frac).min(600) as u16
}

use std::sync::OnceLock;
static PRICES: OnceLock<Prices> = OnceLock::new();

pub fn prices() -> &'static Prices {
    PRICES.get_or_init(Prices::build)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_bits_and_trees() {
        let mut probs = [PROB_INIT; 40];
        let mut tree = [PROB_INIT; 8];
        let bits: Vec<u32> = (0..2000).map(|i| ((i * 7 + i * i) % 2) as u32).collect();
        let syms: Vec<u32> = (0..500).map(|i| (i * 3) % 8).collect();

        let mut out = Vec::new();
        {
            let mut enc = RangeEncoder::new(&mut out);
            for (i, &b) in bits.iter().enumerate() {
                enc.encode_bit(&mut probs[i % 40], b);
            }
            for &s in &syms {
                enc.encode_tree(&mut tree, 3, s);
            }
            enc.encode_direct_bits(0b1011_0110, 8);
            enc.finish();
        }

        let mut probs2 = [PROB_INIT; 40];
        let mut tree2 = [PROB_INIT; 8];
        let mut dec = RangeDecoder::new(&out).unwrap();
        for (i, &b) in bits.iter().enumerate() {
            assert_eq!(dec.decode_bit(&mut probs2[i % 40]), b);
        }
        for &s in &syms {
            assert_eq!(dec.decode_tree(&mut tree2, 3), s);
        }
        assert_eq!(dec.decode_direct_bits(8), 0b1011_0110);
        assert!(!dec.exhausted());
    }

    #[test]
    fn skewed_stream_is_compact() {
        // 100k zero bits through one adaptive model must cost far less than 100k bits.
        let mut prob = PROB_INIT;
        let mut out = Vec::new();
        {
            let mut enc = RangeEncoder::new(&mut out);
            for _ in 0..100_000 {
                enc.encode_bit(&mut prob, 0);
            }
            enc.finish();
        }
        assert!(out.len() < 1000, "got {} bytes", out.len());

        let mut prob2 = PROB_INIT;
        let mut dec = RangeDecoder::new(&out).unwrap();
        for _ in 0..100_000 {
            assert_eq!(dec.decode_bit(&mut prob2), 0);
        }
    }

    #[test]
    fn fixed_probability_bits_roundtrip() {
        let seq: Vec<u32> = (0..3000).map(|i| ((i * 13 + i / 3) % 2) as u32).collect();
        let mut out = Vec::new();
        {
            let mut enc = RangeEncoder::new(&mut out);
            for (i, &b) in seq.iter().enumerate() {
                // vary the probability so both branches get exercised
                enc.encode_bit_prob(200 + (i % 3600) as u32, b);
            }
            enc.finish();
        }
        let mut dec = RangeDecoder::new(&out).unwrap();
        for (i, &b) in seq.iter().enumerate() {
            assert_eq!(dec.decode_bit_prob(200 + (i % 3600) as u32), b);
        }
    }

    #[test]
    fn truncated_input_is_error() {
        assert!(matches!(RangeDecoder::new(&[0, 0]), Err(Error::Truncated)));
        assert!(matches!(
            RangeDecoder::new(&[1, 0, 0, 0, 0]),
            Err(Error::Corrupt(_))
        ));
    }

    /// The folded index is the blend and the price lookup it used to take, for
    /// every sum two 11-bit probabilities can produce. This is what makes the
    /// inner-loop shortcut safe: `s` carries all a 1:1 two-input blend has, so an
    /// exhaustive pass over `0..=4096` covers every literal, every bit, and every
    /// state the parser can price.
    #[test]
    fn sum_price_folds_the_blend_exactly() {
        let p = prices();
        for s in 0u32..=4096 {
            for bit in [0u32, 1] {
                let q = s.clamp(1, 4095);
                assert_eq!(
                    p.price12_sum(s, bit),
                    p.price12(q, bit),
                    "sum {s} bit {bit}: the folded price moved"
                );
            }
        }
    }

    #[test]
    fn prices_are_monotone_in_probability() {
        let p = prices();
        // A model certain of 0 should make bit 0 nearly free and bit 1 expensive.
        let sure_zero = 2047u16;
        assert!(p.price(sure_zero, 0) < p.price(sure_zero, 1));
        assert_eq!(p.price(PROB_INIT, 0), p.price(PROB_INIT, 1));
    }
}
