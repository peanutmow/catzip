// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! Canonical Huffman over a byte stream, for the `fast` lane's token stream.
//!
//! The rANS stage in [`crate::rans`] buys 12-17 % of ratio and costs 21-31 % of
//! decode throughput, because its context chain serialises one symbol at a time.
//! Huffman has no state at all: decode is a peek of `LIMIT` bits, one table
//! lookup, and a shift. That is the shape a decode-protected lane can afford.
//!
//! The table is one level (`1 << LIMIT` slots) and the code lengths travel as 256
//! bytes in the payload, which is 0.02 % of a 1 MiB block and needs no escaping.
//! Code lengths are limited by halving the frequencies until the tree fits: the
//! loss against an optimal limited code is under a percent, and the fallback (a
//! flat 8-bit code) always exists, so a block can never fail to code.

use crate::error::{Error, Result};

/// Longest code, and so the width of the lookup table. Eleven bits is a 2 KiB
/// table (fits L1 with the block header) and still reaches within a few tenths of
/// a percent of an unlimited code on real token streams.
const LIMIT: u32 = 11;
/// Below this many bytes the 256-byte length table costs more than it saves.
const MIN_INPUT: usize = 1 << 13;

struct BitWriter {
    out: Vec<u8>,
    /// Bits are packed from the top of `acc`, so the first bit written ends up in
    /// the most significant position: canonical codes are read most-significant
    /// bit first, and the decode table indexes the top `LIMIT` bits directly.
    acc: u64,
    bits: u32,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            acc: 0,
            bits: 0,
        }
    }

    fn put(&mut self, code: u32, len: u32) {
        self.acc |= (code as u64) << (64 - self.bits - len);
        self.bits += len;
        while self.bits >= 8 {
            self.out.push((self.acc >> 56) as u8);
            self.acc <<= 8;
            self.bits -= 8;
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bits > 0 {
            self.out.push((self.acc >> 56) as u8);
        }
        self.out
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    at: usize,
    acc: u64,
    bits: u32,
    /// Real bits of the body that have not been consumed yet. The lookahead may
    /// read zeros past the end, so this - not `bits` - is what a symbol's length is
    /// checked against.
    avail: u64,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            at: 0,
            acc: 0,
            bits: 0,
            avail: data.len() as u64 * 8,
        }
    }

    /// Top up to at least `LIMIT` bits, then hand back the top `LIMIT` bits.
    ///
    /// Past the end of the body the missing bits read as zero, which is only ever
    /// harmless in the *lookahead*: the caller checks each symbol's length against
    /// [`Self::bits_left`] before consuming it, so a body that ends early is a
    /// reported truncation and not a plausible-looking stream of zero bits.
    #[inline]
    fn peek(&mut self) -> u32 {
        while self.bits < LIMIT {
            let byte = self.data.get(self.at).copied().unwrap_or(0);
            if self.at < self.data.len() {
                self.at += 1;
            }
            self.acc |= (byte as u64) << (56 - self.bits);
            self.bits += 8;
        }
        (self.acc >> (64 - LIMIT)) as u32
    }

    /// Bits of the body left to consume, excluding the lookahead's zero padding.
    #[inline]
    fn bits_left(&self) -> u64 {
        self.avail
    }

    #[inline]
    fn skip(&mut self, len: u32) {
        self.acc <<= len;
        self.bits = self.bits.saturating_sub(len);
        self.avail = self.avail.saturating_sub(len as u64);
    }
}

/// Huffman code lengths for `counts`, never longer than `LIMIT`.
///
/// The contract: a symbol whose count is not zero has a length of at least one.
/// `0` means "this symbol does not occur" to everything downstream - [`codes`]
/// skips it, `build_decode_table` leaves its slots empty, `decode` reports an empty
/// slot as `undecodable code` - and [`encode`] writes `put(code, 0)`, which writes
/// *no bits at all*. So a used symbol with length 0 does not cost ratio, it
/// desynchronises the stream: `encode` returns `Some`, `decode` returns `Ok`, and
/// the bytes are not the input. Nothing in the type says so;
/// `unlimited_lengths` clamps every used leaf with `depth.max(1)` and [`encode`]
/// re-checks it, because that is the only place both halves of the claim meet.
fn lengths(counts: &[u32; 256]) -> [u8; 256] {
    let mut freqs = *counts;
    for _ in 0..24 {
        let lens = unlimited_lengths(&freqs);
        if lens.iter().all(|&l| l as u32 <= LIMIT) {
            return lens;
        }
        // Flatten the distribution: a tree that is too deep is a tree with too
        // wide a spread, and halving is the cheapest way to narrow it.
        for f in freqs.iter_mut() {
            if *f > 1 {
                *f = (*f / 2).max(1);
            }
        }
    }
    // Never reached on real data; a flat 8-bit code is always legal.
    let mut lens = [0u8; 256];
    for c in counts.iter().enumerate() {
        if *c.1 > 0 {
            lens[c.0] = 8;
        }
    }
    lens
}

fn unlimited_lengths(counts: &[u32; 256]) -> [u8; 256] {
    let mut lens = [0u8; 256];
    // (weight, node) with node < 256 a leaf, otherwise an internal node.
    let mut nodes: Vec<(u64, usize)> = Vec::new();
    let mut weight: Vec<u64> = Vec::new();
    let used: Vec<usize> = (0..256).filter(|&s| counts[s] > 0).collect();
    if used.is_empty() {
        return lens;
    }
    if used.len() == 1 {
        lens[used[0]] = 1;
        return lens;
    }
    for &s in &used {
        weight.push(counts[s] as u64);
        nodes.push((counts[s] as u64, s));
    }
    // Simple selection over <= 512 nodes: cheaper than a heap for this size and
    // keeps the merge order obvious.
    let mut parent: Vec<Option<usize>> = vec![None; 256];
    let mut next_id = 256usize;
    let mut alive: Vec<usize> = (0..used.len()).collect();
    while alive.len() > 1 {
        alive.sort_by_key(|&i| nodes[i].0);
        let a = alive.remove(0);
        let b = alive.remove(0);
        let w = nodes[a].0 + nodes[b].0;
        nodes.push((w, next_id));
        weight.push(w);
        parent.push(None);
        let id = nodes.len() - 1;
        parent[a] = Some(id);
        parent[b] = Some(id);
        next_id += 1;
        alive.push(id);
    }
    let root = *alive.first().unwrap();
    // Depth of each leaf by walking to the root.
    for (leaf, &s) in used.iter().enumerate() {
        let _ = root;
        let mut depth = 0u32;
        let mut cur = leaf;
        while let Some(p) = parent.get(cur).copied().flatten() {
            depth += 1;
            cur = p;
            if depth > 255 {
                break;
            }
        }
        lens[s] = depth.max(1) as u8;
    }
    lens
}

/// Canonical codes from lengths: shorter codes first, ties by symbol.
fn codes(lens: &[u8; 256]) -> [u32; 256] {
    let mut by_len: Vec<usize> = (0..256).filter(|&s| lens[s] > 0).collect();
    by_len.sort_by_key(|&s| (lens[s], s));
    let mut out = [0u32; 256];
    let mut code = 0u32;
    let mut prev_len = 0u8;
    for &s in &by_len {
        let l = lens[s];
        code <<= (l - prev_len) as u32;
        out[s] = code;
        code += 1;
        prev_len = l;
    }
    out
}

fn build_decode_table(lens: &[u8; 256], codes: &[u32; 256]) -> Vec<(u8, u8)> {
    let mut table = vec![(0u8, 0u8); 1 << LIMIT];
    for s in 0..256 {
        let l = lens[s];
        if l == 0 {
            continue;
        }
        let shift = LIMIT - l as u32;
        let start = (codes[s] << shift) as usize;
        for slot in start..start + (1 << shift) {
            table[slot] = (s as u8, l);
        }
    }
    table
}

/// Entropy-code `data`, or `None` when the table cannot pay for itself.
pub fn encode(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < MIN_INPUT {
        return None;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let lens = lengths(&counts);
    // The one check that the table covers its input; see [`lengths`]. A used symbol
    // with length 0 is written as *no bits*, so the stream desynchronises while both
    // ends report success - the block digest is the only thing that would ever notice,
    // and it notices as "your archive is corrupt". Declining the block costs the
    // Huffman stage and keeps the data. No tree this file builds can fail this.
    if data.iter().any(|&b| lens[b as usize] == 0) {
        return None;
    }
    let codes = codes(&lens);
    let mut w = BitWriter::new();
    w.out.reserve(data.len() / 2 + 256);
    for &b in data {
        let l = lens[b as usize];
        w.put(codes[b as usize], l as u32);
    }
    let body = w.finish();
    let mut out = Vec::with_capacity(body.len() + 260);
    out.extend_from_slice(&lens);
    crate::varint::write_varint(&mut out, data.len() as u64);
    out.extend_from_slice(&body);
    if out.len() >= data.len() {
        return None;
    }
    Some(out)
}

/// Expand what [`encode`] wrote, appending exactly the coded bytes.
///
/// `max_out` is the caller's bound on how many bytes this body may produce (the
/// wrapped token stream can never be longer than the block it came from). It is a
/// structural limit on the one field a payload controls directly: `symbols` used to
/// reserve up to 256 MiB from a 258-byte payload.
pub fn decode(payload: &[u8], out: &mut Vec<u8>, max_out: usize) -> Result<usize> {
    if payload.len() < 256 {
        return Err(Error::Corrupt("huff: truncated table"));
    }
    let mut lens = [0u8; 256];
    lens.copy_from_slice(&payload[..256]);
    if lens.iter().any(|&l| l as u32 > LIMIT) {
        return Err(Error::Corrupt("huff: code length out of range"));
    }
    // A table whose lengths sum to more than one in Kraft terms assigns codes that
    // do not fit in `LIMIT` bits, and the canonical walk then writes past the end of
    // the decode table. The encoder's tree is complete by construction, so anything
    // over-subscribed is corruption: refusing it here is what keeps a 256-byte
    // prefix from panicking every decoder in the process.
    let mut kraft = 0u64;
    for &l in lens.iter() {
        if l > 0 {
            kraft += 1u64 << (LIMIT - l as u32);
        }
    }
    if kraft > 1u64 << LIMIT {
        return Err(Error::Corrupt("huff: over-subscribed code lengths"));
    }
    let codes = codes(&lens);
    let table = build_decode_table(&lens, &codes);
    let mut at = 256;
    let symbols = crate::varint::read_varint(payload, &mut at)? as usize;
    // Each symbol costs at least one bit, so the body bounds the count.
    if symbols > max_out || symbols > payload.len().saturating_sub(at) * 8 {
        return Err(Error::Corrupt("huff: declared length out of range"));
    }
    let start_len = out.len();
    out.reserve_exact(symbols);
    let mut r = BitReader::new(&payload[at..]);
    for _ in 0..symbols {
        let (sym, len) = table[r.peek() as usize];
        if len == 0 {
            return Err(Error::Corrupt("huff: undecodable code"));
        }
        if len as u64 > r.bits_left() {
            return Err(Error::Truncated);
        }
        r.skip(len as u32);
        out.push(sym);
    }
    // The encoder pads its last byte with zero bits, so up to seven bits may be
    // left over - and nothing more, which is what rejects a body that carries
    // extra bytes.
    if r.bits_left() > 7 {
        return Err(Error::Corrupt("huff: body left over"));
    }
    Ok(out.len() - start_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(data: &[u8]) {
        if let Some(coded) = encode(data) {
            let mut back = Vec::new();
            decode(&coded, &mut back, data.len()).expect("decode");
            assert_eq!(
                back.len(),
                data.len(),
                "huffman round-trip changed the length"
            );
            if let Some(i) = back.iter().zip(data.iter()).position(|(a, b)| a != b) {
                panic!("huffman differs at byte {i}");
            }
        }
    }

    #[test]
    fn roundtrips_skewed_text() {
        let mut data = Vec::new();
        for i in 0..60000 {
            data.extend_from_slice(format!("token-{}-{}\n", i % 331, i % 7).as_bytes());
        }
        roundtrip(&data);
    }

    #[test]
    fn roundtrips_token_like_bytes() {
        let mut data = Vec::new();
        let mut x = 0x9e3779b9u32;
        for _ in 0..80000 {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            data.push((x >> 24) as u8);
        }
        roundtrip(&data);
    }

    #[test]
    fn roundtrips_extreme_skew() {
        // A distribution that produces a very deep tree, to exercise the limiting.
        let mut data = vec![b'a'; 100000];
        for i in 0..64 {
            data.push(b'a' + i as u8);
        }
        roundtrip(&data);
    }

    #[test]
    fn roundtrips_single_symbol() {
        roundtrip(&vec![b'q'; 20000]);
    }

    #[test]
    fn shrinks_a_skewed_stream() {
        let mut data = Vec::new();
        for i in 0..200000 {
            data.push(if i % 5 == 0 { b'b' } else { b'a' });
        }
        let coded = encode(&data).expect("should code");
        assert!(
            coded.len() * 4 < data.len(),
            "expected 4x shrink, got {}",
            coded.len()
        );
    }

    #[test]
    fn refuses_tiny_blocks() {
        assert!(encode(&vec![7u8; 100]).is_none());
    }

    /// A symbol that occurs must have a code.
    ///
    /// `0` in the length table means "this symbol is not in the stream": `codes` skips
    /// it and [`encode`] writes `put(code, 0)`, which is no bits at all. A used symbol
    /// given length 0 therefore does not cost ratio, it desynchronises the stream, and
    /// both ends report success. `unlimited_lengths` clamps every used leaf to
    /// `depth.max(1)`, so nothing assigns a zero today; this is what would notice if
    /// something did, and these are the shapes a rewrite of the tree trips over first.
    #[test]
    fn every_symbol_that_occurs_has_a_code() {
        fn counts_of(data: &[u8]) -> [u32; 256] {
            let mut c = [0u32; 256];
            for &b in data {
                c[b as usize] += 1;
            }
            c
        }
        let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
        cases.push(("one symbol", vec![b'q'; 40_000]));
        let mut skew = vec![b'a'; 40_000];
        for b in 0..255u32 {
            skew.push(b as u8);
        }
        cases.push(("one dominant, 255 singletons", skew));
        cases.push((
            "two symbols",
            (0..40_000u32).map(|i| (i % 2) as u8).collect(),
        ));
        let mut x = 0x9e37_79b9u32;
        cases.push((
            "hash-shaped",
            (0..40_000)
                .map(|_| {
                    x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    (x >> 24) as u8
                })
                .collect(),
        ));
        for (name, data) in cases {
            let counts = counts_of(&data);
            let lens = lengths(&counts);
            for (s, &c) in counts.iter().enumerate() {
                assert_eq!(
                    c > 0,
                    lens[s] > 0,
                    "{name}: symbol {s} occurs {c} times and has code length {}",
                    lens[s]
                );
            }
            // And the encoder must not write a hole either: the first 256 bytes of its
            // output *are* the table, indexed by symbol.
            if let Some(coded) = encode(&data) {
                for &b in &data {
                    assert!(
                        coded[b as usize] > 0,
                        "{name}: the emitted table gives symbol {b} no code"
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;

    /// A length table that is over-subscribed assigns codes that do not fit in
    /// `LIMIT` bits, so the canonical walk runs off the end of `table`. Every
    /// decoder of an untrusted archive reaches this from a 256-byte prefix, so it
    /// has to be a refusal, not a panic.
    #[test]
    fn an_over_subscribed_length_table_is_refused_not_indexed() {
        let mut payload = vec![2u8; 256]; // 256 codes of length 2: Kraft sum is 64
        crate::varint::write_varint(&mut payload, 4);
        payload.extend_from_slice(&[0, 0, 0, 0]);
        let mut out = Vec::new();
        assert!(
            decode(&payload, &mut out, 1 << 20).is_err(),
            "an over-subscribed table must be refused"
        );
    }

    /// The same table with one symbol is legal, so the check must not refuse it.
    #[test]
    fn a_complete_length_table_still_decodes() {
        let data: Vec<u8> = (0..40000u32)
            .map(|i| if i % 3 == 0 { 1u8 } else { 0 })
            .collect();
        let coded = encode(&data).expect("should code");
        let mut out = Vec::new();
        decode(&coded, &mut out, data.len()).unwrap();
        assert_eq!(out, data);
    }

    /// A body cut short must be reported, not zero-filled into plausible bytes.
    #[test]
    fn a_truncated_body_is_refused() {
        let data: Vec<u8> = (0..60000u32).map(|i| (i % 17) as u8).collect();
        let coded = encode(&data).expect("should code");
        let short = &coded[..coded.len() - 64];
        let mut out = Vec::new();
        assert!(
            decode(short, &mut out, data.len()).is_err(),
            "a short body must be refused"
        );
    }
}
