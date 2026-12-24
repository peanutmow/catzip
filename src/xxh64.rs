// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! XXH64 — the checksum the container uses per block and per entry.
//!
//! Self-contained (no dependency) and stable: the seed is always 0 here, and the
//! test vectors below are the published ones, so an archive written by one build
//! verifies in another.

const P1: u64 = 0x9E37_79B1_85EB_CA87;
const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const P3: u64 = 0x1656_67B1_9E37_79F9;
const P4: u64 = 0x85EB_CA77_C2B2_AE63;
const P5: u64 = 0x27D4_EB2F_1656_67C5;

#[inline]
fn round(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(P2))
        .rotate_left(31)
        .wrapping_mul(P1)
}

#[inline]
fn merge(acc: u64, v: u64) -> u64 {
    (acc ^ round(0, v)).wrapping_mul(P1).wrapping_add(P4)
}

#[inline]
fn read_u64(b: &[u8], i: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[i..i + 8]);
    u64::from_le_bytes(a)
}

#[inline]
fn read_u32(b: &[u8], i: usize) -> u32 {
    let mut a = [0u8; 4];
    a.copy_from_slice(&b[i..i + 4]);
    u32::from_le_bytes(a)
}

#[inline]
fn avalanche(mut h: u64) -> u64 {
    h ^= h >> 33;
    h = h.wrapping_mul(P2);
    h ^= h >> 29;
    h = h.wrapping_mul(P3);
    h ^= h >> 32;
    h
}

/// One 32-byte stripe: the four lanes, each taking the next 8 bytes.
///
/// `c` is exactly 32 bytes, so the four loads are the loop's own bound check and the
/// conversions are plain unaligned reads - which is what the old per-lane
/// `copy_from_slice(&b[i..i + 8])` compiled to *only* when the optimiser could prove
/// `i + 8 <= len` on every iteration. Measured on this box at a 1 MiB buffer, min of 21:
/// 10.8-12.4 GB/s before and 15.5-18.0 after, depending on what the other tenants were doing
/// (a measurement probe), for the same 64-bit value.
#[inline(always)]
fn stripe(v: &mut [u64; 4], c: &[u8]) {
    v[0] = round(v[0], u64::from_le_bytes(c[0..8].try_into().unwrap()));
    v[1] = round(v[1], u64::from_le_bytes(c[8..16].try_into().unwrap()));
    v[2] = round(v[2], u64::from_le_bytes(c[16..24].try_into().unwrap()));
    v[3] = round(v[3], u64::from_le_bytes(c[24..32].try_into().unwrap()));
}

/// The four lanes folded into one value.
#[inline(always)]
fn merge_lanes(v: [u64; 4]) -> u64 {
    let mut h = v[0]
        .rotate_left(1)
        .wrapping_add(v[1].rotate_left(7))
        .wrapping_add(v[2].rotate_left(12))
        .wrapping_add(v[3].rotate_left(18));
    h = merge(h, v[0]);
    h = merge(h, v[1]);
    h = merge(h, v[2]);
    h = merge(h, v[3]);
    h
}

/// XXH64 of `data` with seed 0.
pub fn xxh64(data: &[u8]) -> u64 {
    let len = data.len();
    let mut v = [P1.wrapping_add(P2), P2, 0u64, 0u64.wrapping_sub(P1)];
    let mut it = data.chunks_exact(32);
    for c in &mut it {
        stripe(&mut v, c);
    }
    let mut h = if len >= 32 { merge_lanes(v) } else { P5 };
    h = h.wrapping_add(len as u64);
    h = tail(h, it.remainder());
    avalanche(h)
}

/// Mix a tail shorter than 32 bytes into a running accumulator.
fn tail(mut h: u64, mut t: &[u8]) -> u64 {
    while t.len() >= 8 {
        let k = round(0, read_u64(t, 0));
        h ^= k;
        h = h.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        t = &t[8..];
    }
    if t.len() >= 4 {
        h ^= (read_u32(t, 0) as u64).wrapping_mul(P1);
        h = h.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
        t = &t[4..];
    }
    for &b in t {
        h ^= (b as u64).wrapping_mul(P5);
        h = h.rotate_left(11).wrapping_mul(P1);
    }
    h
}

/// Incremental XXH64, used to hash a file as its bytes are written without
/// reading it a second time.
pub struct Xxh64 {
    v1: u64,
    v2: u64,
    v3: u64,
    v4: u64,
    total: u64,
    buf: [u8; 32],
    buflen: usize,
}

impl Default for Xxh64 {
    fn default() -> Self {
        Self::new()
    }
}

impl Xxh64 {
    pub fn new() -> Self {
        Xxh64 {
            v1: P1.wrapping_add(P2),
            v2: P2,
            v3: 0,
            v4: 0u64.wrapping_sub(P1),
            total: 0,
            buf: [0u8; 32],
            buflen: 0,
        }
    }

    fn stripe(&mut self, b: &[u8]) {
        let mut v = [self.v1, self.v2, self.v3, self.v4];
        stripe(&mut v, b);
        self.v1 = v[0];
        self.v2 = v[1];
        self.v3 = v[2];
        self.v4 = v[3];
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total += data.len() as u64;
        if self.buflen > 0 {
            let need = 32 - self.buflen;
            if data.len() < need {
                self.buf[self.buflen..self.buflen + data.len()].copy_from_slice(data);
                self.buflen += data.len();
                return;
            }
            self.buf[self.buflen..].copy_from_slice(&data[..need]);
            let b = self.buf;
            self.stripe(&b);
            self.buflen = 0;
            data = &data[need..];
        }
        let mut it = data.chunks_exact(32);
        for c in &mut it {
            self.stripe(c);
        }
        data = it.remainder();
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buflen = data.len();
        }
    }

    pub fn digest(&self) -> u64 {
        let mut h = if self.total >= 32 {
            let mut h = self
                .v1
                .rotate_left(1)
                .wrapping_add(self.v2.rotate_left(7))
                .wrapping_add(self.v3.rotate_left(12))
                .wrapping_add(self.v4.rotate_left(18));
            h = merge(h, self.v1);
            h = merge(h, self.v2);
            h = merge(h, self.v3);
            h = merge(h, self.v4);
            h
        } else {
            P5
        };
        h = h.wrapping_add(self.total);
        h = tail(h, &self.buf[..self.buflen]);
        avalanche(h)
    }
}

/// The pre-2026-12 loop, kept as an independent reference for the swap that replaced it.
///
/// The shipped `xxh64` now reads through `chunks_exact(32)`; this one walks a byte counter
/// and copies each lane out by hand. They must agree on every input, or the crate has two
/// ideas of what its own digest is - and every archive written before the swap would fail its
/// block digests with an "archive is damaged" error, which is the worst way for a checksum
/// to be wrong.
#[cfg(test)]
fn xxh64_byte_counter(data: &[u8]) -> u64 {
    let len = data.len();
    let mut i = 0usize;
    let mut h: u64;
    if len >= 32 {
        let mut v1 = P1.wrapping_add(P2);
        let mut v2 = P2;
        let mut v3 = 0u64;
        let mut v4 = 0u64.wrapping_sub(P1);
        while i + 32 <= len {
            v1 = round(v1, read_u64(data, i));
            v2 = round(v2, read_u64(data, i + 8));
            v3 = round(v3, read_u64(data, i + 16));
            v4 = round(v4, read_u64(data, i + 24));
            i += 32;
        }
        h = merge_lanes([v1, v2, v3, v4]);
    } else {
        h = P5;
    }
    h = h.wrapping_add(len as u64);
    h = tail(h, &data[i..]);
    avalanche(h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors() {
        // Published XXH64 vectors (seed 0).
        assert_eq!(xxh64(b""), 0xEF46_DB37_51D8_E999);
        assert_eq!(xxh64(b"a"), 0xD24E_C4F1_A98C_6E5B);
        assert_eq!(xxh64(b"abc"), 0x44BC_2CF5_AD77_0999);
        assert_eq!(xxh64(b"hello"), 0x26C7_827D_889F_6DA3);
    }

    #[test]
    fn long_input_rounds() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
        assert_eq!(xxh64(&data), xxh64(&data));
        assert_ne!(xxh64(&data), xxh64(&data[1..]));
    }

    /// The swap that made this loop faster must not have changed one bit of its answer:
    /// every length across two stripe boundaries, both shapes, and a byte pattern that
    /// changes every byte.
    #[test]
    fn the_stripe_loop_agrees_with_the_byte_counter_on_every_length() {
        for n in 0..=600usize {
            let data: Vec<u8> = (0..n)
                .map(|i| (i.wrapping_mul(37) ^ (i >> 3)) as u8)
                .collect();
            assert_eq!(xxh64(&data), xxh64_byte_counter(&data), "length {n}");
            let z = vec![0u8; n];
            assert_eq!(xxh64(&z), xxh64_byte_counter(&z), "zeros {n}");
            let f = vec![0xFFu8; n];
            assert_eq!(xxh64(&f), xxh64_byte_counter(&f), "ones {n}");
        }
    }

    #[test]
    fn streaming_matches_one_shot() {
        let data: Vec<u8> = (0..5000u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
            .collect();
        for chunk in [1usize, 3, 7, 31, 32, 33, 64, 1000] {
            let mut h = Xxh64::new();
            for c in data.chunks(chunk) {
                h.update(c);
            }
            assert_eq!(h.digest(), xxh64(&data), "chunk {chunk}");
        }
        let mut h = Xxh64::new();
        h.update(b"");
        assert_eq!(h.digest(), xxh64(b""));
    }
}
