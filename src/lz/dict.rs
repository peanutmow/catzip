// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! Dictionary training for small blocks/files (Milestone D).
//!
//! The container owns where a dictionary lives and which blocks reference it; this
//! module owns *how its bytes are chosen*. Two trainers, both deterministic and
//! both `O(total_input)`:
//!
//! * [`sample_dictionary`] — evenly spaced segments. The naive baseline, and what
//!   `a measurement probe` used before this existed.
//! * [`train_dictionary`] — a COVER-style greedy selector. Count `k`-mer
//!   frequencies over the training samples, score every candidate segment by how
//!   many *repeated* `k`-mers it contains, then repeatedly take the best segment
//!   and mark its `k`-mers as covered, so later picks add new material instead of
//!   duplicating what is already in the dictionary.
//!
//! COVER (the algorithm `zstd --train` implements) uses suffix-array `k`-mer
//! frequency and a segment cover; this is the same idea with a `HashMap` of hashed
//! `k`-mers and lazily re-scored segments — the suffix-array buys speed at a size
//! where dictionary training is a batch job, and hashing keeps this module small
//! enough to audit. Credit: Zstandard's dictionary builder (`ZDICT_trainFromBuffer`,
//! Yann Collet), which in turn follows the "dictionary selection" literature; see
//! the original engine's `the bibliography`.
//!
//! Determinism matters because a dictionary is *shared state*: the same samples and
//! size must give byte-identical bytes on every machine, or an archive written on
//! one host could not be decoded on another. Everything here is integer-only and
//! order-independent (scores tie-break on position, not on hash order).

use std::collections::HashMap;

/// Tunables for [`train_dictionary`]. The defaults are the measured ones from
/// `a measurement probe` (see `the measurement log`).
#[derive(Debug, Clone, Copy)]
pub struct TrainParams {
    /// Target dictionary size in bytes (an upper bound: the trainer stops early
    /// when it runs out of distinct useful material).
    pub size: usize,
    /// Candidate segment length.
    pub segment: usize,
    /// Stride between candidate segment starts.
    pub stride: usize,
    /// `k`-mer length.
    pub kmer: usize,
    /// `k`-mers occurring fewer times than this in the samples are not considered
    /// worth a dictionary slot (they are one-off text, not shared structure). Kept
    /// low because the score is a capped sum: raising it just discards vocabulary.
    pub min_count: u32,
}

impl Default for TrainParams {
    fn default() -> Self {
        Self {
            size: 64 * 1024,
            segment: 256,
            stride: 64,
            kmer: 8,
            min_count: 4,
        }
    }
}

#[inline]
fn kmer_hash(data: &[u8], pos: usize, k: usize) -> u32 {
    // FNV-1a over `k` bytes: cheap, and we only need bucket identity, not order.
    let mut h: u32 = 0x811C_9DC5;
    for &b in &data[pos..pos + k] {
        h = (h ^ b as u32).wrapping_mul(0x0100_0193);
    }
    h
}

/// Evenly spaced segments: the baseline trainer.
pub fn sample_dictionary(samples: &[&[u8]], params: TrainParams) -> Vec<u8> {
    let total: usize = samples.iter().map(|s| s.len()).sum();
    if total == 0 || params.size == 0 {
        return Vec::new();
    }
    let seg = params.segment.max(1);
    let wanted = params.size.div_ceil(seg).max(1);
    let mut out = Vec::with_capacity(params.size);
    let stride = (total.saturating_sub(seg)) / wanted.max(1);
    let mut taken = 0usize;
    'outer: for i in 0..wanted {
        let mut off = i * stride.max(1);
        for s in samples {
            if off < s.len() {
                let end = (off + seg).min(s.len());
                out.extend_from_slice(&s[off..end]);
                taken += 1;
                if out.len() >= params.size || taken >= wanted {
                    break 'outer;
                }
            }
            off = off.saturating_sub(s.len());
        }
    }
    out.truncate(params.size);
    out
}

/// COVER-style greedy dictionary: segments that cover the most repeated `k`-mers.
///
/// Scoring deliberately uses a *capped* k-mer frequency (`sum of min(count, cap)`)
/// rather than "is this k-mer repeated at all": in a megabyte of text almost every
/// 8-mer repeats somewhere, so a binary test cannot tell shared structure from
/// ordinary prose, and the greedy then just walks the input in order. Measured:
/// the uncapped/binary version was 13 points *worse* than even sampling on enwik8.
pub fn train_dictionary(samples: &[&[u8]], params: TrainParams) -> Vec<u8> {
    /// Scoring cap per k-mer: a phrase that appears 500 times is not 50x more
    /// useful than one that appears 10 times, and without the cap the greedy
    /// collapses onto the most repetitive region of the input.
    const CAP: u32 = 16;

    let total: usize = samples.iter().map(|s| s.len()).sum();
    let k = params.kmer.max(2);
    let seg = params.segment.max(k);
    let stride = params.stride.max(1);
    if params.size == 0 || total < k * 2 {
        // Nothing to learn from (and a caller asking for a dictionary from an
        // empty/tiny sample set is better told "no" than handed noise).
        return Vec::new();
    }
    if seg > total {
        return sample_dictionary(samples, params);
    }

    // Pass 1: k-mer frequencies across the samples.
    let mut freq: HashMap<u32, u32> = HashMap::new();
    for s in samples {
        if s.len() < k {
            continue;
        }
        for pos in 0..=(s.len() - k) {
            let e = freq.entry(kmer_hash(s, pos, k)).or_insert(0);
            *e = e.saturating_add(1);
        }
    }

    /// Capped sum of the frequencies of the k-mers a segment contains, skipping
    /// k-mers already represented in the dictionary.
    #[allow(clippy::too_many_arguments)]
    fn score(
        s: &[u8],
        pos: usize,
        seg: usize,
        k: usize,
        freq: &HashMap<u32, u32>,
        covered: &HashMap<u32, ()>,
        min_count: u32,
        cap: u32,
    ) -> u32 {
        let end = (pos + seg).min(s.len());
        if end < pos + k {
            return 0;
        }
        let mut total = 0u32;
        let mut p = pos;
        while p + k <= end {
            let h = kmer_hash(s, p, k);
            if !covered.contains_key(&h) {
                let c = freq.get(&h).copied().unwrap_or(0);
                if c >= min_count {
                    total = total.saturating_add(c.min(cap));
                }
            }
            p += 1;
        }
        total
    }

    // Candidate segments, in a heap keyed by (score desc, sample asc, pos asc): the
    // ordering is what makes the result machine-independent.
    #[derive(PartialEq, Eq)]
    struct Cand {
        score: u32,
        sample: usize,
        pos: usize,
    }
    impl Ord for Cand {
        fn cmp(&self, other: &Self) -> std::cmp::Ordering {
            self.score
                .cmp(&other.score)
                .then(other.sample.cmp(&self.sample))
                .then(other.pos.cmp(&self.pos))
        }
    }
    impl PartialOrd for Cand {
        fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
            Some(self.cmp(other))
        }
    }

    let mut heap: std::collections::BinaryHeap<Cand> = std::collections::BinaryHeap::new();
    for (si, s) in samples.iter().enumerate() {
        if s.len() < seg {
            continue;
        }
        let mut pos = 0usize;
        while pos + seg <= s.len() {
            let sc = score(
                s,
                pos,
                seg,
                k,
                &freq,
                &HashMap::new(),
                params.min_count,
                CAP,
            );
            if sc > 0 {
                heap.push(Cand {
                    score: sc,
                    sample: si,
                    pos,
                });
            }
            pos += stride;
        }
    }

    // Pass 2: lazy greedy. Pop the best candidate, re-score it against what is
    // covered now, and either take it or push it back with its new score.
    let mut covered: HashMap<u32, ()> = HashMap::new();
    let mut out: Vec<u8> = Vec::with_capacity(params.size);
    while out.len() < params.size {
        let Some(top) = heap.pop() else { break };
        let s = samples[top.sample];
        let now = score(s, top.pos, seg, k, &freq, &covered, params.min_count, CAP);
        if now == 0 {
            continue;
        }
        if now < top.score {
            heap.push(Cand { score: now, ..top });
            continue;
        }
        // Take it.
        let end = (top.pos + seg).min(s.len());
        let take = (params.size - out.len()).min(end - top.pos);
        out.extend_from_slice(&s[top.pos..top.pos + take]);
        let mut p = top.pos;
        while p + k <= top.pos + take {
            covered.insert(kmer_hash(s, p, k), ());
            p += 1;
        }
    }
    if out.is_empty() {
        return sample_dictionary(samples, params);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn corpus() -> Vec<u8> {
        let mut v = Vec::new();
        for i in 0..400 {
            v.extend_from_slice(
                format!(
                    "record {i:04}: status=active region=eu-west tier={}\n",
                    i % 5
                )
                .as_bytes(),
            );
        }
        v
    }

    #[test]
    fn range_and_empty_inputs() {
        let p = TrainParams {
            size: 4096,
            ..Default::default()
        };
        assert!(train_dictionary(&[], p).is_empty());
        assert!(sample_dictionary(&[], p).is_empty());
        assert!(train_dictionary(&[b"short"], p).is_empty());
        let p0 = TrainParams {
            size: 0,
            ..Default::default()
        };
        assert!(train_dictionary(&[&corpus()], p0).is_empty());
        let out = train_dictionary(&[&corpus()], p);
        assert!(!out.is_empty());
        assert!(out.len() <= 4096, "dictionary must respect the size cap");
    }

    #[test]
    fn training_is_deterministic() {
        let data = corpus();
        let samples: Vec<&[u8]> = data.chunks(500).collect();
        let p = TrainParams {
            size: 2048,
            ..Default::default()
        };
        let a = train_dictionary(&samples, p);
        let b = train_dictionary(&samples, p);
        assert_eq!(
            a, b,
            "a shared dictionary must be byte-identical every time"
        );
        assert!(!a.is_empty());
        // And the same holds for the naive trainer.
        assert_eq!(
            sample_dictionary(&samples, p),
            sample_dictionary(&samples, p)
        );
    }

    #[test]
    fn training_prefers_repeated_material_over_one_off_text() {
        // Samples: one repeated record shape, plus noise that occurs once.
        let mut repeated = Vec::new();
        for i in 0..200 {
            repeated.extend_from_slice(format!("alpha beta gamma delta {i} epsilon\n").as_bytes());
        }
        let mut noise = Vec::new();
        let mut x = 0x1234_5678u32;
        for _ in 0..20000 {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            noise.push((x >> 16) as u8);
        }
        let samples: Vec<&[u8]> = vec![&repeated, &repeated, &noise];
        let dict = train_dictionary(
            &samples,
            TrainParams {
                size: 1024,
                ..Default::default()
            },
        );
        assert!(!dict.is_empty());
        // The dictionary must contain mostly printable record text, not noise.
        let printable = dict
            .iter()
            .filter(|b| b.is_ascii_graphic() || **b == b' ' || **b == b'\n')
            .count();
        assert!(
            printable * 4 > dict.len() * 3,
            "expected repeated text, got {printable}/{} printable bytes",
            dict.len()
        );
    }

    #[test]
    fn training_beats_naive_sampling_on_held_out_blocks() {
        // The point of the trainer: a dictionary built from repeated structure should
        // compress unseen blocks of the same family no worse than an even sample.
        use crate::lz::{encode_dict_block, LzParams};
        let corpus = corpus();
        let half = corpus.len() / 2;
        let (train, test) = corpus.split_at(half);
        let samples: Vec<&[u8]> = train.chunks(400).collect();
        let p = TrainParams {
            size: 2048,
            ..Default::default()
        };
        let cover = train_dictionary(&samples, p);
        let sample = sample_dictionary(&samples, p);
        let params = LzParams::balanced();
        let total = |dict: &[u8]| -> usize {
            test.chunks(512)
                .filter(|b| b.len() > 64)
                .map(|b| encode_dict_block(b, &params, dict, 1).len())
                .sum()
        };
        let (a, b) = (total(&cover), total(&sample));
        assert!(
            a <= b,
            "COVER dictionary ({a}) should not be worse than an even sample ({b})"
        );
    }
}
