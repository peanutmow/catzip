// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! Deterministic work counters, for comparing encoder variants on a machine
//! whose wall clock cannot be trusted.
//!
//! This box runs the encoder at a quarter of a core (notes an earlier sweep), and a
//! memory-bound pass also *costs more CPU* while a competing process evicts its
//! caches, so neither wall nor CPU time ranks two variants reliably. What is
//! invariant is the work: how many tree steps a search walks, how many relaxations
//! the DP issues and how many write, how many bytes the literal tables touch.
//!
//! The counters compile to nothing unless the `stats` feature is on, so the shipped
//! binary does not pay for them:
//!
//! ```text
//! cargo build --release --offline -p the CLI --features the codec crate/stats
//! cargo run   --release --offline --example workstats --features stats -- <file>
//! ```

/// One counter per kind of work, so a dump reads like a profile.
#[derive(Clone, Copy)]
#[repr(usize)]
pub enum Counter {
    FinderCalls = 0,
    FinderSteps,
    FinderCmpBytes,
    FindShortHits,
    RelaxCalls,
    RelaxWrites,
    RelaxRunCalls,
    RelaxRunLengths,
    RelaxRunWrites,
    RepLengths,
    LiteralPrices,
    DecodeLiterals,
    DecodeMatches,
    DecodeMatchBytes,
    CopyBytes,
    /// One per entropy plan the fast lane prices before coding a split payload.
    PairCostPasses,
    /// One per fast-lane block encoded, trials included.
    FastBlockEncodes,
    Len,
}

#[cfg_attr(not(feature = "stats"), allow(dead_code))]
const NAMES: [&str; Counter::Len as usize] = [
    "finder_calls",
    "finder_steps",
    "finder_cmp_bytes",
    "find_short_hits",
    "relax_calls",
    "relax_writes",
    "relax_run_calls",
    "relax_run_lengths",
    "relax_run_writes",
    "rep_lengths",
    "literal_prices",
    "decode_literals",
    "decode_matches",
    "decode_match_bytes",
    "copy_bytes",
    "pair_cost_passes",
    "fast_block_encodes",
];

#[cfg(feature = "stats")]
mod imp {
    use super::{Counter, NAMES};
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTERS: [AtomicU64; Counter::Len as usize] =
        [const { AtomicU64::new(0) }; Counter::Len as usize];

    #[inline]
    pub fn bump(c: Counter, n: u64) {
    // `Len` is the array's own length used as a terminator; bumping it indexed one past
    // the end. No call site does it, and this is where that would be noticed.
    debug_assert!((c as usize) < Counter::Len as usize, "Len is not a counter");
        COUNTERS[c as usize].fetch_add(n, Ordering::Relaxed);
    }

    pub fn dump() -> String {
        let mut out = String::new();
        for (i, name) in NAMES.iter().enumerate() {
            let v = COUNTERS[i].load(Ordering::Relaxed);
            if v != 0 {
                out.push_str(&format!("{name:20} {v}\n"));
            }
        }
        out
    }

    pub fn reset() {
        for c in COUNTERS.iter() {
            c.store(0, Ordering::Relaxed);
        }
    }
}

#[cfg(not(feature = "stats"))]
mod imp {
    use super::Counter;
    #[inline(always)]
    pub fn bump(_c: Counter, _n: u64) {}
    pub fn dump() -> String {
        String::from("stats feature is off; rebuild with --features stats\n")
    }
    pub fn reset() {}
}

pub use imp::{dump, reset};

/// Add `n` to a counter. Compiles to nothing without the `stats` feature.
#[inline(always)]
pub fn bump(c: Counter, n: u64) {
    imp::bump(c, n);
}
