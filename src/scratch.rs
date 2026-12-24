// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! Per-worker scratch, so a block does not allocate its working set again.
//!
//! Every encoder in the tree builds its tables per block: the `fast` lane's hash head
//! and chain ring, its split streams, and the word transform's open-addressing table.
//! Measured on the 24-thread pool, that churn is what the lane is bound by, not
//! instructions (the earlier notes §2.108: removing one oversized per-worker table
//! bought 15-25 % at `-T 24` for 1 % at `-T 1`, archives byte-identical), so the
//! buffers are held in a thread-local and reused across blocks.
//!
//! This module holds only what the consumer modules share: the refill helper and the
//! allocation counter its regression tests read. The buffers themselves live beside
//! their owners (`filters::WORD_TABLE`, `fast::TOKEN_TABLES`, `fast::SPLIT_STREAMS`)
//! because their element types are private to those modules.
//!
//! Nothing here can change a byte: every buffer is cleared and refilled exactly as the
//! per-block `vec![...]` it replaces, so the payloads and their sizes are identical.

/// Clears `v` and fills it with `n` copies of `val` - the in-place form of
/// `vec![val; n]`, which is what every scratch refill is.
///
/// A refill that has to *grow* the buffer is counted, because that is the property the
/// scratch exists for: after the first block of a given size, a worker must never
/// allocate again. The tests assert the counter stops moving.
pub(crate) fn fill<T: Clone>(v: &mut Vec<T>, n: usize, val: T) {
    if v.capacity() < n {
        note_alloc();
    }
    v.clear();
    v.resize(n, val);
}

std::thread_local! {
    /// Buffers that had to allocate on this worker thread. Per thread, so a test reads
    /// its own count and parallel tests cannot perturb it.
    static ALLOCS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[inline]
fn note_alloc() {
    ALLOCS.with(|c| c.set(c.get() + 1));
}

/// How many scratch buffers have had to allocate on this thread.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn allocs() -> usize {
    ALLOCS.with(|c| c.get())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refill_allocates_once_then_never_again() {
        // The property the per-worker scratch depends on: the second block of the same
        // size reuses the buffer, so a pack of N blocks allocates once, not N times.
        let mut v: Vec<u32> = Vec::new();
        fill(&mut v, 1 << 16, u32::MAX);
        let after_first = allocs();
        assert_eq!(v.len(), 1 << 16);
        assert!(v.iter().all(|&x| x == u32::MAX));
        for _ in 0..4 {
            fill(&mut v, 1 << 16, u32::MAX);
        }
        assert_eq!(
            allocs(),
            after_first,
            "a same-size refill must not allocate"
        );
        // A larger block may grow once and then also settles.
        fill(&mut v, 1 << 17, u32::MAX);
        let after_grow = allocs();
        assert_eq!(after_grow, after_first + 1);
        for _ in 0..4 {
            fill(&mut v, 1 << 17, u32::MAX);
        }
        assert_eq!(allocs(), after_grow);
    }
}
