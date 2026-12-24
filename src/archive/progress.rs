// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! Optional, opt-in progress snapshots for the long-running archive operations.
//!
//! The library never prints anything. A caller that wants to show a live status line
//! installs a [`ProgressCallback`]; a caller that does not pays one `if` per finished
//! block and one `if` per throttled work tick inside an encoder loop. A single slow
//! block therefore still moves: the codec reports bytes of work done every 1024 bytes
//! of a candidate pass, and the writer weights that fraction against the block's raw
//! size until the block finishes and its full weight is credited.

use std::cell::RefCell;
use std::fmt;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

/// A snapshot of how far a pack, extraction or verification has got.
///
/// `bytes_done` and `blocks_done` count work that has actually finished, not work that
/// was merely queued: an extracted chunk is reported once its bytes have been verified
/// and written, and a stored payload once its digest has matched. During a pack,
/// `bytes_done` also includes a byte-weighted estimate of the currently encoding blocks
/// (their codec work so far, never quite reaching their full share until the block is
/// done), so one large block moves the bar instead of showing a spinner. `blocks_done`
/// still counts only blocks that finished. A snapshot is advisory and can arrive from
/// a worker thread; callers should treat a lower number as stale rather than as a
/// rollback.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Progress {
    /// Raw input bytes (pack), decoded bytes (extract/test) or stored payload bytes
    /// (`verify_stored`) completed so far.
    pub bytes_done: u64,
    /// Total of the same unit, when it is known before the work starts. A scan or an
    /// indeterminate stage leaves this `None`.
    pub bytes_total: Option<u64>,
    /// Blocks (or, for a chunk-mapped extraction, members) completed so far.
    pub blocks_done: usize,
    /// Total of the same unit, when known.
    pub blocks_total: Option<usize>,
}

/// A thread-safe progress handler returned to the caller unchanged.
///
/// This is a newtype rather than a bare `Arc<dyn Fn(..)>` so that [`crate::Options`]
/// can keep its `Debug` and `Clone` derives without printing the closure.
#[derive(Clone, Default)]
pub struct ProgressCallback(Option<Arc<dyn Fn(Progress) + Send + Sync>>);

impl ProgressCallback {
    /// Install `f` as the progress handler.
    pub fn new(f: impl Fn(Progress) + Send + Sync + 'static) -> Self {
        ProgressCallback(Some(Arc::new(f)))
    }

    /// Whether a handler is installed. Lets a caller skip assembling a snapshot.
    pub fn is_set(&self) -> bool {
        self.0.is_some()
    }

    /// Deliver one snapshot. No-op when no handler is installed.
    pub fn call(&self, progress: Progress) {
        if let Some(f) = &self.0 {
            f(progress);
        }
    }
}

impl fmt::Debug for ProgressCallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ProgressCallback")
            .field(&if self.is_set() { "set" } else { "unset" })
            .finish()
    }
}

/// The writer's shared progress ledger for one pack.
///
/// Every block has a [`BlockMeter`] holding its byte weight. As a codec loop completes
/// work it calls `plan` (announce a pass) and `tick` (bytes of that pass processed);
/// the meter credits the block monotonically up to 99 % of its weighted share. When the
/// block returns, `finish` credits the remaining share. The sum of all weights is the
/// input's block bytes, so the last block finishing is exactly `bytes_total`.
pub(crate) struct WriterProgress {
    callback: ProgressCallback,
    total_bytes: u64,
    total_blocks: usize,
    /// Sum of every meter's credited byte weight, in thousandths of a byte.
    credited_milli: AtomicU64,
    blocks_done: AtomicUsize,
}

impl WriterProgress {
    pub(crate) fn new(
        callback: ProgressCallback,
        total_bytes: u64,
        total_blocks: usize,
    ) -> Arc<Self> {
        Arc::new(WriterProgress {
            callback,
            total_bytes,
            total_blocks,
            credited_milli: AtomicU64::new(0),
            blocks_done: AtomicUsize::new(0),
        })
    }

    pub(crate) fn emit(&self) {
        let done = (self.credited_milli.load(Ordering::Relaxed) / 1000).min(self.total_bytes);
        self.callback.call(Progress {
            bytes_done: done,
            bytes_total: Some(self.total_bytes),
            blocks_done: self
                .blocks_done
                .load(Ordering::Relaxed)
                .min(self.total_blocks),
            blocks_total: Some(self.total_blocks),
        });
    }

    pub(crate) fn block_meter(self: &Arc<Self>, weight_bytes: u64) -> Arc<BlockMeter> {
        Arc::new(BlockMeter {
            hub: Arc::clone(self),
            weight_milli: weight_bytes.saturating_mul(1000),
            done_units: AtomicU64::new(0),
            planned_units: AtomicU64::new(0),
            credited_milli: AtomicU64::new(0),
        })
    }

    /// Called by the emit loop once a block has been written; only this increments
    /// `blocks_done`. The meter for that block has already credited its full bytes.
    pub(crate) fn block_written(&self) {
        self.blocks_done.fetch_add(1, Ordering::Relaxed);
        self.emit();
    }
}

/// One block's work meter. Shared by the block's worker and its candidate threads; the
/// credited share only ever grows, so concurrent ticks can race without moving the bar
/// backwards.
pub(crate) struct BlockMeter {
    hub: Arc<WriterProgress>,
    weight_milli: u64,
    done_units: AtomicU64,
    planned_units: AtomicU64,
    credited_milli: AtomicU64,
}

impl BlockMeter {
    /// Announce a pass of `units` work (for a CM or PAQ pass, the bytes it will code).
    pub(crate) fn plan(&self, units: u64) {
        self.planned_units
            .fetch_add(units.max(1), Ordering::Relaxed);
        self.refresh();
    }

    /// Report `units` of announced work completed. Ticks are deliberately coarse
    /// (1024 bytes in the CM and PAQ loops): one relaxed add and one branch per KiB,
    /// only when a progress handler is installed.
    pub(crate) fn tick(&self, units: u64) {
        self.done_units.fetch_add(units, Ordering::Relaxed);
        self.refresh();
    }

    fn refresh(&self) {
        let planned = self.planned_units.load(Ordering::Relaxed);
        if planned == 0 {
            return;
        }
        let done = self.done_units.load(Ordering::Relaxed).min(planned);
        let mut target = ((self.weight_milli as u128 * done as u128) / planned as u128) as u64;
        // Never credit the last percent before the block actually returns: a later pass
        // may be announced after this one (dictionary priming, for instance), and the
        // completion call is what takes the block to its full weight.
        target = target.min(self.weight_milli.saturating_sub(self.weight_milli / 100));
        loop {
            let old = self.credited_milli.load(Ordering::Relaxed);
            if target <= old {
                break;
            }
            if self
                .credited_milli
                .compare_exchange_weak(old, target, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                self.hub
                    .credited_milli
                    .fetch_add(target - old, Ordering::Relaxed);
                self.hub.emit();
                break;
            }
        }
    }

    /// The block has returned from its encoder: credit the rest of its byte share.
    pub(crate) fn finish(&self) {
        let old = self
            .credited_milli
            .swap(self.weight_milli, Ordering::Relaxed);
        if self.weight_milli > old {
            self.hub
                .credited_milli
                .fetch_add(self.weight_milli - old, Ordering::Relaxed);
        }
        self.hub.emit();
    }
}

thread_local! {
    /// The meter installed on the thread that is encoding the current block. Candidate
    /// threads receive a clone through `current_meter`/`enter_meter` when they are
    /// spawned; every other caller leaves this untouched and pays one branch per tick.
    static WORK_METER: RefCell<Option<Arc<BlockMeter>>> = const { RefCell::new(None) };
}

/// Restores the thread's previous meter (if any) when dropped.
pub(crate) struct MeterGuard {
    previous: Option<Arc<BlockMeter>>,
}

impl Drop for MeterGuard {
    fn drop(&mut self) {
        let previous = self.previous.take();
        WORK_METER.with(|cell| *cell.borrow_mut() = previous);
    }
}

pub(crate) fn enter_meter(meter: Arc<BlockMeter>) -> MeterGuard {
    let previous = WORK_METER.with(|cell| cell.borrow_mut().replace(meter));
    MeterGuard { previous }
}

pub(crate) fn enter_meter_opt(meter: Option<Arc<BlockMeter>>) -> Option<MeterGuard> {
    meter.map(enter_meter)
}

/// The meter of the block being encoded on this thread, if a progress handler is on.
pub(crate) fn current_meter() -> Option<Arc<BlockMeter>> {
    WORK_METER.with(|cell| cell.borrow().clone())
}

/// Announce work that is about to be done by the current thread's encoder.
pub(crate) fn work_plan(units: u64) {
    if let Some(meter) = current_meter() {
        meter.plan(units);
    }
}
