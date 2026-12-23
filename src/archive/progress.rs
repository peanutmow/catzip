//! Optional, opt-in progress snapshots for the long-running archive operations.
//!
//! The library never prints anything. A caller that wants to show a live status line
//! installs a [`ProgressCallback`]; a caller that does not pays one `if` per finished
//! block. The callback is deliberately only called at block (or window) boundaries:
//! a per-byte hook would put a virtual call into the codec loops.

use std::fmt;
use std::sync::Arc;

/// A snapshot of how far a pack, extraction or verification has got.
///
/// `bytes_done` and `blocks_done` count work that has actually finished, not work that
/// was merely queued: a compressed block is reported once it has been encoded and
/// handed to the output, an extracted chunk once its bytes have been verified and
/// written, and a stored payload once its digest has matched. A snapshot is advisory and can arrive
/// from a worker thread; callers should treat a lower number as stale rather than as
/// a rollback.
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
