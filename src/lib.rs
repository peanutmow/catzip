// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! CAT — a block-based archive format with per-block codec choice.
//!
//! The codec engines live under `lz`, `cm`, `fast`, `filters`, `rc`, `varint`
//! and `stats`; the container is in [`archive`], and the per-block chooser
//! is in [`codec`].
//!
//! Library rules: `std` only, no `unsafe`, decode is total over hostile input.

#![deny(unsafe_code)]

pub mod archive;
pub mod cdc;
pub mod codec;
pub mod error;
pub mod varint;

// Codec engines. Kept at the crate root so their internal
// `crate::rc` / `crate::filters` paths stay intact.
pub mod cm;
pub mod fast;
pub mod filters;
pub mod jsonkeys;
pub mod logts;
pub mod ltpl;
pub mod lz;
pub mod huff;
pub mod pq;
pub mod rans;
pub mod rc;
pub mod recdate;
pub mod rectab;
pub mod records;
pub mod scratch;
pub mod stats;
pub mod x86ctx;

/// A reversible text transform: a cost-gated word dictionary plus optional case, digit and
/// space folds, self-inverting, with the dictionary carried in the stream.
///
/// It is **inert**: nothing in the crate calls it, it carries no filter id, no feature bit
/// and no format version, and it cannot change an archive byte. It exists because the
/// measured evaluation of a text transform in front of the `ultra` lane
/// (`the measurement log` §140, the earlier notes) is only reproducible
/// with the transform itself in the tree; the id it would have needed is taken. The module's
/// own unit tests pin the round trip on adversarial bytes, which is the property any future
/// user of it needs first.
pub mod textdict;

pub mod crc32;
pub mod xxh64;

/// The container replay: filter id 11's forward transform and its inverse.
///
/// It lives in the library, not in the measurement probes, because the archive *and* the probes must run
/// one implementation: the filter is recorded on a block only where this module's inverse has
/// already reproduced it, and a probe that restated the same file with a second copy could
/// prove a container the writer does not actually write.
pub mod replay;

pub use archive::{
    create, create_stream, Archive, Entry, EntryKind, Options, Progress, ProgressCallback,
    RecoveryGroup, RepairReport, Summary,
};
pub use codec::Profile;
pub use error::{Error, IoKind, Result};
