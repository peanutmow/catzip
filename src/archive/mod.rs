//! The CAT container: metadata, blocks, index, footer.
//!
//! Public surface:
//! - [`Writer`]/[`create`] to build an archive,
//! - [`Archive`] to list, test, extract one member or everything.
//!
//! The format itself is specified in `the format specification`.

pub mod entry;
pub mod format;
pub mod index;
pub mod pathsafe;
pub mod reader;
pub mod writer;

pub use entry::{Entry, EntryKind};
pub use index::{BlockDesc, Index};
pub use reader::{Archive, ExtractReport, RecoveryGroup, RepairReport};
pub use writer::{create, create_stream, default_threads, plan_threads, Options, Summary, PLAN_WIDTH};

/// Library-level convenience: compress `inputs` into `archive`.
pub fn compress(archive: &std::path::Path, inputs: &[std::path::PathBuf], opts: &Options) -> crate::Result<Summary> {
    writer::create(archive, inputs, opts)
}

pub use crate::codec::Profile;
