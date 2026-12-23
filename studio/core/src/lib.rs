// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! CAT Manager's core: everything a window needs, and nothing a window is.
//!
//! Two front-ends share this crate - `studio/win` (Win32) and `studio/linux`
//! (GTK3) - so it may not assume a toolkit, a thread model, a message loop or a
//! file dialog. It owns instead:
//!
//! - [`model`]: the archive listing a list view draws (Name, Size, Packed,
//!   Ratio, Modified), sorting, and the counts the status bar shows;
//! - [`job`]: work that takes seconds, with progress, cancellation and a result,
//!   started on a worker thread and delivered through a sink the front-end
//!   turns into a posted message or a main-context callback. No timers: every
//!   event is pushed by the worker when it has something to say;
//! - [`ops`]: every call into `catformat`. Both front-ends go through here, so
//!   no front-end links the format crate directly and none of them can invent a
//!   behaviour the library does not have;
//! - [`error`]: one sentence a person can act on, from a library error;
//! - [`settings`]: what the Add dialog remembers, and the Advanced switch;
//! - [`shell`]: the context-menu entries the Tools checkbox adds and removes,
//!   as data - the registry write itself is Win32's.
//!
//! The rule that shapes the job layer: the UI thread never blocks. Nothing here
//! opens an archive, hashes a byte or writes a file on the calling thread.

/// The library's own result type, re-exported so `model` can say what it
/// returns without the front-ends naming `catformat`.
pub type Result<T> = std::result::Result<T, catformat::Error>;

pub mod error;
pub mod fmt;
pub mod job;
pub mod model;
pub mod ops;
pub mod profile;
pub mod settings;
pub mod shell;

pub use error::JobError;
pub use job::{Cancel, Event, Handle, Outcome, Progress, Sink};
pub use model::{ArchiveView, Column, Opened, Row};
pub use profile::ProfileChoice;
