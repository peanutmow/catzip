// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! Errors produced by the codec layer.
//!
//! `the container crate` has its own error type and maps these into it at the
//! `BlockCodec` boundary. Keeping a local type means the engine has no
//! dependency on the container crate and stays unit-testable on its own.

use core::fmt;

/// Result alias for codec internals.
pub type Result<T> = core::result::Result<T, Error>;

/// The part of a `std::io::Error` a caller can act on.
///
/// `Error` keeps `Clone`/`PartialEq`/`Eq` (tests compare it, and a container error
/// crosses threads by value), which `std::io::Error` does not, so the kind is
/// carried as this instead. Two cases are named because they are the two a user
/// meets; everything else is `Other`, which is what the OS message is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoKind {
    NotFound,
    PermissionDenied,
    Other,
}

impl IoKind {
    pub fn of(e: &std::io::Error) -> Self {
        match e.kind() {
            std::io::ErrorKind::NotFound => IoKind::NotFound,
            std::io::ErrorKind::PermissionDenied => IoKind::PermissionDenied,
            _ => IoKind::Other,
        }
    }

    /// A stable English name for the kind. The OS message in the error text is
    /// localized; this is not, which is what makes it testable and printable.
    pub fn as_str(self) -> &'static str {
        match self {
            IoKind::NotFound => "no such file",
            IoKind::PermissionDenied => "permission denied",
            IoKind::Other => "I/O error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Payload ended before the stream was complete.
    Truncated,
    /// Payload is structurally invalid (bad header, impossible model, ...).
    Corrupt(&'static str),
    /// The same, about one block of the data region, which is named.
    ///
    /// A 1.9 archive proves its content per *block* (`the format specification` §5.5, §9), so a damaged
    /// block is the failure a reader reports most often - and "block content digest
    /// mismatch" on an archive of four hundred blocks names nothing. Every error raised
    /// while reading one block's header or payload is wrapped in this, so the message
    /// says which block the archive disagrees about. The exit status is `Corrupt`'s.
    Block { index: u64, what: &'static str },
    /// Decoder would have written more than `expected_len` bytes.
    OutputOverrun { expected: usize, actual: usize },
    /// `expected_len` did not match what the stream decoded to.
    LengthMismatch { expected: usize, actual: usize },
    /// The block needs a codec/feature this build does not provide, or a resource
    /// this invocation does not have (a memory budget the input does not fit).
    Unsupported(&'static str),
    /// Encoder refused the request (e.g. input larger than the window allows).
    InvalidInput(&'static str),
    /// An I/O error, with the operation and path named, and the OS kind kept, so
    /// `Error::Io { kind: IoKind::NotFound, .. }` is a match rather than a guess at
    /// the English in `what`.
    Io { what: String, kind: IoKind },
    /// A member path this platform cannot store or create, with the offending
    /// path named.
    ///
    /// This is not a corrupt stream. The write side hits it while *reading* a
    /// tree - the archive does not exist yet - and the reader hits it on a name
    /// the destination filesystem cannot represent. Reporting it as
    /// [`Error::Corrupt`] made `catzip compress` exit 2 ("corrupt archive") for a
    /// tree it had refused to archive, and the static reason carried no
    /// filename, so the run said what was wrong but not about which file.
    Path(String),
}

impl Error {
    /// An I/O error from `e`, carrying the message the caller spelled out.
    ///
    /// `what` is the *whole* message - this crate writes `open PATH: <os>` at every
    /// call site - and `e` supplies the [`IoKind`] alone, so no message text changes
    /// when the kind is kept. Build the message with `e` in it, or a reader gets no
    /// OS text at all.
    pub fn io(what: impl fmt::Display, e: &std::io::Error) -> Self {
        Error::Io {
            what: what.to_string(),
            kind: IoKind::of(e),
        }
    }

    /// An I/O-shaped error with no OS error behind it: a worker that panicked, a
    /// rename that produced nothing.
    pub fn io_text(what: impl fmt::Display) -> Self {
        Error::Io {
            what: what.to_string(),
            kind: IoKind::Other,
        }
    }

    /// Was this a path that does not exist?
    ///
    /// The reason the kind is carried: `cat` prints a stable English hint for this
    /// one case, because the OS message underneath it is localized.
    pub fn is_not_found(&self) -> bool {
        matches!(
            self,
            Error::Io {
                kind: IoKind::NotFound,
                ..
            }
        )
    }

    /// The process exit status this error maps to. `cat`'s help prints the table,
    /// and the mapping lives here so it has one owner and one test:
    ///
    /// * `1` nothing was done: a bad command line, an input path the format cannot
    ///   represent, a selector that matched no member, or an I/O error;
    /// * `2` the archive is corrupt - including an overrun, which is what a damaged
    ///   payload does on the way out of the decoder;
    /// * `3` refused: a feature this build does not implement, or a budget this
    ///   invocation does not have.
    ///
    /// The distinction that matters is `2` against everything else: "your archive is
    /// rotten" must never be reported for a command line the tool disliked, and a
    /// corrupt payload must never be reported as `1` - both were true before
    /// `OutputOverrun` was named here.
    pub fn exit_code(&self) -> u8 {
        match self {
            Error::Corrupt(_)
            | Error::Block { .. }
            | Error::Truncated
            | Error::LengthMismatch { .. }
            | Error::OutputOverrun { .. } => 2,
            Error::Unsupported(_) => 3,
            Error::InvalidInput(_) | Error::Path(_) | Error::Io { .. } => 1,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Truncated => write!(f, "compressed stream truncated"),
            Error::Corrupt(why) => write!(f, "corrupt compressed stream: {why}"),
            Error::Block { index, what } => {
                write!(f, "block {index}: corrupt compressed stream: {what}")
            }
            Error::OutputOverrun { expected, actual } => write!(
                f,
                "decoded output would exceed declared block length ({actual} > {expected})"
            ),
            Error::LengthMismatch { expected, actual } => {
                write!(f, "decoded {actual} bytes, block declares {expected}")
            }
            Error::Unsupported(what) => write!(f, "unsupported: {what}"),
            Error::InvalidInput(why) => write!(f, "invalid input: {why}"),
            Error::Io { what, .. } => write!(f, "I/O error: {what}"),
            Error::Path(what) => write!(f, "member path {what}"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_damaged_payload_is_corruption_not_a_usage_error() {
        // `OutputOverrun` is what the decoders raise on hostile input (fast.rs, lz,
        // cm); it used to fall through `cat`'s catch-all to 1, the code a script
        // reads as "the command line or the disk". One class of corruption therefore
        // had two statuses depending on which error the decoder happened to hit.
        for e in [
            Error::OutputOverrun {
                expected: 10,
                actual: 11,
            },
            Error::Corrupt("bad header"),
            Error::Truncated,
            Error::LengthMismatch {
                expected: 1,
                actual: 2,
            },
        ] {
            assert_eq!(e.exit_code(), 2, "{e}");
        }
    }

    #[test]
    fn every_error_has_one_status_and_the_table_is_complete() {
        // One status per meaning, and no variant without a meaning:
        // 1 nothing was done, 2 the archive is corrupt, 3 refused.
        let table: [(Error, u8); 8] = [
            (Error::Corrupt("x"), 2),
            (
                Error::Block {
                    index: 3,
                    what: "x",
                },
                2,
            ),
            (Error::Truncated, 2),
            (
                Error::LengthMismatch {
                    expected: 1,
                    actual: 2,
                },
                2,
            ),
            (
                Error::OutputOverrun {
                    expected: 1,
                    actual: 2,
                },
                2,
            ),
            (Error::Unsupported("no such codec"), 3),
            (Error::InvalidInput("bad name"), 1),
            (Error::Path("C:\\dev\\nul".into()), 1),
        ];
        for (e, want) in table {
            assert_eq!(e.exit_code(), want, "{e}");
        }
        let missing = std::io::Error::new(std::io::ErrorKind::NotFound, "gone");
        assert_eq!(Error::io("open a.catzip: gone", &missing).exit_code(), 1);
        assert_eq!(Error::io_text("worker panicked").exit_code(), 1);
    }

    #[test]
    fn an_io_error_keeps_its_kind_and_its_os_message() {
        let missing = std::io::Error::new(std::io::ErrorKind::NotFound, "The system cannot find");
        let e = Error::io("open a.catzip: The system cannot find", &missing);
        assert!(e.is_not_found());
        // The text is what every call site already wrote, so carrying the kind
        // changed no message a user sees.
        assert_eq!(
            e.to_string(),
            "I/O error: open a.catzip: The system cannot find"
        );
        match &e {
            Error::Io {
                kind: IoKind::NotFound,
                ..
            } => {}
            other => panic!("expected NotFound, got {other:?}"),
        }
        let denied = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        assert_eq!(
            Error::io("create x: denied", &denied),
            Error::Io {
                what: "create x: denied".to_string(),
                kind: IoKind::PermissionDenied
            }
        );
        // A worker that vanished has no OS error behind it, and still says so.
        assert_eq!(
            Error::io_text("decode worker panicked"),
            Error::Io {
                what: "decode worker panicked".to_string(),
                kind: IoKind::Other
            }
        );
        // `Other` is not "not found": the hint must not fire for a disk that said no.
        let full = std::io::Error::new(std::io::ErrorKind::Other, "no space left");
        assert!(!Error::io("write: no space left", &full).is_not_found());
    }

    #[test]
    fn the_kind_names_are_stable_english() {
        // The OS message is localized; these are what `cat` prints instead, so they
        // are pinned as text.
        assert_eq!(IoKind::NotFound.as_str(), "no such file");
        assert_eq!(IoKind::PermissionDenied.as_str(), "permission denied");
        assert_eq!(IoKind::Other.as_str(), "I/O error");
    }
}
