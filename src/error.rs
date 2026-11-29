//! Errors produced by the codec layer.
//!
//! `the container crate` has its own error type and maps these into it at the
//! `BlockCodec` boundary. Keeping a local type means the engine has no
//! dependency on the container crate and stays unit-testable on its own.

use core::fmt;

/// Result alias for codec internals.
pub type Result<T> = core::result::Result<T, Error>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Payload ended before the stream was complete.
    Truncated,
    /// Payload is structurally invalid (bad header, impossible model, ...).
    Corrupt(&'static str),
    /// Decoder would have written more than `expected_len` bytes.
    OutputOverrun { expected: usize, actual: usize },
    /// `expected_len` did not match what the stream decoded to.
    LengthMismatch { expected: usize, actual: usize },
    /// The block needs a codec/feature this build does not provide.
    Unsupported(&'static str),
    /// Encoder refused the request (e.g. input larger than the window allows).
    InvalidInput(&'static str),
    /// An I/O error, with the path and operation named.
    Io(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Truncated => write!(f, "compressed stream truncated"),
            Error::Corrupt(why) => write!(f, "corrupt compressed stream: {why}"),
            Error::OutputOverrun { expected, actual } => write!(
                f,
                "decoded output would exceed declared block length ({actual} > {expected})"
            ),
            Error::LengthMismatch { expected, actual } => {
                write!(f, "decoded {actual} bytes, block declares {expected}")
            }
            Error::Unsupported(what) => write!(f, "unsupported: {what}"),
            Error::InvalidInput(why) => write!(f, "invalid input: {why}"),
            Error::Io(what) => write!(f, "I/O error: {what}"),
        }
    }
}

impl std::error::Error for Error {}
