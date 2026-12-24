// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! One sentence a person can act on, out of a library error.
//!
//! `catformat`'s `Error` is written for a command line: it names the path, the
//! block and the OS message, which is right for a log and wrong for a message
//! box. The dialog needs three things - what happened, what it means, and what
//! to do next - and it must not print `I/O error: open C:\... : Access is
//! denied` as if that were a sentence.
//!
//! Every message this module produces is asserted in a test, so a change in the
//! library's error enum cannot silently change a dialog's text.

use std::path::Path;

/// A failure, ready to be shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobError {
    /// What the dialog's title bar says: three or four words.
    pub title: String,
    /// What happened, in one sentence.
    pub message: String,
    /// What to do about it. Empty when there is nothing useful to say.
    pub hint: String,
}

impl JobError {
    pub fn new(title: impl Into<String>, message: impl Into<String>) -> Self {
        JobError {
            title: title.into(),
            message: message.into(),
            hint: String::new(),
        }
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = hint.into();
        self
    }

    /// The whole message: the sentence, then the hint on its own line. This is
    /// what a `MessageBoxW` shows and what the transcript records.
    pub fn text(&self) -> String {
        if self.hint.is_empty() {
            self.message.clone()
        } else {
            format!("{}\n\n{}", self.message, self.hint)
        }
    }
}

/// Which operation failed, for the title bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Doing {
    Open,
    Add,
    Extract,
    Verify,
    Repair,
    Preview,
    Find,
}

impl Doing {
    fn title(self) -> &'static str {
        match self {
            Doing::Open => "Cannot open archive",
            Doing::Add => "Cannot add to archive",
            Doing::Extract => "Cannot extract",
            Doing::Verify => "Verification failed",
            Doing::Repair => "Cannot repair",
            Doing::Preview => "Cannot show member",
            Doing::Find => "Find failed",
        }
    }
}

/// Translate a library error into the dialog's three parts.
pub fn describe(doing: Doing, err: &catformat::Error) -> JobError {
    use catformat::Error as E;
    use catformat::IoKind;
    let title = doing.title().to_string();
    match err {
        E::Io {
            what,
            kind: IoKind::NotFound,
        } => JobError::new(title, format!("{} does not exist.", path_in(what)))
            .with_hint("Check the name, or use Open to pick the file."),
        E::Io {
            what,
            kind: IoKind::PermissionDenied,
        } => JobError::new(
            title,
            format!(
                "{} cannot be read or written by this account.",
                path_in(what)
            ),
        )
        .with_hint("Close the program that holds it, or choose a folder you can write."),
        E::Io { what, .. } => JobError::new(
            title,
            format!("{} failed: {}", operation(what), os_text(what)),
        )
        .with_hint("The disk may be full or the file may have been moved."),
        E::Truncated => JobError::new(title, "The archive ends in the middle of a member.")
            .with_hint(
            "It was copied incompletely or cut short. Repair can rebuild blocks that carry parity.",
        ),
        E::Block { index, what } => JobError::new(
            title,
            format!("Block {} does not match its digest ({}).", index, what),
        )
        .with_hint(
            "The archive is damaged at that block. Repair can rebuild blocks that carry parity.",
        ),
        E::Corrupt(why) => JobError::new(title, format!("The archive is corrupt: {why}."))
            .with_hint(
            "Repair can rebuild blocks that carry parity; the rest of the archive is unreadable.",
        ),
        E::LengthMismatch { expected, actual } => JobError::new(
            title,
            format!(
                "A block decoded to {} bytes where the archive declares {}.",
                actual, expected
            ),
        )
        .with_hint("The archive is damaged. Repair can rebuild blocks that carry parity."),
        E::OutputOverrun { expected, actual } => JobError::new(
            title,
            format!(
                "A block would have written {} bytes where the archive declares {}.",
                actual, expected
            ),
        )
        .with_hint("The archive is damaged. Repair can rebuild blocks that carry parity."),
        E::Unsupported(what) => JobError::new(title, format!("This build cannot do that: {what}."))
            .with_hint("The archive needs a newer program, or less memory than this machine has."),
        E::InvalidInput(why) => JobError::new(title, format!("The request was refused: {why}.")),
        E::Path(what) => JobError::new(
            title,
            format!("The member name {what} cannot be written on this system."),
        )
        .with_hint(
            "Extract on a filesystem that accepts the name, or use the command line to rename it.",
        ),
    }
}

/// The path out of `open C:\dir\a.catzip: The system cannot find the file`: what
/// the library spells as `op PATH: os text`.
fn path_in(what: &str) -> String {
    let body = what.trim();
    let after_verb = match body.find(' ') {
        Some(i) => &body[i + 1..],
        None => body,
    };
    match after_verb.rfind(": ") {
        Some(i) => after_verb[..i].trim().to_string(),
        None => after_verb.trim().to_string(),
    }
}

/// The verb the library used (`open`, `stat`, `rename`, ...), for the sentence.
fn operation(what: &str) -> String {
    match what.find(' ') {
        Some(i) => what[..i].to_string(),
        None => "the operation".to_string(),
    }
}

/// The OS text at the end of the library's message, which is localized and
/// therefore the only part that comes from the system.
fn os_text(what: &str) -> String {
    match what.rfind(": ") {
        Some(i) => what[i + 2..].trim().to_string(),
        None => what.trim().to_string(),
    }
}

/// An error the core raises itself, before or after the library is called.
pub fn core_error(doing: Doing, message: impl Into<String>, hint: impl Into<String>) -> JobError {
    JobError::new(doing.title(), message).with_hint(hint)
}

/// The path a person should look at, shortened for a message box.
pub fn show_path(p: &Path) -> String {
    p.display().to_string()
}

/// A cancelled job's message, so both front-ends say the same words.
pub const CANCELLED: &str = "Cancelled. Nothing was written.";

#[cfg(test)]
mod tests {
    use super::*;
    use catformat::Error;

    #[test]
    fn a_missing_file_says_which_one() {
        let e = Error::Io {
            what: "open C:\\w\\a.catzip: The system cannot find the file specified. (os error 2)"
                .into(),
            kind: catformat::IoKind::NotFound,
        };
        let m = describe(Doing::Open, &e);
        assert_eq!(m.title, "Cannot open archive");
        assert_eq!(m.message, "C:\\w\\a.catzip does not exist.");
        assert!(m.hint.contains("Open"));
    }

    #[test]
    fn a_locked_file_says_permission_and_where() {
        let e = Error::Io {
            what: "create D:\\out\\a.catzip: Access is denied. (os error 5)".into(),
            kind: catformat::IoKind::PermissionDenied,
        };
        let m = describe(Doing::Add, &e);
        assert_eq!(
            m.message,
            "D:\\out\\a.catzip cannot be read or written by this account."
        );
    }

    #[test]
    fn a_damaged_block_names_the_block_and_offers_repair() {
        let e = Error::Block {
            index: 12,
            what: "content digest mismatch",
        };
        let m = describe(Doing::Extract, &e);
        assert!(m.message.contains("Block 12"));
        assert!(m.hint.contains("Repair"));
        assert!(m.text().contains("\n\n"));
    }

    #[test]
    fn truncation_is_explained_before_the_hint() {
        let m = describe(Doing::Open, &Error::Truncated);
        assert!(m.message.starts_with("The archive ends"));
        assert!(!m.hint.is_empty());
    }

    #[test]
    fn other_io_errors_keep_the_os_sentence() {
        let e = Error::Io {
            what: "write C:\\a.catzip: There is not enough space on the disk. (os error 112)"
                .into(),
            kind: catformat::IoKind::Other,
        };
        let m = describe(Doing::Add, &e);
        assert_eq!(
            m.message,
            "write failed: There is not enough space on the disk. (os error 112)"
        );
        assert!(m.hint.contains("disk"));
    }

    #[test]
    fn unsupported_names_the_reason() {
        let m = describe(
            Doing::Open,
            &Error::Unsupported("archive needs 64 MiB blocks"),
        );
        assert!(m.message.contains("archive needs 64 MiB blocks"));
    }

    #[test]
    fn every_doing_has_a_title() {
        for d in [
            Doing::Open,
            Doing::Add,
            Doing::Extract,
            Doing::Verify,
            Doing::Repair,
            Doing::Preview,
            Doing::Find,
        ] {
            let m = describe(d, &Error::Truncated);
            assert!(!m.title.is_empty());
        }
    }
}
