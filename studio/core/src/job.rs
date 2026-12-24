// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! Work that takes seconds, off the UI thread, with progress and cancellation.
//!
//! Both front-ends are single-threaded message loops, and both must never block
//! in one. A job therefore runs on its own thread and *pushes* events through a
//! [`Sink`]: Win32 turns each one into a posted message, GTK into a
//! main-context callback. There is no timer anywhere in either front-end, no
//! polling and no "pump until done": if nothing happened, no event arrives.
//!
//! Cancellation is a flag plus the paths a cancelled run must not leave behind.
//! [`Cancel::cancel`] sets the flag and removes the staging file or directory
//! *immediately*, on the calling (UI) thread, so the window can say "Cancelled"
//! and mean it; the worker then notices at its next boundary, tears its own
//! state down and reports [`Outcome::Cancelled`]. The Add job opens its staging
//! file with `FILE_SHARE_DELETE` on Windows for exactly this reason: the file can
//! be unlinked while the writer holds it, so a cancel during a long compression
//! leaves no partial archive, not even for a moment.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Instant;

use crate::error::JobError;
use crate::model::ArchiveView;

/// How far along a job is. `total` is `None` while the job cannot know it -
/// "verifying stored payloads" hashes blocks whose count the job does not get
/// from the library - and a front-end shows the text alone in that case rather
/// than drawing a bar that guesses.
#[derive(Debug, Clone)]
pub struct Progress {
    pub done: u64,
    pub total: Option<u64>,
    pub text: String,
}

impl Progress {
    pub fn fraction(&self) -> Option<f64> {
        match self.total {
            Some(t) if t > 0 => Some((self.done.min(t)) as f64 / t as f64),
            _ => None,
        }
    }
}

/// Something the worker wants the window to know.
#[derive(Debug)]
pub enum Event {
    /// The phase name for the progress dialog's title line.
    Phase(String),
    Progress(Progress),
    /// A line for the diagnostics log, when the Add dialog asked for one.
    Log(String),
    /// The job is over. Always the last event, exactly once.
    Done(Outcome),
}

/// What a finished job produced.
#[derive(Debug)]
pub enum Outcome {
    Opened(Box<ArchiveView>),
    Added(AddReport),
    Extracted(ExtractReport),
    Verified(VerifyReport),
    Repaired(RepairReport),
    Preview(PreviewText),
    Info(String),
    Found(Vec<String>),
    Failed(JobError),
    Cancelled,
}

impl Outcome {
    pub fn is_cancelled(&self) -> bool {
        matches!(self, Outcome::Cancelled)
    }

    pub fn is_failure(&self) -> bool {
        matches!(self, Outcome::Failed(_))
    }
}

/// A completed Add.
#[derive(Debug, Clone)]
pub struct AddReport {
    pub archive: PathBuf,
    pub entries: usize,
    pub files: usize,
    pub dirs: usize,
    pub input_bytes: u64,
    pub archive_bytes: u64,
    pub blocks: usize,
    pub seconds: f64,
    /// Stages the writer declined and why, one line each, straight from the
    /// library's summary.
    pub declined: Vec<String>,
}

/// A completed extraction, in the numbers the window prints.
#[derive(Debug, Clone, Default)]
pub struct ExtractReport {
    pub dest: PathBuf,
    pub files: usize,
    pub dirs: usize,
    pub bytes: u64,
    pub blocks: usize,
    pub seconds: f64,
    /// True when the run only verified (`Test`), not wrote.
    pub verify_only: bool,
}

/// A completed verification.
#[derive(Debug, Clone, Default)]
pub struct VerifyReport {
    /// True when only the stored payloads were hashed, false when everything
    /// was decoded and compared against the index.
    pub stored_only: bool,
    pub blocks: usize,
    pub bytes: u64,
    pub seconds: f64,
}

/// A completed repair.
#[derive(Debug, Clone, Default)]
pub struct RepairReport {
    pub out: PathBuf,
    pub damaged: usize,
    pub fixed: usize,
    pub unfixable: usize,
    pub parity_bytes: u64,
    pub verified: bool,
    pub seconds: f64,
}

/// One member, decoded for the View window.
#[derive(Debug, Clone)]
pub struct PreviewText {
    pub member: String,
    pub size: u64,
    /// Empty when the member is binary or over the limit.
    pub text: String,
    pub binary: bool,
    /// True when the member was over the preview limit and was not decoded.
    pub truncated: bool,
    pub limit: u64,
}

/// A cancellation flag, with the paths a cancelled job must not leave behind.
#[derive(Clone, Default)]
pub struct Cancel {
    inner: Arc<CancelInner>,
}

#[derive(Default)]
struct CancelInner {
    flag: AtomicBool,
    files: Mutex<Vec<PathBuf>>,
    dirs: Mutex<Vec<PathBuf>>,
}

impl Cancel {
    pub fn new() -> Cancel {
        Cancel::default()
    }

    /// Stop the job, and remove what it has written so far. Called from the UI
    /// thread; safe to call twice, and safe to call after the job finished.
    pub fn cancel(&self) {
        self.inner.flag.store(true, Ordering::SeqCst);
        if let Ok(mut files) = self.inner.files.lock() {
            for p in files.drain(..) {
                let _ = std::fs::remove_file(&p);
            }
        }
        if let Ok(mut dirs) = self.inner.dirs.lock() {
            for p in dirs.drain(..) {
                remove_tree(&p);
            }
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.inner.flag.load(Ordering::Relaxed)
    }

    /// Register a file a cancelled run must not leave. If the job was already
    /// cancelled, it goes now.
    pub fn arm_file(&self, p: &Path) {
        if self.is_cancelled() {
            let _ = std::fs::remove_file(p);
            return;
        }
        if let Ok(mut files) = self.inner.files.lock() {
            files.push(p.to_path_buf());
        }
        if self.is_cancelled() {
            let _ = std::fs::remove_file(p);
        }
    }

    pub fn disarm_file(&self, p: &Path) {
        if let Ok(mut files) = self.inner.files.lock() {
            files.retain(|q| q != p);
        }
    }

    /// Register a directory tree a cancelled run must not leave.
    pub fn arm_dir(&self, p: &Path) {
        if self.is_cancelled() {
            remove_tree(p);
            return;
        }
        if let Ok(mut dirs) = self.inner.dirs.lock() {
            dirs.push(p.to_path_buf());
        }
        if self.is_cancelled() {
            remove_tree(p);
        }
    }

    pub fn disarm_dir(&self, p: &Path) {
        if let Ok(mut dirs) = self.inner.dirs.lock() {
            dirs.retain(|q| q != p);
        }
    }
}

/// Remove a directory tree, best effort. A file still open elsewhere makes its
/// own removal fail; the worker's own cleanup runs after it has closed the
/// handle, so the second attempt is the one that counts.
pub fn remove_tree(p: &Path) {
    if !p.exists() {
        return;
    }
    let _ = std::fs::remove_dir_all(p);
}

/// The worker's side of the job: the sink, the flag and the clock.
pub struct Ctx {
    sink: Arc<dyn Fn(Event) + Send + Sync>,
    pub cancel: Cancel,
    start: Instant,
}

/// A front-end's event handler. Called on the worker thread; it must marshal,
/// never block and never touch a widget. `Sync` because the job keeps one
/// reference to report a thread that failed to start.
pub type Sink = Box<dyn Fn(Event) + Send + Sync + 'static>;

impl Ctx {
    pub fn phase(&self, s: impl Into<String>) {
        (self.sink)(Event::Phase(s.into()));
    }

    pub fn progress(&self, done: u64, total: Option<u64>, text: impl Into<String>) {
        (self.sink)(Event::Progress(Progress {
            done,
            total,
            text: text.into(),
        }));
    }

    pub fn log(&self, s: impl Into<String>) {
        (self.sink)(Event::Log(s.into()));
    }

    pub fn elapsed(&self) -> f64 {
        self.start.elapsed().as_secs_f64()
    }
}

/// A running job.
pub struct Handle {
    pub label: &'static str,
    pub cancel: Cancel,
    join: Option<JoinHandle<()>>,
}

impl Handle {
    /// Ask the job to stop and remove its partial output. Returns immediately.
    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    /// Wait for the worker to finish. For tests and for shutdown; a window
    /// never calls this from its message loop.
    pub fn wait(&mut self) {
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }

    pub fn is_running(&self) -> bool {
        match &self.join {
            Some(j) => !j.is_finished(),
            None => false,
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // A window that closes mid-job must not leave a thread writing into a
        // file whose path nobody tracks: cancel it, and let it finish on its own.
        if self
            .join
            .as_ref()
            .map(|j| !j.is_finished())
            .unwrap_or(false)
        {
            self.cancel.cancel();
        }
    }
}

/// Start `work` on its own thread and deliver its events to `sink`.
///
/// The thread is named, so a stack dump or a debugger says which job it was.
pub fn spawn(
    label: &'static str,
    sink: Sink,
    cancel: Cancel,
    work: impl FnOnce(&Ctx) -> Outcome + Send + 'static,
) -> Handle {
    let sink: Arc<dyn Fn(Event) + Send + Sync> = Arc::from(sink);
    let ctx_sink = sink.clone();
    let ctx = Ctx {
        sink: ctx_sink,
        cancel: cancel.clone(),
        start: Instant::now(),
    };
    let thread_cancel = cancel.clone();
    let spawned = std::thread::Builder::new()
        .name(format!("catm-{label}").to_lowercase().replace(' ', "-"))
        .spawn(move || {
            let outcome = work(&ctx);
            let outcome = if thread_cancel.is_cancelled() && !matches!(outcome, Outcome::Failed(_))
            {
                Outcome::Cancelled
            } else {
                outcome
            };
            (ctx.sink)(Event::Done(outcome));
        });
    let join = match spawned {
        Ok(j) => Some(j),
        Err(e) => {
            // Report the failure through the same channel, so a front-end has one
            // path and never waits for an event that cannot arrive.
            let err = JobError::new(
                format!("Cannot {label}"),
                format!("A worker thread could not be started: {e}."),
            )
            .with_hint("Close other programs, or try again.");
            (sink)(Event::Done(Outcome::Failed(err)));
            None
        }
    };
    Handle {
        label,
        cancel,
        join,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{channel, Receiver};

    /// A scratch directory that is writable from a POSIX-shell environment too:
    /// `std::env::temp_dir()` follows `TMPDIR`, and an MSYS shell sets it to
    /// `/tmp`, which Windows resolves to `C:\tmp` - a directory at the drive
    /// root, which needs elevation to create.
    fn scratch(name: &str) -> PathBuf {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("tests-scratch")
            .join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn collecting() -> (Sink, Receiver<Event>) {
        let (tx, rx) = channel();
        let sink: Sink = Box::new(move |e| {
            let _ = tx.send(e);
        });
        (sink, rx)
    }

    #[test]
    fn a_job_delivers_its_events_then_one_done() {
        let (sink, rx) = collecting();
        let mut h = spawn("Test", sink, Cancel::new(), |ctx| {
            ctx.phase("Working");
            ctx.progress(1, Some(2), "half");
            Outcome::Info("ok".into())
        });
        h.wait();
        let mut events = Vec::new();
        while let Ok(e) = rx.try_recv() {
            events.push(e);
        }
        assert!(matches!(events[0], Event::Phase(_)));
        assert!(matches!(events[1], Event::Progress(_)));
        assert!(matches!(events.last(), Some(Event::Done(Outcome::Info(_)))));
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e, Event::Done(_)))
                .count(),
            1
        );
    }

    #[test]
    fn a_cancelled_job_reports_cancelled_not_its_result() {
        let (sink, rx) = collecting();
        let cancel = Cancel::new();
        let c2 = cancel.clone();
        let mut h = spawn("Test", sink, cancel, move |_| {
            while !c2.is_cancelled() {
                std::thread::yield_now();
            }
            Outcome::Info("finished anyway".into())
        });
        // Give the worker a moment to start, then cancel.
        std::thread::sleep(std::time::Duration::from_millis(20));
        h.cancel();
        h.wait();
        let mut last = None;
        while let Ok(e) = rx.try_recv() {
            if let Event::Done(o) = e {
                last = Some(o);
            }
        }
        assert!(matches!(last, Some(Outcome::Cancelled)));
    }

    #[test]
    fn a_cancel_removes_the_armed_file_at_once() {
        let dir = scratch("cancel-file");
        let f = dir.join("part.catzip");
        std::fs::write(&f, b"partial").unwrap();
        let c = Cancel::new();
        c.arm_file(&f);
        assert!(f.exists());
        c.cancel();
        assert!(!f.exists(), "the armed file is unlinked by cancel() itself");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_cancel_removes_the_armed_directory_at_once() {
        let dir = scratch("cancel-dir");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub").join("a"), b"x").unwrap();
        let c = Cancel::new();
        c.arm_dir(&dir);
        c.cancel();
        assert!(!dir.exists());
    }

    #[test]
    fn arming_after_a_cancel_removes_immediately() {
        let dir = scratch("cancel-late");
        let f = dir.join("late.catzip");
        std::fs::write(&f, b"x").unwrap();
        let c = Cancel::new();
        c.cancel();
        c.arm_file(&f);
        assert!(!f.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn progress_fraction_needs_a_total() {
        let p = Progress {
            done: 1,
            total: None,
            text: String::new(),
        };
        assert!(p.fraction().is_none());
        let p = Progress {
            done: 5,
            total: Some(10),
            text: String::new(),
        };
        assert_eq!(p.fraction(), Some(0.5));
        let p = Progress {
            done: 50,
            total: Some(10),
            text: String::new(),
        };
        assert_eq!(p.fraction(), Some(1.0));
    }
}
