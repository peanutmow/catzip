// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! The single UI thread's state, and the small helpers every module needs.
//!
//! A Win32 program has one message loop and one state; this is that state. The
//! pointer is written once in `main` before the loop starts and is only ever
//! read on the thread that runs it, which is why it needs no lock.

use std::path::PathBuf;

use catm_core::job::Handle;
use catm_core::model::ArchiveView;
use catm_core::settings::Settings;

use crate::ffi::*;
use crate::frame::TitleButton;
use crate::look::{Palette, Rgb};

pub struct App {
    pub hwnd: HWND,
    pub dispatch: HWND,
    pub dpi: u32,
    pub hc: bool,
    /// The palette in force: resolved from the setting and the system once, at
    /// start and whenever the person picks another one. `pal` is what every
    /// painted pixel reads, and `accent` is the one colour that comes from
    /// Windows rather than from `look`.
    pub dark: bool,
    pub accent: Rgb,
    pub pal: Palette,
    /// Whether this window is the active one: a title bar draws its name greyed
    /// when it is not.
    pub active: bool,
    /// The title bar cell under the pointer, and the one held down.
    pub title_hot: Option<TitleButton>,
    pub title_pressed: Option<TitleButton>,
    /// The menu bar and its popups.
    pub menus: crate::menu::Menus,
    /// The path bar's browse button under the pointer.
    pub browse_hot: bool,
    /// The drop zone's action under the pointer, and the one held down.
    pub empty_hot: Option<usize>,
    pub empty_pressed: Option<usize>,
    pub font: HFONT,
    /// The painted toolbar's hover state.
    pub bar: crate::bar::Bar,
    /// The list's row model and selection.
    pub rows: crate::list::ListState,
    /// The two halves of the status bar, built once per change.
    pub status_left: String,
    pub status_right: String,
    /// The archive on screen, and its path.
    pub view: Option<ArchiveView>,
    pub path: Option<PathBuf>,
    pub settings: Settings,
    pub job: Option<Handle>,
    /// The dialog's HWND while one is modal.
    pub dialog: HWND,
    /// The result the modal loop returns once the dialog closes.
    pub modal: Option<usize>,
    pub progress: Option<crate::dialogs::ProgressUi>,
    pub add: Option<crate::dialogs::AddUi>,
    pub trace: Option<std::fs::File>,
    pub dump: Option<PathBuf>,
    pub phase: String,
    pub detail: String,
    pub start_tick: u64,
    pub open_ms: u64,
    pub advanced_shown: bool,
    pub filter: Option<String>,
    /// What the screenshot or keyboard harness asked for, so a golden image and
    /// a keyboard transcript are reproducible.
    pub hook_state: String,
    pub hook_select: Option<usize>,
    pub hook_sources: Vec<PathBuf>,
    pub hook_archive: Option<PathBuf>,
    pub hook_dest: Option<PathBuf>,
    pub closing: bool,
}

static mut APP: *mut App = std::ptr::null_mut();

#[allow(static_mut_refs)]
pub fn app() -> &'static mut App {
    // SAFETY: written once before the message loop starts, only touched on the
    // thread that runs it.
    unsafe { &mut *APP }
}

/// Hand the state to the program. Called once, from `main`.
pub fn install(a: Box<App>) {
    let leaked = Box::leak(a);
    // SAFETY: one write before any message is handled.
    unsafe {
        APP = leaked;
    }
}

/// This window's DPI, or 96 before one exists: the geometry helpers are used by
/// tests and by the first messages a window receives, neither of which has run
/// `install` yet.
pub fn dpi() -> i32 {
    // SAFETY: a read of the pointer installed once in `main`; null means "no
    // window yet", which answers 96 rather than faulting.
    unsafe {
        if APP.is_null() {
            96
        } else {
            (*APP).dpi as i32
        }
    }
}

/// Scale a 96-dpi measurement to this window's DPI.
pub fn d(v: i32) -> i32 {
    // SAFETY: a pure integer helper.
    unsafe { MulDiv(v, dpi(), 96) }
}

pub fn trace(line: &str) {
    let a = app();
    if let Some(f) = a.trace.as_mut() {
        use std::io::Write;
        // SAFETY: a read of the millisecond counter, which is not a timer.
        let now = unsafe { GetTickCount64() } - a.start_tick;
        let _ = writeln!(f, "{now:>7} ms  {line}");
        let _ = f.flush();
    }
}

pub fn message_box(title: &str, text: &str, flags: UINT) -> i32 {
    let t = wide(text);
    let c = wide(title);
    // SAFETY: both buffers are NUL-terminated and outlive the call.
    unsafe { MessageBoxW(app().hwnd, t.as_ptr(), c.as_ptr(), flags | MB_SETFOREGROUND) }
}

pub fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

impl App {
    /// What the title bar says: the archive's name, or the program's own when no
    /// archive is open.
    pub fn title_text(&self) -> String {
        match self.path.as_ref() {
            Some(p) => file_name(p),
            None => "CAT Manager".to_string(),
        }
    }
}

pub fn file_name(p: &std::path::Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| p.display().to_string())
}

/// The dump the harnesses read instead of guessing what the window shows.
pub fn write_dump() {
    let a = app();
    let Some(path) = a.dump.clone() else { return };
    let selected = crate::ui::selected_members()
        .first()
        .cloned()
        .unwrap_or_default();
    let text = format!(
        "title={}\nstate={}\ndpi={}\nhc={}\nrows={}\nselected={}\nadvanced={}\nphase={}\nopen_ms={}\narchive={}\n",
        window_text(a.hwnd),
        a.hook_state,
        a.dpi,
        a.hc as u8,
        a.view.as_ref().map(|v| v.rows.len()).unwrap_or(0),
        selected,
        a.advanced_shown as u8,
        a.phase,
        a.open_ms,
        a.path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
    );
    let _ = std::fs::write(path, text);
}
