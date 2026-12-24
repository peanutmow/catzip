// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! CAT Manager for Linux: GTK3 classic, over the same core as the Windows build.
//!
//! The program is the Windows build's, in GTK's controls: a `MenuBar`, a
//! `Toolbar` of `ToolButton`s, a `TreeView` over a `ListStore` in report style, a
//! `StatusBar`, and a row of real `Button`s - three of them on a first run, nine
//! with Advanced on. Nothing here draws a control of its own: no `DrawingArea`,
//! no CSS provider, no gradient, no rounding, no dark-mode switch, no animation.
//!
//! Two rules shape the rest of the file. **The main loop never blocks**: every
//! long call is a `catm_core` job on its own thread, and its events arrive
//! through a `glib` main-context channel - there is no timer, no polling and no
//! `sleep` on this thread. And **one format choice**: the Add dialog's profile
//! list is the core's six names, `ultra` stays on the command line.

mod icons;

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

use catm_core::job::{self, Handle, PreviewText, Sink};
use catm_core::model::{ArchiveView, Column};
use catm_core::ops::{self, AddOptions, ExtractOptions, Overwrite};
use catm_core::profile::ALL as PROFILES;
use catm_core::settings::Settings;
use catm_core::shell::Args;
use catm_core::{Cancel, Event, Outcome};

use gtk::prelude::*;

// The command ids are the Windows build's, so a transcript of one front-end
// reads as the other's.
const CMD_OPEN: usize = 200;
const CMD_CLOSE: usize = 201;
const CMD_EXIT: usize = 202;
const CMD_ADD: usize = 210;
const CMD_EXTRACT_TO: usize = 211;
const CMD_EXTRACT_HERE: usize = 212;
const CMD_VIEW: usize = 213;
const CMD_TEST: usize = 214;
const CMD_VERIFY: usize = 215;
const CMD_INFO: usize = 216;
const CMD_REPAIR: usize = 217;
const CMD_FIND: usize = 218;
const CMD_ADVANCED: usize = 230;
const CMD_ABOUT: usize = 240;

/// The button row: the three a first run shows, then the Advanced six.
const BUTTONS: [(usize, &str, &str); 9] = [
    (CMD_ADD, "_Add to archive...", "Add to archive..."),
    (CMD_EXTRACT_TO, "E_xtract to...", "Extract to..."),
    (CMD_EXTRACT_HERE, "_Extract here", "Extract here"),
    (CMD_VIEW, "_View", "View"),
    (CMD_TEST, "_Test", "Test"),
    (CMD_VERIFY, "_Verify stored", "Verify stored"),
    (CMD_INFO, "_Info", "Info"),
    (
        CMD_REPAIR,
        "_Repair to a new name...",
        "Repair to a new name...",
    ),
    (CMD_FIND, "Fi_nd...", "Find..."),
];

const COLUMNS: [Column; 5] = [
    Column::Name,
    Column::Size,
    Column::Packed,
    Column::Ratio,
    Column::Modified,
];

fn column_width(column: Column) -> i32 {
    match column {
        Column::Name => 340,
        Column::Size => 100,
        Column::Packed => 100,
        Column::Ratio => 64,
        Column::Modified => 140,
    }
}

// ------------------------------------------------------------------ state

struct App {
    window: gtk::Window,
    toolbar: gtk::Toolbar,
    tool_buttons: Vec<(usize, gtk::ToolButton)>,
    tree: gtk::TreeView,
    store: gtk::ListStore,
    columns: Vec<gtk::TreeViewColumn>,
    status: gtk::Statusbar,
    buttons: Vec<(usize, gtk::Button)>,
    advanced_row: gtk::Box,
    advanced_item: gtk::CheckMenuItem,
    /// Member names in display order: the store carries text, and a selection is
    /// read back through this so no sixth column has to exist.
    names: Vec<String>,
    view: Option<ArchiveView>,
    path: Option<PathBuf>,
    filter: Option<String>,
    settings: Settings,
    job: Option<Handle>,
    progress: Option<ProgressUi>,
    phase: String,
    advanced_shown: bool,
    trace: Option<std::fs::File>,
    dump: Option<PathBuf>,
    start: std::time::Instant,
    open_ms: u64,
    dpi: u32,
    hook_state: String,
    hook_select: Option<usize>,
    hook_sources: Vec<PathBuf>,
    hook_archive: Option<PathBuf>,
    hook_dest: Option<PathBuf>,
    send: glib::Sender<Event>,
}

struct ProgressUi {
    dialog: gtk::Dialog,
    phase: gtk::Label,
    detail: gtk::Label,
    bar: gtk::ProgressBar,
}

type AppRef = Rc<RefCell<App>>;

fn dpi_scale(a: &App, value: i32) -> i32 {
    ((value as i64 * a.dpi as i64) / 96).max(1) as i32
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn file_name(path: &std::path::Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| path.display().to_string())
}

impl App {
    fn trace(&mut self, line: &str) {
        let now = self.start.elapsed().as_millis();
        if let Some(file) = self.trace.as_mut() {
            use std::io::Write;
            let _ = writeln!(file, "{now:>7} ms  {line}");
            let _ = file.flush();
        }
    }

    /// The dump the harness reads instead of guessing what the window shows. The
    /// keys are the Windows build's; `hc` has no meaning on GTK and is 0.
    fn write_dump(&self) {
        let Some(path) = self.dump.as_ref() else {
            return;
        };
        let selected = self
            .tree
            .selection()
            .selected_rows()
            .0
            .first()
            .and_then(|p| p.indices().first().copied())
            .and_then(|i| self.names.get(i as usize))
            .cloned()
            .unwrap_or_default();
        let text = format!(
            "title={}\nstate={}\ndpi={}\nhc=0\nrows={}\nselected={}\nadvanced={}\nphase={}\nopen_ms={}\narchive={}\n",
            self.window.title().map(|t| t.to_string()).unwrap_or_default(),
            self.hook_state,
            self.dpi,
            self.view.as_ref().map(|v| v.rows.len()).unwrap_or(0),
            selected,
            self.advanced_shown as u8,
            self.phase,
            self.open_ms,
            self.path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
        );
        let _ = std::fs::write(path, text);
    }
}

// ------------------------------------------------------------------ helpers

fn set_status(a: &App, text: &str) {
    a.status.remove_all(0);
    a.status.push(0, text);
}

fn update_status(a: &App) {
    let line = match a.view.as_ref() {
        None => "No archive open. Use Open, Add to archive, or drop files here.".to_string(),
        Some(view) => match &a.filter {
            Some(pattern) => format!("Find: {pattern} - the list shows the matches only"),
            None => view.status_line(),
        },
    };
    let selected: Vec<String> = selected_members(a);
    let right = match selected.len() {
        0 => String::new(),
        1 => selected[0].clone(),
        n => format!("{n} selected"),
    };
    let text = if right.is_empty() {
        line
    } else {
        format!("{line}    {right}")
    };
    set_status(a, &text);
}

fn selected_members(a: &App) -> Vec<String> {
    let (paths, _model) = a.tree.selection().selected_rows();
    paths
        .iter()
        .filter_map(|p| p.indices().first().copied())
        .filter_map(|i| a.names.get(i as usize).cloned())
        .collect()
}

fn fill_list(a: &mut App) {
    a.store.clear();
    a.names.clear();
    let rows: Vec<[String; 5]> = a
        .view
        .as_ref()
        .map(|view| {
            view.rows
                .iter()
                .filter(|row| match &a.filter {
                    None => true,
                    Some(pattern) => ops::wildcard_match(pattern, &row.name),
                })
                .map(|row| {
                    [
                        row.name.clone(),
                        row.size_text(),
                        row.packed_text(),
                        row.ratio_text(),
                        row.modified_text(),
                    ]
                })
                .collect()
        })
        .unwrap_or_default();
    for cells in &rows {
        let iter = a.store.append();
        for (i, cell) in cells.iter().enumerate() {
            a.store.set_value(&iter, i as u32, &cell.to_value());
        }
        a.names.push(cells[0].clone());
    }
    update_status(a);
}

fn select_row(a: &App, index: usize) {
    let path = gtk::TreePath::from_indicesv(&[index as i32]);
    a.tree.selection().select_path(&path);
    a.tree
        .scroll_to_cell(Some(&path), None::<&gtk::TreeViewColumn>, false, 0.0, 0.0);
    a.tree.grab_focus();
}

fn apply_advanced(a: &mut App) {
    let on = a.advanced_shown;
    a.advanced_item.set_active(on);
    a.advanced_row.set_visible(on);
    for (cmd, button) in a.tool_buttons.iter() {
        if BUTTONS.iter().skip(3).any(|(c, _, _)| c == cmd) {
            button.set_visible(on);
        }
    }
    for (cmd, button) in a.buttons.iter() {
        if BUTTONS.iter().skip(3).any(|(c, _, _)| c == cmd) {
            button.set_visible(on);
        }
    }
}

// ------------------------------------------------------------------- window

fn build_window(a: &App) -> (gtk::Box, gtk::MenuBar) {
    let root = gtk::Box::new(gtk::Orientation::Vertical, 0);
    a.window.add(&root);
    let menubar = gtk::MenuBar::new();
    root.pack_start(&menubar, false, false, 0);
    (root, menubar)
}

fn menu_item(menu: &gtk::Menu, label: &str) -> gtk::MenuItem {
    let item = gtk::MenuItem::with_mnemonic(label);
    menu.append(&item);
    item
}

// ------------------------------------------------------------------ events

fn sink_for(send: glib::Sender<Event>) -> Sink {
    Box::new(move |event: Event| {
        // One send per event; the main loop wakes once. A closed receiver means
        // the window is gone, and the worker's next boundary stops it.
        let _ = send.send(event);
    })
}

fn start_job(a: &mut App, handle: Handle) {
    if let Some(mut old) = a.job.take() {
        old.cancel();
    }
    a.job = Some(handle);
}

fn on_event(ui: &AppRef, event: Event) {
    match event {
        Event::Phase(text) => {
            let mut a = ui.borrow_mut();
            a.phase = text.clone();
            a.trace(&format!("phase {text}"));
            if let Some(progress) = a.progress.as_ref() {
                progress.phase.set_text(&text);
            }
        }
        Event::Progress(progress) => {
            let mut a = ui.borrow_mut();
            let text = progress.text.clone();
            if let Some(ui_progress) = a.progress.as_ref() {
                ui_progress.detail.set_text(&text);
                if let Some(fraction) = progress.fraction() {
                    ui_progress.bar.set_fraction(fraction);
                }
            } else {
                set_status(&a, &text);
            }
        }
        Event::Log(line) => {
            ui.borrow_mut().trace(&format!("log {line}"));
        }
        Event::Done(outcome) => {
            ui.borrow_mut().job = None;
            finish(ui, outcome);
        }
    }
}

fn close_progress(a: &mut App) -> bool {
    match a.progress.take() {
        Some(progress) => {
            // `destroy`, not `close`: a close sends another response and the
            // handler would re-enter the state this call is updating.
            // SAFETY: the dialog is owned by this state and is not entered again.
            unsafe {
                progress.dialog.destroy();
            }
            true
        }
        None => false,
    }
}

fn message(ui: &AppRef, kind: gtk::MessageType, title: &str, text: &str) {
    let parent = ui.borrow().window.clone();
    let dialog = gtk::MessageDialog::new(
        Some(&parent),
        gtk::DialogFlags::MODAL,
        kind,
        gtk::ButtonsType::Ok,
        text,
    );
    dialog.set_title(title);
    dialog.connect_response(|dialog, _| unsafe {
        dialog.destroy();
    });
    dialog.show_all();
}

fn finish(ui: &AppRef, outcome: Outcome) {
    let mut next_open: Option<PathBuf> = None;
    let mut dialog: Option<(gtk::MessageType, String, String)> = None;
    {
        let mut a = ui.borrow_mut();
        close_progress(&mut a);
        match outcome {
            Outcome::Opened(view) => {
                a.filter = None;
                a.path = Some(view.path.clone());
                a.window
                    .set_title(&format!("CAT Manager - {}", file_name(&view.path)));
                a.view = Some(*view);
                fill_list(&mut a);
                a.open_ms = a.start.elapsed().as_millis() as u64;
                let rows = a.view.as_ref().map(|v| v.rows.len()).unwrap_or(0);
                a.trace(&format!("rows {rows}"));
                if let Some(index) = a.hook_select.take() {
                    select_row(&a, index);
                    a.trace(&format!("selected-row {index}"));
                }
            }
            Outcome::Added(report) => {
                a.trace(&format!(
                    "added {} files to {}",
                    report.files,
                    report.archive.display()
                ));
                set_status(
                    &a,
                    &format!(
                        "Added {} files to {} - {} bytes",
                        report.files,
                        file_name(&report.archive),
                        catm_core::fmt::group(report.archive_bytes)
                    ),
                );
                next_open = Some(report.archive.clone());
            }
            Outcome::Extracted(report) => {
                a.trace(&format!(
                    "extracted {} files to {}",
                    report.files,
                    report.dest.display()
                ));
                set_status(
                    &a,
                    &format!(
                        "Extracted {} files, {} bytes to {}",
                        report.files,
                        catm_core::fmt::group(report.bytes),
                        report.dest.display()
                    ),
                );
            }
            Outcome::Verified(report) => {
                dialog = Some((
                    gtk::MessageType::Info,
                    "Verify stored".to_string(),
                    format!(
                        "{} blocks, {} payload bytes, {}.\n\nEvery stored digest matched.",
                        report.blocks,
                        catm_core::fmt::group(report.bytes),
                        catm_core::fmt::elapsed(report.seconds)
                    ),
                ));
            }
            Outcome::Repaired(report) => {
                dialog = Some((
                    gtk::MessageType::Info,
                    "Repair".to_string(),
                    format!(
                        "{} damaged block(s)\n{} rebuilt from parity\n{} unfixable\n\nWrote {}",
                        report.damaged,
                        report.fixed,
                        report.unfixable,
                        report.out.display()
                    ),
                ));
            }
            Outcome::Preview(preview) => {
                show_view(ui, &preview);
            }
            Outcome::Info(text) => {
                dialog = Some((gtk::MessageType::Info, "Info".to_string(), text));
            }
            Outcome::Found(hits) => {
                let text = if hits.is_empty() {
                    "No member matches.".to_string()
                } else {
                    hits.join("\n")
                };
                dialog = Some((gtk::MessageType::Info, "Find".to_string(), text));
            }
            Outcome::Failed(err) => {
                a.phase = format!("failed: {}", err.title);
                a.trace(&format!("failed {}: {}", err.title, err.message));
                let text = err.text();
                dialog = Some((gtk::MessageType::Error, err.title, text));
            }
            Outcome::Cancelled => {
                a.trace("cancelled");
                set_status(&a, catm_core::error::CANCELLED);
            }
        }
        update_status(&a);
        a.write_dump();
    }
    if let Some(path) = next_open {
        open_archive(ui, path);
    }
    if let Some((kind, title, text)) = dialog {
        message(ui, kind, &title, &text);
    }
}

// -------------------------------------------------------------------- jobs

fn open_archive(ui: &AppRef, path: PathBuf) {
    let (send, _) = {
        let a = ui.borrow();
        (a.send.clone(), ())
    };
    {
        let mut a = ui.borrow_mut();
        a.trace(&format!("open {}", path.display()));
    }
    let handle = ops::open(path, sink_for(send), Cancel::new());
    start_job(&mut ui.borrow_mut(), handle);
}

fn with_progress(ui: &AppRef, title: &str, work: impl FnOnce(Sink) -> Handle) {
    let progress = show_progress(ui, title);
    let send = {
        let a = ui.borrow();
        a.send.clone()
    };
    ui.borrow_mut().progress = Some(progress);
    let handle = work(sink_for(send));
    start_job(&mut ui.borrow_mut(), handle);
}

fn cancel_job(ui: &AppRef) {
    let mut a = ui.borrow_mut();
    if let Some(job) = a.job.as_ref() {
        // `cancel` removes the staging file or tree on this thread, so the
        // window can say "Cancelled" without waiting for the worker.
        job.cancel();
    }
    a.phase = "Cancelling".to_string();
    a.trace("cancel");
    if let Some(progress) = a.progress.as_ref() {
        progress.phase.set_text("Cancelling");
        progress.detail.set_text("Removing what this job wrote.");
    }
}

// ---------------------------------------------------------------- dialogs

fn dialog_shell(ui: &AppRef, title: &str, width: i32, height: i32) -> (gtk::Dialog, gtk::Box) {
    let a = ui.borrow();
    let dialog = gtk::Dialog::new();
    dialog.set_title(title);
    dialog.set_transient_for(Some(&a.window));
    dialog.set_modal(true);
    dialog.set_default_size(dpi_scale(&a, width), dpi_scale(&a, height));
    let area = dialog
        .content_area()
        .downcast::<gtk::Box>()
        .expect("a dialog's content area is a box");
    (dialog, area)
}

fn show_progress(ui: &AppRef, title: &str) -> ProgressUi {
    let (dialog, area) = dialog_shell(ui, title, 430, 172);
    area.set_spacing(8);
    let phase = gtk::Label::new(Some(title));
    phase.set_xalign(0.0);
    let detail = gtk::Label::new(Some(""));
    detail.set_xalign(0.0);
    let bar = gtk::ProgressBar::new();
    bar.set_show_text(false);
    area.pack_start(&phase, false, false, 0);
    area.pack_start(&detail, false, false, 0);
    area.pack_start(&bar, false, false, 0);
    let cancel = gtk::Button::with_mnemonic("_Cancel");
    dialog.add_action_widget(&cancel, gtk::ResponseType::Cancel);
    {
        let ui = ui.clone();
        dialog.connect_response(move |_, response| {
            if matches!(
                response,
                gtk::ResponseType::Cancel
                    | gtk::ResponseType::Close
                    | gtk::ResponseType::DeleteEvent
            ) {
                cancel_job(&ui);
            }
        });
    }
    dialog.show_all();
    ProgressUi {
        dialog,
        phase,
        detail,
        bar,
    }
}

fn show_view(ui: &AppRef, preview: &PreviewText) {
    let (dialog, area) = dialog_shell(ui, &format!("View - {}", preview.member), 620, 420);
    let scrolled = gtk::ScrolledWindow::new(None::<&gtk::Adjustment>, None::<&gtk::Adjustment>);
    scrolled.set_shadow_type(gtk::ShadowType::EtchedIn);
    let text = gtk::TextView::new();
    text.set_editable(false);
    text.set_cursor_visible(false);
    let body = if preview.truncated {
        format!(
            "{} is {} bytes, over the {} MiB this window decodes.",
            preview.member,
            catm_core::fmt::group(preview.size),
            preview.limit >> 20
        )
    } else if preview.binary {
        format!(
            "{} is a binary member of {} bytes.",
            preview.member,
            catm_core::fmt::group(preview.size)
        )
    } else {
        preview.text.clone()
    };
    text.buffer()
        .expect("the text view created above has a buffer")
        .set_text(&body);
    scrolled.add(&text);
    area.pack_start(&scrolled, true, true, 0);
    let close = gtk::Button::with_mnemonic("_Close");
    dialog.add_action_widget(&close, gtk::ResponseType::Ok);
    dialog.connect_response(|dialog, _| unsafe {
        dialog.destroy();
    });
    dialog.show_all();
}

fn show_find(ui: &AppRef) {
    let (dialog, area) = dialog_shell(ui, "Find", 400, 130);
    area.set_spacing(8);
    area.pack_start(
        &gtk::Label::with_mnemonic("_Name contains:"),
        false,
        false,
        0,
    );
    let entry = gtk::Entry::new();
    area.pack_start(&entry, false, false, 0);
    dialog.add_button("_Cancel", gtk::ResponseType::Cancel);
    dialog.add_button("_Find", gtk::ResponseType::Ok);
    dialog.set_default_response(gtk::ResponseType::Ok);
    {
        let ui = ui.clone();
        let entry_for_response = entry.clone();
        dialog.connect_response(move |dialog, response| {
            let pattern = entry_for_response.text().to_string();
            // SAFETY: this dialog is no longer used after this response.
            unsafe {
                dialog.destroy();
            }
            if response != gtk::ResponseType::Ok || pattern.trim().is_empty() {
                return;
            }
            let mut a = ui.borrow_mut();
            a.filter = Some(pattern);
            fill_list(&mut a);
        });
    }
    dialog.show_all();
    entry.grab_focus();
}

fn show_open_dialog(ui: &AppRef) {
    let parent = ui.borrow().window.clone();
    let chooser = gtk::FileChooserDialog::new(
        Some("Open archive"),
        Some(&parent),
        gtk::FileChooserAction::Open,
    );
    chooser.add_button("_Cancel", gtk::ResponseType::Cancel);
    chooser.add_button("_Open", gtk::ResponseType::Accept);
    let filter = gtk::FileFilter::new();
    filter.set_name(Some("CAT archives (*.catzip)"));
    filter.add_pattern("*.catzip");
    chooser.add_filter(filter);
    {
        let ui = ui.clone();
        chooser.connect_response(move |chooser, response| {
            let path = if response == gtk::ResponseType::Accept {
                chooser.filename()
            } else {
                None
            };
            // SAFETY: the dialog is no longer used after this response.
            unsafe {
                chooser.destroy();
            }
            if let Some(path) = path {
                open_archive(&ui, path);
            }
        });
    }
    chooser.show_all();
}

/// Extract to: the folder chooser, then - when members would be overwritten -
/// the three-answer prompt, then the job. The prompt is a real `MessageDialog`
/// with Yes / No / Cancel, the same three answers the Windows prompt offers.
fn show_extract_dialog(ui: &AppRef) {
    let (parent, start, archive) = {
        let a = ui.borrow();
        (
            a.window.clone(),
            a.settings
                .last_dir
                .clone()
                .or_else(|| {
                    a.path
                        .as_ref()
                        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
                })
                .unwrap_or_else(|| PathBuf::from(".")),
            a.path.clone(),
        )
    };
    let Some(archive) = archive else {
        message(
            ui,
            gtk::MessageType::Info,
            "Extract to",
            "No archive is open.",
        );
        return;
    };
    let chooser = gtk::FileChooserDialog::new(
        Some("Extract to"),
        Some(&parent),
        gtk::FileChooserAction::SelectFolder,
    );
    chooser.add_button("_Cancel", gtk::ResponseType::Cancel);
    chooser.add_button("_Select", gtk::ResponseType::Accept);
    let _ = chooser.set_current_folder(&start);
    {
        let ui = ui.clone();
        chooser.connect_response(move |chooser, response| {
            let dest = if response == gtk::ResponseType::Accept {
                chooser.filename()
            } else {
                None
            };
            // SAFETY: the dialog is no longer used after this response.
            unsafe {
                chooser.destroy();
            }
            let Some(dest) = dest else { return };
            {
                let mut a = ui.borrow_mut();
                a.settings.remember_dir(&dest);
                a.settings.save();
            }
            let members = {
                let a = ui.borrow();
                selected_members(&a)
            };
            let plan = {
                let a = ui.borrow();
                match a.view.as_ref() {
                    Some(view) => ops::plan_extract(view, &dest, &members),
                    None => Default::default(),
                }
            };
            let mut overwrite = Overwrite::Overwrite;
            if !plan.conflicts.is_empty() {
                let text = format!(
                    "{} of the {} file(s) to extract already exist in\n{}\n\n\
                     Yes: replace them\nNo: keep them and extract the rest\nCancel: extract nothing",
                    plan.conflicts.len(),
                    plan.files,
                    dest.display()
                );
                let answer = ask(&ui_ref(&ui), &text);
                if answer == gtk::ResponseType::Cancel {
                    ui.borrow_mut().trace("extract aborted at the overwrite prompt");
                    return;
                }
                if answer == gtk::ResponseType::No {
                    overwrite = Overwrite::SkipExisting;
                }
            }
            begin_extract(&ui, archive.clone(), dest, members, overwrite);
        });
    }
    chooser.show_all();
}

fn ui_ref(ui: &AppRef) -> AppRef {
    ui.clone()
}

/// The modal prompt, run the blocking way *for the caller* only because GTK's
/// `MessageDialog::run` is the documented modal entry point; the answer is a
/// response type and no job is started while it is up.
fn ask(ui: &AppRef, text: &str) -> gtk::ResponseType {
    let parent = ui.borrow().window.clone();
    let dialog = gtk::MessageDialog::new(
        Some(&parent),
        gtk::DialogFlags::MODAL,
        gtk::MessageType::Warning,
        gtk::ButtonsType::None,
        text,
    );
    dialog.set_title("Extract to");
    dialog.add_button("_Cancel", gtk::ResponseType::Cancel);
    dialog.add_button("_No", gtk::ResponseType::No);
    dialog.add_button("_Yes", gtk::ResponseType::Yes);
    dialog.set_default_response(gtk::ResponseType::Yes);
    // SAFETY: `run` enters a nested loop; nothing else in this program does, and
    // no job is running while the question is asked.
    let answer = unsafe { dialog.run() };
    // SAFETY: the dialog is no longer used after this response.
    unsafe {
        dialog.destroy();
    }
    answer
}

fn begin_extract(
    ui: &AppRef,
    archive: PathBuf,
    dest: PathBuf,
    members: Vec<String>,
    overwrite: Overwrite,
) {
    let threads = ui.borrow().settings.threads;
    {
        let mut a = ui.borrow_mut();
        a.trace(&format!(
            "extract-to {} ({} selected)",
            dest.display(),
            members.len()
        ));
    }
    with_progress(ui, "Extracting", move |sink| {
        ops::extract(
            archive,
            dest,
            members,
            ExtractOptions { threads, overwrite },
            sink,
            Cancel::new(),
        )
    });
}

fn show_add_dialog(ui: &AppRef, sources: Vec<PathBuf>) {
    let (advanced, settings, destination) = {
        let a = ui.borrow();
        (
            a.advanced_shown,
            a.settings.clone(),
            a.settings
                .last_dir
                .clone()
                .map(|d| d.join("archive.catzip"))
                .unwrap_or_else(|| PathBuf::from("archive.catzip")),
        )
    };
    let (dialog, area) = dialog_shell(ui, "Add to archive", 566, if advanced { 452 } else { 214 });
    area.set_spacing(8);

    let row1 = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    row1.pack_start(&gtk::Label::with_mnemonic("_Archive:"), false, false, 0);
    let archive = gtk::Entry::new();
    archive.set_text(&destination.display().to_string());
    row1.pack_start(&archive, true, true, 0);
    area.pack_start(&row1, false, false, 0);

    let row2 = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    row2.pack_start(&gtk::Label::with_mnemonic("_Profile:"), false, false, 0);
    let profile = gtk::ComboBoxText::new();
    for choice in PROFILES {
        profile.append_text(choice.label());
    }
    let selected = PROFILES
        .iter()
        .position(|c| *c == settings.profile)
        .unwrap_or_else(|| {
            PROFILES
                .iter()
                .position(|c| *c == catm_core::profile::ProfileChoice::Balanced)
                .unwrap_or(0)
        });
    profile.set_active(Some(selected as u32));
    row2.pack_start(&profile, false, false, 0);
    area.pack_start(&row2, false, false, 0);

    // The description is the core's own sentence for each name, so the words
    // cannot drift from the ladder.
    let description = gtk::Label::new(Some(PROFILES[selected].description()));
    description.set_xalign(0.0);
    area.pack_start(&description, false, false, 0);
    {
        let description = description.clone();
        profile.connect_changed(move |combo| {
            let index = combo.active().unwrap_or(0) as usize;
            description.set_text(PROFILES[index.min(PROFILES.len() - 1)].description());
        });
    }

    let mut size: Option<gtk::ComboBoxText> = None;
    let mut threads: Option<gtk::SpinButton> = None;
    let mut memory: Option<gtk::SpinButton> = None;
    let mut auto_pool: Option<gtk::CheckButton> = None;
    let mut dedupe: Option<gtk::CheckButton> = None;
    let mut words: Option<gtk::CheckButton> = None;
    let mut recovery: Option<gtk::CheckButton> = None;
    let mut recovery_blocks: Option<gtk::SpinButton> = None;
    let mut log: Option<gtk::CheckButton> = None;
    let mut timings: Option<gtk::CheckButton> = None;

    if advanced {
        let frame = gtk::Frame::new(Some("Advanced"));
        let grid = gtk::Grid::new();
        grid.set_border_width(8);
        grid.set_row_spacing(6);
        grid.set_column_spacing(8);

        let size_combo = gtk::ComboBoxText::new();
        for choice in [
            "Automatic",
            "1 MiB",
            "2 MiB",
            "4 MiB",
            "8 MiB",
            "16 MiB",
            "32 MiB",
            "64 MiB",
        ] {
            size_combo.append_text(choice);
        }
        let size_index = settings
            .block_mib
            .and_then(|mib| {
                [1u32, 2, 4, 8, 16, 32, 64]
                    .iter()
                    .position(|v| *v == mib)
                    .map(|i| i + 1)
            })
            .unwrap_or(0);
        size_combo.set_active(Some(size_index as u32));

        let spin = |min: f64, max: f64, value: f64| {
            let button = gtk::SpinButton::with_range(min, max, 1.0);
            button.set_numeric(true);
            button.set_digits(0);
            button.set_value(value);
            button
        };
        let threads_spin = spin(1.0, 256.0, settings.threads.max(1) as f64);
        let memory_spin = spin(1.0, 4096.0, settings.memory_gib.max(1) as f64);
        let auto_check = gtk::CheckButton::with_label("Memory budgets (_auto)");
        auto_check.set_active(settings.pool_auto);
        let dedupe_check = gtk::CheckButton::with_label("_Dedupe");
        dedupe_check.set_active(settings.dedupe);
        let words_check = gtk::CheckButton::with_label("_Word transform");
        words_check.set_active(settings.words);
        let recovery_check = gtk::CheckButton::with_label("_Recovery records");
        recovery_check.set_active(settings.recovery.is_some());
        let recovery_spin = spin(1.0, 64.0, settings.recovery.unwrap_or(8).max(1) as f64);
        let log_check = gtk::CheckButton::with_label("Write a _log beside the archive");
        log_check.set_active(settings.log);
        let timings_check = gtk::CheckButton::with_label("Log _timings");
        timings_check.set_active(settings.timings);

        grid.attach(&gtk::Label::with_mnemonic("_Size:"), 0, 0, 1, 1);
        grid.attach(&size_combo, 1, 0, 1, 1);
        grid.attach(&gtk::Label::with_mnemonic("_Threads:"), 2, 0, 1, 1);
        grid.attach(&threads_spin, 3, 0, 1, 1);
        grid.attach(&gtk::Label::with_mnemonic("_Memory (GiB):"), 0, 1, 1, 1);
        grid.attach(&memory_spin, 1, 1, 1, 1);
        grid.attach(&auto_check, 2, 1, 2, 1);
        grid.attach(&dedupe_check, 0, 2, 1, 1);
        grid.attach(&words_check, 1, 2, 2, 1);
        grid.attach(&recovery_check, 0, 3, 1, 1);
        grid.attach(&recovery_spin, 1, 3, 1, 1);
        grid.attach(&gtk::Label::new(Some("blocks per group")), 2, 3, 2, 1);
        grid.attach(&log_check, 0, 4, 3, 1);
        grid.attach(&timings_check, 0, 5, 2, 1);
        frame.add(&grid);

        size = Some(size_combo);
        threads = Some(threads_spin);
        memory = Some(memory_spin);
        auto_pool = Some(auto_check);
        dedupe = Some(dedupe_check);
        words = Some(words_check);
        recovery = Some(recovery_check);
        recovery_blocks = Some(recovery_spin);
        log = Some(log_check);
        timings = Some(timings_check);
    }

    dialog.add_button("_Cancel", gtk::ResponseType::Cancel);
    dialog.add_button("_OK", gtk::ResponseType::Ok);
    dialog.set_default_response(gtk::ResponseType::Ok);
    {
        let ui = ui.clone();
        dialog.connect_response(move |dialog, response| {
            // SAFETY: the dialog is no longer used after this response.
            unsafe {
                dialog.destroy();
            }
            if response != gtk::ResponseType::Ok {
                return;
            }
            let mut settings = ui.borrow().settings.clone();
            let index = profile.active().unwrap_or_else(|| {
                PROFILES
                    .iter()
                    .position(|c| *c == catm_core::profile::ProfileChoice::Balanced)
                    .unwrap_or(0) as u32
            }) as usize;
            settings.profile = PROFILES[index.min(PROFILES.len() - 1)];
            if let Some(spin) = &threads {
                settings.threads = (spin.value() as usize).max(1);
            }
            if let Some(spin) = &memory {
                settings.memory_gib = (spin.value() as u64).max(1);
            }
            if let Some(check) = &auto_pool {
                settings.pool_auto = check.is_active();
            }
            if let Some(check) = &dedupe {
                settings.dedupe = check.is_active();
            }
            if let Some(check) = &words {
                settings.words = check.is_active();
            }
            if let Some(check) = &log {
                settings.log = check.is_active();
            }
            if let Some(check) = &timings {
                settings.timings = check.is_active();
            }
            settings.recovery = match (&recovery, &recovery_blocks) {
                (Some(check), Some(spin)) if check.is_active() => {
                    Some((spin.value() as u32).max(1))
                }
                _ => None,
            };
            settings.block_mib = size.as_ref().and_then(|combo| match combo.active() {
                None | Some(0) => None,
                Some(chosen) => Some([1u32, 2, 4, 8, 16, 32, 64][(chosen as usize - 1).min(6)]),
            });
            let destination = PathBuf::from(archive.text().to_string());
            if let Some(dir) = destination.parent() {
                if !dir.as_os_str().is_empty() {
                    settings.remember_dir(dir);
                }
            }
            settings.save();
            let mut chosen: Vec<PathBuf> = sources.clone();
            if chosen.is_empty() {
                if let Some(path) = ui.borrow().path.clone() {
                    chosen.push(path);
                }
            }
            let options = settings.add_options();
            {
                let mut a = ui.borrow_mut();
                a.settings = settings;
                a.trace(&format!(
                    "add {} source(s) -> {}",
                    chosen.len(),
                    destination.display()
                ));
            }
            with_progress(&ui, "Adding to archive", move |sink| {
                ops::add(destination, chosen, options, sink, Cancel::new())
            });
        });
    }
    dialog.show_all();
    {
        let mut a = ui.borrow_mut();
        a.trace("add-dialog");
    }
}

// ------------------------------------------------------------------ commands

fn command(ui: &AppRef, cmd: usize) {
    match cmd {
        CMD_OPEN => show_open_dialog(ui),
        CMD_CLOSE => {
            let mut a = ui.borrow_mut();
            a.view = None;
            a.path = None;
            a.filter = None;
            a.window.set_title("CAT Manager");
            fill_list(&mut a);
            a.trace("close-archive");
        }
        CMD_EXIT => {
            let window = ui.borrow().window.clone();
            window.close();
        }
        CMD_ADD => show_add_dialog(ui, Vec::new()),
        CMD_EXTRACT_TO => show_extract_dialog(ui),
        CMD_EXTRACT_HERE => {
            let (path, members) = {
                let a = ui.borrow();
                (a.path.clone(), selected_members(&a))
            };
            let Some(path) = path else {
                message(ui, gtk::MessageType::Info, "Extract here", "No archive is open.");
                return;
            };
            let dest = path
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_default();
            begin_extract(ui, path, dest, members, Overwrite::Overwrite);
        }
        CMD_VIEW => {
            let (path, member) = {
                let a = ui.borrow();
                (a.path.clone(), selected_members(&a).into_iter().next())
            };
            let (Some(path), Some(member)) = (path, member) else {
                return;
            };
            let send = {
                let mut a = ui.borrow_mut();
                a.trace(&format!("view {member}"));
                a.send.clone()
            };
            let handle = ops::preview(
                path,
                member,
                ops::PREVIEW_LIMIT,
                sink_for(send),
                Cancel::new(),
            );
            start_job(&mut ui.borrow_mut(), handle);
        }
        CMD_TEST => {
            let (path, threads) = {
                let a = ui.borrow();
                (a.path.clone(), a.settings.threads)
            };
            let Some(path) = path else { return };
            ui.borrow_mut().trace("test");
            with_progress(ui, "Testing the archive", move |sink| {
                ops::test(path, threads, sink, Cancel::new())
            });
        }
        CMD_VERIFY => {
            let (path, threads) = {
                let a = ui.borrow();
                (a.path.clone(), a.settings.threads)
            };
            let Some(path) = path else { return };
            ui.borrow_mut().trace("verify-stored");
            with_progress(ui, "Hashing stored payloads", move |sink| {
                ops::verify_stored(path, threads, sink, Cancel::new())
            });
        }
        CMD_INFO => {
            let path = ui.borrow().path.clone();
            let Some(path) = path else { return };
            ui.borrow_mut().trace("info");
            with_progress(ui, "Reading the archive index", move |sink| {
                ops::info(path, sink, Cancel::new())
            });
        }
        CMD_REPAIR => {
            let path = ui.borrow().path.clone();
            let Some(path) = path else { return };
            let stem = path
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "repaired".to_string());
            let mut out = path.clone();
            out.set_file_name(format!("{stem}-repaired.catzip"));
            {
                let mut a = ui.borrow_mut();
                a.trace(&format!("repair {}", out.display()));
            }
            with_progress(ui, "Repairing into a new archive", move |sink| {
                ops::repair(path, out, sink, Cancel::new())
            });
        }
        CMD_FIND => show_find(ui),
        CMD_ADVANCED => {
            let mut a = ui.borrow_mut();
            a.settings.advanced = !a.settings.advanced;
            a.advanced_shown = a.settings.advanced;
            a.settings.save();
            apply_advanced(&mut a);
            let shown = a.advanced_shown as u8;
            a.trace(&format!("advanced {}", shown));
        }
        CMD_ABOUT => message(
            ui,
            gtk::MessageType::Info,
            "About CAT Manager",
            "CAT Manager\n\nAdds to, extracts from, tests and repairs CAT archives, using GTK's own \
             controls.\n\nCAT is append-only: this program never deletes a member from an archive \
             and never rewrites one.",
        ),
        _ => {}
    }
}

fn sort_by(ui: &AppRef, column: Column) {
    let mut a = ui.borrow_mut();
    let mut ascending = true;
    {
        let Some(view) = a.view.as_mut() else { return };
        let (current, was) = view.sort;
        ascending = if current == column { !was } else { true };
        view.sort_rows(column, ascending);
    }
    for (index, view_column) in a.columns.iter().enumerate() {
        let mine = COLUMNS[index] == column;
        view_column.set_sort_indicator(mine);
        if mine {
            view_column.set_sort_order(if ascending {
                gtk::SortType::Ascending
            } else {
                gtk::SortType::Descending
            });
        }
    }
    fill_list(&mut a);
}

// -------------------------------------------------------------------- hooks

fn apply_state_hook(ui: &AppRef) {
    let (state, archive, sources, dest) = {
        let a = ui.borrow();
        (
            a.hook_state.clone(),
            a.hook_archive.clone(),
            a.hook_sources.clone(),
            a.hook_dest.clone(),
        )
    };
    match state.as_str() {
        "open" | "selection" | "advanced-off" | "advanced-on" | "failed" => {
            if let Some(path) = archive {
                open_archive(ui, path);
            }
        }
        "add" => match archive {
            Some(path) => open_archive(ui, path),
            None => show_add_dialog(ui, sources),
        },
        "progress" => {
            if let Some(corpus) = sources.first().cloned() {
                let dest = dest.unwrap_or_else(|| PathBuf::from("progress.catzip"));
                let options = AddOptions {
                    profile: catm_core::profile::ProfileChoice::Max,
                    ..AddOptions::default()
                };
                with_progress(ui, "Adding to archive", move |sink| {
                    ops::add(dest, vec![corpus], options, sink, Cancel::new())
                });
            }
        }
        "prompt" => {
            if let Some(path) = archive {
                open_archive(ui, path);
            }
            if let (Some(view), Some(dest)) = (ui.borrow().view.clone(), dest) {
                let plan = ops::plan_extract(&view, &dest, &[]);
                if !plan.conflicts.is_empty() {
                    let text = format!(
                        "{} of the {} file(s) to extract already exist in\n{}\n\n\
                         Yes: replace them\nNo: keep them and extract the rest\nCancel: extract nothing",
                        plan.conflicts.len(),
                        plan.files,
                        dest.display()
                    );
                    let ui2 = ui.clone();
                    let _ = ask(&ui2, &text);
                }
            }
        }
        _ => {
            if let Some(path) = archive {
                open_archive(ui, path);
            } else if !sources.is_empty() {
                show_add_dialog(ui, sources);
            }
        }
    }
}

fn main() {
    if gtk::init().is_err() {
        eprintln!("cat-manager-gtk: GTK could not be initialised; is DISPLAY set?");
        std::process::exit(1);
    }
    let args = Args::parse(std::env::args());
    if args.shell.is_some() {
        // `catm_core::shell` is the Windows registry integration: two verbs for
        // the Explorer classes, a command line with `%1`. Linux has no such key
        // to write or remove, so the tool says so and changes nothing.
        println!("cat-manager-gtk: the context-menu integration is Windows-only.");
        return;
    }
    if let Some(home) = env("CATM_HOME") {
        std::env::set_var("XDG_CONFIG_HOME", home);
    }

    let start = std::time::Instant::now();
    let dpi = env("CATM_DPI")
        .and_then(|v| v.trim_end_matches('%').trim().parse::<u32>().ok())
        .unwrap_or(96)
        .max(48);
    if dpi != 96 {
        // One system font, scaled: the point size follows the harness's DPI, so
        // a shot at 192 is the same layout twice as large.
        if let Some(settings) = gtk::Settings::default() {
            let points = ((dpi as f64) * 9.0 / 96.0).round().max(6.0) as u32;
            settings.set_gtk_font_name(Some(&format!("Sans {points}")));
        }
    }

    let trace = env("CATM_TRACE").and_then(|path| {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .ok()
    });
    let dump = env("CATM_DUMP").map(PathBuf::from);
    let state = env("CATM_STATE").unwrap_or_default();
    let mut sources: Vec<PathBuf> = env("CATM_SOURCES")
        .map(|list| {
            list.split(';')
                .filter(|p| !p.is_empty())
                .map(PathBuf::from)
                .collect()
        })
        .unwrap_or_default();
    sources.extend(args.add.clone());

    let (send, receiver) = glib::MainContext::channel::<Event>(glib::Priority::DEFAULT_IDLE);

    let window = gtk::Window::new(gtk::WindowType::Toplevel);
    window.set_title("CAT Manager");
    window.set_default_size((920 * dpi as i32) / 96, (580 * dpi as i32) / 96);
    window.connect_destroy(|_| gtk::main_quit());

    let store = gtk::ListStore::new(&[
        glib::Type::STRING,
        glib::Type::STRING,
        glib::Type::STRING,
        glib::Type::STRING,
        glib::Type::STRING,
    ]);
    let tree = gtk::TreeView::with_model(&store);
    tree.set_headers_clickable(true);
    tree.selection().set_mode(gtk::SelectionMode::Multiple);

    let mut columns = Vec::new();
    for (index, column) in COLUMNS.iter().enumerate() {
        let renderer = gtk::CellRendererText::new();
        if matches!(*column, Column::Size | Column::Packed | Column::Ratio) {
            // The numeric columns right-align: a column of numbers is read by
            // its digits, not by its leading edge.
            renderer.set_property("xalign", 1.0f32);
        }
        let view_column = gtk::TreeViewColumn::new();
        view_column.set_title(column.title());
        view_column.set_clickable(true);
        view_column.set_resizable(true);
        view_column.set_min_width((column_width(*column) * dpi as i32) / 96);
        gtk::prelude::TreeViewColumnExt::pack_start(&view_column, &renderer, true);
        gtk::prelude::TreeViewColumnExt::add_attribute(
            &view_column,
            &renderer,
            "text",
            index as i32,
        );
        tree.append_column(&view_column);
        columns.push(view_column);
    }

    let status = gtk::Statusbar::new();
    let toolbar = gtk::Toolbar::new();
    toolbar.set_style(gtk::ToolbarStyle::BothHoriz);

    let mut tool_buttons: Vec<(usize, gtk::ToolButton)> = Vec::new();
    for (cmd, label) in [
        (CMD_OPEN, "Open"),
        (CMD_ADD, "Add to archive..."),
        (CMD_EXTRACT_TO, "Extract to..."),
        (CMD_EXTRACT_HERE, "Extract here"),
        (CMD_VIEW, "View"),
        (CMD_TEST, "Test"),
        (CMD_VERIFY, "Verify stored"),
        (CMD_INFO, "Info"),
        (CMD_REPAIR, "Repair to a new name..."),
        (CMD_FIND, "Find..."),
    ] {
        let button = gtk::ToolButton::new(None::<&gtk::Widget>, Some(label));
        if BUTTONS.iter().skip(3).any(|(c, _, _)| *c == cmd) {
            button.set_no_show_all(true);
        }
        toolbar.insert(&button, -1);
        tool_buttons.push((cmd, button));
    }

    let app = App {
        window: window.clone(),
        toolbar: toolbar.clone(),
        tool_buttons,
        tree: tree.clone(),
        store,
        columns,
        status: status.clone(),
        buttons: Vec::new(),
        advanced_row: gtk::Box::new(gtk::Orientation::Horizontal, 6),
        advanced_item: gtk::CheckMenuItem::with_mnemonic("_Advanced"),
        names: Vec::new(),
        view: None,
        path: None,
        filter: None,
        settings: Settings::load(),
        job: None,
        progress: None,
        phase: String::new(),
        advanced_shown: false,
        trace,
        dump,
        start,
        open_ms: 0,
        dpi,
        hook_state: state.clone(),
        hook_select: env("CATM_SELECT").and_then(|v| v.parse().ok()),
        hook_sources: sources,
        hook_archive: env("CATM_ARCHIVE")
            .map(PathBuf::from)
            .or_else(|| args.open.clone()),
        hook_dest: env("CATM_DEST").map(PathBuf::from),
        send: send.clone(),
    };
    let ui: AppRef = Rc::new(RefCell::new(app));

    // ---- the widgets that need the state
    let root = gtk::Box::new(gtk::Orientation::Vertical, 0);
    window.add(&root);

    {
        let mut a = ui.borrow_mut();
        a.advanced_shown = a.settings.advanced || args.advanced || state == "advanced-on";
    }

    let menubar = gtk::MenuBar::new();
    root.pack_start(&menubar, false, false, 0);
    let file = gtk::Menu::new();
    let archive = gtk::Menu::new();
    let tools = gtk::Menu::new();
    let help = gtk::Menu::new();
    for (label, menu) in [
        ("_File", &file),
        ("_Archive", &archive),
        ("_Tools", &tools),
        ("_Help", &help),
    ] {
        let item = gtk::MenuItem::with_mnemonic(label);
        item.set_submenu(Some(menu));
        menubar.append(&item);
    }
    let mut menu_items: Vec<(usize, gtk::MenuItem)> = Vec::new();
    for (menu, items) in [
        (
            &file,
            vec![
                (CMD_OPEN, "_Open archive..."),
                (CMD_CLOSE, "_Close archive"),
                (CMD_EXIT, "E_xit"),
            ],
        ),
        (
            &archive,
            vec![
                (CMD_ADD, "_Add to archive..."),
                (CMD_EXTRACT_TO, "E_xtract to..."),
                (CMD_EXTRACT_HERE, "Extract _here"),
                (CMD_VIEW, "_View"),
                (CMD_TEST, "_Test"),
                (CMD_VERIFY, "_Verify stored"),
                (CMD_INFO, "_Info"),
                (CMD_REPAIR, "_Repair to a new name..."),
                (CMD_FIND, "Fi_nd..."),
            ],
        ),
        (&help, vec![(CMD_ABOUT, "_About CAT Manager")]),
    ] {
        for (cmd, label) in items {
            menu_items.push((cmd, menu_item(menu, label)));
        }
    }
    {
        // `Advanced`: remembered, off on first run. It is the only item in this
        // menu: the Windows build's second item writes two registry verbs, and
        // `catm_core::shell` is that registry data, so there is no Linux key to
        // write or remove and no item is offered.
        let check = gtk::CheckMenuItem::with_mnemonic("_Advanced");
        tools.append(&check);
        ui.borrow_mut().advanced_item = check;
    }

    root.pack_start(&toolbar, false, false, 0);
    let scrolled = gtk::ScrolledWindow::new(None::<&gtk::Adjustment>, None::<&gtk::Adjustment>);
    scrolled.set_shadow_type(gtk::ShadowType::EtchedIn);
    scrolled.add(&tree);
    root.pack_start(&scrolled, true, true, 0);

    let primary_row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    let advanced_row = ui.borrow().advanced_row.clone();
    let mut buttons: Vec<(usize, gtk::Button)> = Vec::new();
    for (cmd, label, _) in BUTTONS.iter().take(3) {
        let button = gtk::Button::with_mnemonic(label);
        primary_row.pack_start(&button, false, false, 0);
        buttons.push((*cmd, button));
    }
    for (cmd, label, _) in BUTTONS.iter().skip(3) {
        let button = gtk::Button::with_mnemonic(label);
        advanced_row.pack_start(&button, false, false, 0);
        buttons.push((*cmd, button));
    }
    advanced_row.set_no_show_all(true);
    primary_row.set_border_width(6);
    advanced_row.set_border_width(6);
    root.pack_start(&primary_row, false, false, 0);
    root.pack_start(&advanced_row, false, false, 0);
    root.pack_start(&status, false, false, 0);

    // ---- wiring
    {
        let mut a = ui.borrow_mut();
        a.buttons = buttons;
        for (cmd, button) in a.buttons.iter() {
            let ui2 = ui.clone();
            let cmd = *cmd;
            button.connect_clicked(move |_| command(&ui2, cmd));
        }
        for (cmd, button) in a.tool_buttons.iter() {
            let ui2 = ui.clone();
            let cmd = *cmd;
            button.connect_clicked(move |_| command(&ui2, cmd));
        }
        for (cmd, item) in menu_items.iter() {
            let ui2 = ui.clone();
            let cmd = *cmd;
            item.connect_activate(move |_| command(&ui2, cmd));
        }
        let check = a.advanced_item.clone();
        let ui2 = ui.clone();
        check.connect_toggled(move |item| {
            let mut a = ui2.borrow_mut();
            if a.advanced_shown != item.is_active() {
                a.settings.advanced = item.is_active();
                a.advanced_shown = item.is_active();
                a.settings.save();
                apply_advanced(&mut a);
            }
        });
    }
    for index in 0..COLUMNS.len() {
        let ui2 = ui.clone();
        let column = COLUMNS[index];
        ui.borrow().columns[index].connect_clicked(move |_| sort_by(&ui2, column));
    }
    {
        let ui2 = ui.clone();
        tree.selection().connect_changed(move |_| {
            let a = ui2.borrow();
            update_status(&a);
        });
    }
    {
        let ui2 = ui.clone();
        tree.connect_row_activated(move |_, _, _| command(&ui2, CMD_VIEW));
    }
    {
        let ui2 = ui.clone();
        window.connect_delete_event(move |_, _| {
            let mut a = ui2.borrow_mut();
            if let Some(mut job) = a.job.take() {
                // A job still writing must not outlive the window with a staging
                // path nobody tracks: cancel unlinks, wait lets it finish.
                job.cancel();
                job.wait();
            }
            a.settings.save();
            a.trace("close");
            a.write_dump();
            glib::Propagation::Proceed
        });
    }
    {
        let ui2 = ui.clone();
        window.drag_dest_set(
            gtk::DestDefaults::ALL,
            &[gtk::TargetEntry::new(
                "text/uri-list",
                gtk::TargetFlags::OTHER_APP,
                0,
            )],
            gdk::DragAction::COPY,
        );
        window.connect_drag_data_received(move |_, _, _, _, data, _, _| {
            let mut paths: Vec<PathBuf> = Vec::new();
            for uri in data.uris() {
                if let Ok((path, _)) = glib::filename_from_uri(&uri) {
                    paths.push(path);
                }
            }
            let archive = paths.iter().find(|p| {
                p.extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("catzip"))
                    .unwrap_or(false)
            });
            match archive.cloned() {
                Some(path) => open_archive(&ui2, path),
                None => {
                    if !paths.is_empty() {
                        show_add_dialog(&ui2, paths);
                    }
                }
            }
        });
    }

    // ---- the event channel: attached before any job starts
    {
        let ui2 = ui.clone();
        receiver.attach(None, move |event| {
            on_event(&ui2, event);
            glib::ControlFlow::Continue
        });
    }

    ui.borrow_mut()
        .advanced_item
        .set_active(ui.borrow().advanced_shown);
    {
        let mut a = ui.borrow_mut();
        apply_advanced(&mut a);
        icons::install(&mut a);
        fill_list(&mut a);
        let (dpi, hook_state, advanced) = (a.dpi, a.hook_state.clone(), a.advanced_shown as u8);
        a.trace(&format!(
            "start dpi={} state={} advanced={}",
            dpi, hook_state, advanced
        ));
    }

    window.show_all();
    {
        let mut a = ui.borrow_mut();
        apply_advanced(&mut a);
        a.open_ms = a.start.elapsed().as_millis() as u64;
        a.write_dump();
    }
    apply_state_hook(&ui);

    gtk::main();
}
