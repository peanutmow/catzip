// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! What each menu command does, and what a finished job tells the window.
//!
//! The pattern is the same for every action: pick the work, start it on the
//! core's worker thread with a sink that posts to the dispatcher window, show
//! the progress dialog, and let the events arrive. The only blocking call in the
//! whole program is `run_modal`, which pumps messages rather than waiting.

use std::path::PathBuf;

use catm_core::job::{Event, Handle, Sink};
use catm_core::ops;
use catm_core::profile::ProfileChoice;
use catm_core::Cancel;

use crate::app::{app, file_name, message_box, trace, write_dump};
use crate::dialogs;
use crate::ffi::*;
use crate::shell;
use crate::ui::{self, *};

/// A core job event, posted from the worker thread.
pub const WM_CATM_EVENT: UINT = WM_APP + 1;

pub fn sink_for(hwnd: HWND) -> Sink {
    // A window handle is a pointer, which is not `Send`; the message queue it
    // names is, and `PostMessageW` is documented as callable from any thread.
    let hwnd = hwnd as usize;
    Box::new(move |e: Event| {
        let boxed = Box::new(e);
        let raw = Box::into_raw(boxed);
        // SAFETY: the pointer is owned by the posted message and freed by
        // `on_event`, which runs on this same thread.
        unsafe {
            if PostMessageW(hwnd as HWND, WM_CATM_EVENT, 0, raw as LPARAM) == 0 {
                drop(Box::from_raw(raw));
            }
        }
    })
}

/// Start a job, cancelling whatever was running: one job at a time, so the
/// progress dialog always describes the work that is happening.
pub fn start(job: Handle) {
    let a = app();
    if let Some(old) = a.job.take() {
        old.cancel();
    }
    a.job = Some(job);
}

pub fn on_event(e: Event) {
    let a = app();
    match e {
        Event::Phase(text) => {
            a.phase = text.clone();
            trace(&format!("phase {text}"));
            if let Some(p) = a.progress.as_ref() {
                set_window_text(p.title, &text);
            }
        }
        Event::Progress(p) => {
            a.detail = p.text.clone();
            if let Some(ui) = a.progress.as_ref() {
                set_window_text(ui.detail, &p.text);
                let pos = match p.fraction() {
                    Some(f) => (f * 1000.0) as usize,
                    None => 0,
                };
                // SAFETY: live progress bar inside the progress dialog.
                unsafe {
                    SendMessageW(ui.bar, PBM_SETPOS, pos, 0);
                }
            } else {
                set_status(&p.text);
            }
        }
        Event::Log(line) => {
            trace(&format!("log {line}"));
        }
        Event::Done(outcome) => {
            a.job = None;
            finish(outcome);
        }
    }
}

fn finish(outcome: catm_core::Outcome) {
    let a = app();
    match outcome {
        catm_core::Outcome::Opened(view) => {
            a.filter = None;
            a.path = Some(view.path.clone());
            let title = format!("CAT Manager - {}", file_name(&view.path));
            a.view = Some(*view);
            set_window_text(a.hwnd, &title);
            fill_list();
            a.open_ms = unsafe { (GetTickCount64)().saturating_sub(a.start_tick) };
            trace(&format!(
                "rows {}",
                a.view.as_ref().map(|v| v.rows.len()).unwrap_or(0)
            ));
            if let Some(i) = a.hook_select.take() {
                ui::select_row(i);
                update_status();
                trace(&format!("selected-row {i}"));
            }
            if a.hook_state.starts_with("menu") {
                // The menu screenshot state: a menu open over a real archive.
                let index = if a.hook_state == "menu-tools" { 2 } else { 0 };
                crate::menu::open_menu(index, true);
            }
            if a.hook_state == "add" {
                command(CMD_ADD);
            } else if a.hook_state == "prompt" {
                prompt_hook();
            }
        }
        catm_core::Outcome::Added(report) => {
            trace(&format!(
                "added {} files to {}",
                report.files,
                report.archive.display()
            ));
            dialogs::close_progress(IDOK);
            let line = format!(
                "Added {} files, {} bytes to {} - {} bytes",
                report.files,
                catm_core::fmt::group(report.input_bytes),
                file_name(&report.archive),
                catm_core::fmt::group(report.archive_bytes)
            );
            set_status(&line);
            for d in &report.declined {
                trace(&format!("declined {d}"));
            }
            let path = report.archive.clone();
            let handle = ops::open(path, sink_for(a.dispatch), Cancel::new());
            start(handle);
        }
        catm_core::Outcome::Extracted(report) => {
            trace(&format!(
                "extracted {} files to {}",
                report.files,
                report.dest.display()
            ));
            dialogs::close_progress(IDOK);
            let line = format!(
                "Extracted {} files, {} bytes to {}",
                report.files,
                catm_core::fmt::group(report.bytes),
                report.dest.display()
            );
            set_status(&line);
        }
        catm_core::Outcome::Verified(report) => {
            dialogs::close_progress(IDOK);
            let text = format!(
                "{} blocks, {} payload bytes, {}.\n\nEvery stored digest matched.",
                report.blocks,
                catm_core::fmt::group(report.bytes),
                catm_core::fmt::elapsed(report.seconds)
            );
            trace(&format!("verified {} blocks", report.blocks));
            dialogs::info_dialog(&text);
        }
        catm_core::Outcome::Repaired(report) => {
            dialogs::close_progress(IDOK);
            let text = format!(
                "{} damaged block(s)\n{} rebuilt from parity\n{} unfixable\n\nWrote {}",
                report.damaged,
                report.fixed,
                report.unfixable,
                report.out.display()
            );
            trace(&format!("repaired {} blocks", report.fixed));
            dialogs::info_dialog(&text);
        }
        catm_core::Outcome::Preview(p) => {
            dialogs::close_progress(IDOK);
            dialogs::show_view(&p);
        }
        catm_core::Outcome::Info(text) => {
            dialogs::close_progress(IDOK);
            dialogs::info_dialog(&text);
        }
        catm_core::Outcome::Found(hits) => {
            dialogs::close_progress(IDOK);
            trace(&format!("found {}", hits.len()));
            let text = if hits.is_empty() {
                "No member matches.".to_string()
            } else {
                hits.join("\n")
            };
            dialogs::info_dialog(&text);
        }
        catm_core::Outcome::Failed(e) => {
            dialogs::close_progress(IDCANCEL);
            a.phase = format!("failed: {}", e.title);
            trace(&format!("failed {}: {}", e.title, e.message));
            message_box(&e.title, &e.text(), MB_OK | MB_ICONERROR);
        }
        catm_core::Outcome::Cancelled => {
            dialogs::close_progress(IDCANCEL);
            a.phase = "Cancelled".to_string();
            trace("cancelled");
            set_status(catm_core::error::CANCELLED);
        }
    }
    update_status();
}

/// The overwrite prompt, for the screenshot harness's `prompt` state.
fn prompt_hook() {
    let a = app();
    let Some(dest) = a.hook_dest.clone() else {
        return;
    };
    let plan = match a.view.as_ref() {
        Some(view) => ops::plan_extract(view, &dest, &[]),
        None => return,
    };
    if plan.conflicts.is_empty() {
        return;
    }
    trace(&format!(
        "overwrite-prompt {} conflict(s)",
        plan.conflicts.len()
    ));
    let text = format!(
        "{} of the {} file(s) to extract already exist in\n{}\n\n\
         Yes: replace them\nNo: keep them and extract the rest\nCancel: extract nothing",
        plan.conflicts.len(),
        plan.files,
        dest.display()
    );
    let answer = message_box("Extract to", &text, MB_YESNOCANCEL | MB_ICONWARNING) as usize;
    trace(&format!("overwrite-answer {answer}"));
}

pub fn command(cmd: usize) {
    let a = app();
    match cmd {
        CMD_OPEN => dialogs::open_archive_dialog(),
        CMD_CLOSE => {
            a.view = None;
            a.path = None;
            a.filter = None;
            set_window_text(a.hwnd, "CAT Manager");
            fill_list();
            trace("close-archive");
        }
        CMD_EXIT => {
            // SAFETY: asking our own window to close.
            unsafe { PostMessageW(a.hwnd, WM_CLOSE, 0, 0) };
        }
        CMD_ADD => {
            let sources = ui::selected_members();
            let _ = sources;
            dialogs::show_add_dialog(Vec::new());
        }
        CMD_EXTRACT_TO => dialogs::show_extract_dialog(),
        CMD_EXTRACT_HERE => {
            let Some(path) = a.path.clone() else {
                message_box(
                    "Extract here",
                    "No archive is open.",
                    MB_OK | MB_ICONINFORMATION,
                );
                return;
            };
            let dest = path.parent().map(|p| p.to_path_buf()).unwrap_or_default();
            let members = ui::selected_members();
            dialogs::begin_extract(path, dest, members, catm_core::ops::Overwrite::Overwrite);
        }
        CMD_VIEW => {
            let members = ui::selected_members();
            let (Some(path), Some(member)) = (a.path.clone(), members.first().cloned()) else {
                return;
            };
            trace(&format!("view {member}"));
            let handle = ops::preview(
                path,
                member,
                ops::PREVIEW_LIMIT,
                sink_for(a.dispatch),
                Cancel::new(),
            );
            start(handle);
        }
        CMD_TEST => {
            let Some(path) = a.path.clone() else { return };
            trace("test");
            let progress = dialogs::show_progress_dialog("Testing the archive");
            a.progress = Some(progress);
            let handle = ops::test(
                path,
                a.settings.threads,
                sink_for(a.dispatch),
                Cancel::new(),
            );
            start(handle);
            dialogs::run_modal(a.progress.as_ref().unwrap().hwnd);
        }
        CMD_VERIFY => {
            let Some(path) = a.path.clone() else { return };
            trace("verify-stored");
            let progress = dialogs::show_progress_dialog("Hashing stored payloads");
            a.progress = Some(progress);
            let handle = ops::verify_stored(
                path,
                a.settings.threads,
                sink_for(a.dispatch),
                Cancel::new(),
            );
            start(handle);
            dialogs::run_modal(a.progress.as_ref().unwrap().hwnd);
        }
        CMD_INFO => {
            let Some(path) = a.path.clone() else { return };
            trace("info");
            let progress = dialogs::show_progress_dialog("Reading the archive index");
            a.progress = Some(progress);
            let handle = ops::info(path, sink_for(a.dispatch), Cancel::new());
            start(handle);
            dialogs::run_modal(a.progress.as_ref().unwrap().hwnd);
        }
        CMD_REPAIR => {
            let Some(path) = a.path.clone() else { return };
            let mut out = path.clone();
            let stem = path
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "repaired".into());
            out.set_file_name(format!("{stem}-repaired.catzip"));
            trace(&format!("repair {}", out.display()));
            let progress = dialogs::show_progress_dialog("Repairing into a new archive");
            a.progress = Some(progress);
            let handle = ops::repair(path, out, sink_for(a.dispatch), Cancel::new());
            start(handle);
            dialogs::run_modal(a.progress.as_ref().unwrap().hwnd);
        }
        CMD_FIND => dialogs::show_find_dialog(),
        CMD_THEME_SYSTEM | CMD_THEME_LIGHT | CMD_THEME_DARK => {
            let picked = crate::theme::Theme::from_id(cmd).unwrap_or_default();
            a.settings.set_theme_word(picked.setting());
            a.settings.save();
            ui::apply_theme();
            ui::refresh_menu();
            trace(&format!("theme {}", picked.setting()));
        }
        CMD_ADVANCED => {
            a.settings.advanced = !a.settings.advanced;
            a.advanced_shown = a.settings.advanced;
            a.settings.save();
            ui::apply_advanced();
            ui::refresh_menu();
        }
        CMD_SHELL => {
            a.settings.shell_menu = !a.settings.shell_menu;
            a.settings.save();
            let exe = std::env::current_exe().unwrap_or_default();
            let result = if a.settings.shell_menu {
                shell::apply(&exe)
            } else {
                shell::remove()
            };
            let message = match result {
                Ok(()) => format!(
                    "Context-menu entries {} for this user.",
                    if a.settings.shell_menu {
                        "added"
                    } else {
                        "removed"
                    }
                ),
                Err(e) => e,
            };
            trace(&format!("shell {} {message}", a.settings.shell_menu as u8));
            set_status(&message);
            ui::refresh_menu();
        }
        CMD_ABOUT => {
            message_box(
                "About CAT Manager",
                "CAT Manager\n\nAdds to, extracts from, tests and repairs CAT archives, using \
                 Windows' own controls.\n\nCAT is append-only: this program never deletes a member \
                 from an archive and never rewrites one.",
                MB_OK | MB_ICONINFORMATION,
            );
        }
        _ => {}
    }
}

/// The `progress` screenshot state: an Add big enough to still be running when
/// the harness takes the picture.
pub fn start_progress_hook() {
    let a = app();
    // With an archive and no sources the hook runs an extraction, which reports
    // progress block by block and so fills the bar while the shot is taken; with
    // sources it runs an add.
    if a.hook_sources.is_empty() {
        if let Some(archive) = a.hook_archive.clone() {
            trace(&format!("progress hook archive {:?}", archive));
            let dest = a
                .hook_dest
                .clone()
                .unwrap_or_else(|| std::env::temp_dir().join("catm-progress"));
            let progress = dialogs::show_progress_dialog("Extracting");
            a.progress = Some(progress);
            let handle = ops::extract(
                archive,
                dest,
                Vec::new(),
                ops::ExtractOptions {
                    threads: a.settings.threads,
                    overwrite: ops::Overwrite::Overwrite,
                },
                sink_for(a.dispatch),
                Cancel::new(),
            );
            start(handle);
        }
        return;
    }
    let Some(corpus) = a.hook_sources.first().cloned() else {
        return;
    };
    let dest = a
        .hook_dest
        .clone()
        .unwrap_or_else(|| PathBuf::from("progress.catzip"));
    let progress = dialogs::show_progress_dialog("Adding to archive");
    a.progress = Some(progress);
    let handle = ops::add(
        dest,
        vec![corpus],
        catm_core::ops::AddOptions {
            profile: ProfileChoice::Max,
            ..catm_core::ops::AddOptions::default()
        },
        sink_for(a.dispatch),
        Cancel::new(),
    );
    start(handle);
}

/// The `failed` state needs a file that cannot be opened as an archive.
pub fn start_failed_hook() {
    let a = app();
    let Some(path) = a.hook_archive.clone() else {
        return;
    };
    let handle = ops::open(path, sink_for(a.dispatch), Cancel::new());
    start(handle);
}

/// Write the dump early, so a harness that kills the process still gets it.
pub fn dump_now() {
    write_dump();
}
