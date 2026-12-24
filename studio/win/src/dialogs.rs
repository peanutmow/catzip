// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! The dialogs: Add, Extract, progress, View and Find.
//!
//! They are ordinary windows holding system controls, run modally with the
//! classic `EnableWindow(parent, false)` + message loop, and `IsDialogMessageW`
//! gives them Tab order and a default button. No dialog template resources, no
//! owner-drawn anything.

use std::path::{Path, PathBuf};

use catm_core::job::{Cancel, PreviewText};
use catm_core::ops::{self, ExtractOptions, Overwrite};
use catm_core::profile::ALL as PROFILES;
use catm_core::settings::Settings;

use crate::app::{app, d, file_name, message_box, trace};
use crate::commands::{sink_for, start};
use crate::controls;
use crate::ffi::*;
use crate::icons;
use crate::look::TITLE_HEIGHT;
use crate::surface::Surface;
use crate::ui::{self, create_window};

/// What a dialog's title row remembers: whether its close cell is under the
/// pointer.
#[derive(Default, Clone, Copy)]
pub struct DialogState {
    pub hot_close: bool,
}

/// The close cell at the right of a dialog's title row, in window coordinates.
pub fn close_cell(dlg: HWND) -> RECT {
    let mut rc = RECT::default();
    // SAFETY: a live window and a local rectangle.
    unsafe {
        GetWindowRect(dlg, &mut rc);
    }
    let w = rc.right - rc.left;
    let cell = d(46);
    rect(w - cell, 0, w, d(TITLE_HEIGHT))
}

/// Free a dialog's own state box when the dialog goes away.
pub fn forget_state(hwnd: HWND) {
    // SAFETY: this window's own user data, read once and cleared.
    unsafe {
        let raw = GetWindowLongPtrW(hwnd, GWLP_USERDATA);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        if raw != 0 {
            drop(Box::from_raw(raw as *mut DialogState));
        }
    }
}

pub fn dialog_state(hwnd: HWND) -> DialogState {
    // SAFETY: this window's own user data.
    let raw = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
    if raw == 0 {
        return DialogState::default();
    }
    // SAFETY: written by `set_dialog_state` for this window.
    unsafe { *(raw as *const DialogState) }
}

pub fn set_dialog_state(hwnd: HWND, state: DialogState) {
    let boxed = Box::new(state);
    let raw = Box::into_raw(boxed) as isize;
    // SAFETY: this window's own user data; the previous box is freed here once.
    unsafe {
        let old = GetWindowLongPtrW(hwnd, GWLP_USERDATA);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw);
        if old != 0 {
            drop(Box::from_raw(old as *mut DialogState));
        }
    }
}

/// Paint a dialog's title row and its frame. The row is non-client - 36 px the
/// client does not cover - so it is drawn on the window's own device context.
pub fn paint_title_row(dlg: HWND) {
    let a = app();
    let pal = a.pal;
    let mut rc = RECT::default();
    // SAFETY: a live window and a local rectangle.
    unsafe {
        GetWindowRect(dlg, &mut rc);
    }
    let w = rc.right - rc.left;
    let th = d(TITLE_HEIGHT);
    // SAFETY: the window's own device context, released after the blit.
    let hdc = unsafe { GetWindowDC(dlg) };
    if hdc.is_null() {
        return;
    }
    if let Some(s) = Surface::new(w, th, a.font) {
        s.fill(rect(0, 0, w, th), pal.bg);
        s.hairline(0, 0, w, pal.border);
        s.vline(0, 0, th, pal.border);
        s.vline(w - 1, 0, th, pal.border);
        s.hairline(0, th - 1, w, pal.border);
        let title = window_text(dlg);
        s.text(
            rect(d(14), 0, w - d(52), th),
            &title,
            pal.text,
            DT_LEFT | DT_END_ELLIPSIS,
        );
        // The close cell: red under the pointer, exactly like the frame's.
        let state = dialog_state(dlg);
        let cell = rect(w - d(46), 0, w, th);
        let ink = if state.hot_close {
            let red = crate::look::Rgb::new(
                crate::frame::CLOSE_HOVER.0,
                crate::frame::CLOSE_HOVER.1,
                crate::frame::CLOSE_HOVER.2,
            );
            s.fill(cell, red);
            crate::look::Rgb::new(0xff, 0xff, 0xff)
        } else {
            pal.text
        };
        let px = icons::size_for(d(10) as u32) as i32;
        s.icon(
            "close",
            px,
            (cell.left + cell.right) / 2 - px / 2,
            (cell.top + cell.bottom) / 2 - px / 2,
            ink,
        );
        s.present(hdc);
        s.finish();
    }
    // SAFETY: the context obtained above.
    unsafe {
        ReleaseDC(dlg, hdc);
    }
}

/// Paint the dialog's client: its background, its border, and the frame around
/// every text field, so an edit control without a system edge still reads as a
/// field.
pub fn paint_client(dlg: HWND) {
    let a = app();
    let pal = a.pal;
    let mut ps = PAINTSTRUCT::default();
    // SAFETY: the paint cycle of a live dialog.
    let hdc = unsafe { BeginPaint(dlg, &mut ps) };
    if hdc.is_null() {
        return;
    }
    if let Some(s) = Surface::begin(dlg) {
        let (w, h) = s.size();
        s.fill(rect(0, 0, w, h), pal.bg);
        s.hairline(0, h - 1, w, pal.border);
        s.vline(0, 0, h, pal.border);
        s.vline(w - 1, 0, h, pal.border);
        // SAFETY: walking the children of a live dialog.
        unsafe {
            let mut child = GetWindow(dlg, GW_CHILD);
            while !child.is_null() {
                let mut class = [0u16; 64];
                let n = GetClassNameW(child, class.as_mut_ptr(), class.len() as i32);
                let name = from_wide(&class[..n.max(0) as usize]);
                if name == "Edit" || name == "ComboBox" {
                    let mut r = RECT::default();
                    if GetWindowRect(child, &mut r) != 0 {
                        let mut tl = POINT {
                            x: r.left,
                            y: r.top,
                        };
                        let mut br = POINT {
                            x: r.right,
                            y: r.bottom,
                        };
                        ScreenToClient(dlg, &mut tl);
                        ScreenToClient(dlg, &mut br);
                        let inset = d(3);
                        let frame = rect(tl.x - inset, tl.y - inset, br.x + inset, br.y + inset);
                        s.fill(frame, pal.surface);
                        s.stroke_rounded(frame, pal.border, d(3));
                    }
                }
                child = GetWindow(child, GW_HWNDNEXT);
            }
        }
        s.present(hdc);
        s.finish();
    }
    // SAFETY: the cycle opened above.
    unsafe {
        EndPaint(dlg, &ps);
    }
}

pub struct ProgressUi {
    pub hwnd: HWND,
    pub title: HWND,
    pub detail: HWND,
    pub bar: HWND,
    pub cancel: HWND,
}

pub struct AddUi {
    pub hwnd: HWND,
    pub archive: HWND,
    pub profile: HWND,
    pub desc: HWND,
    pub size: HWND,
    pub threads: HWND,
    pub memory: HWND,
    pub auto: HWND,
    pub dedupe: HWND,
    pub words: HWND,
    pub recovery: HWND,
    pub recovery_n: HWND,
    pub log: HWND,
    pub timings: HWND,
    pub sources: Vec<PathBuf>,
}

pub fn create_dialog_window(title: &str, w: i32, h: i32) -> HWND {
    let a = app();
    // `w` and `h` are the client area the layout below assumes. The dialog has no
    // caption: its title row is 36 px of non-client this program paints, so the
    // window is that much taller and every child keeps the coordinate it had.
    let style = WS_POPUP | WS_SYSMENU | WS_CLIPCHILDREN;
    let outer_w = w;
    let outer_h = h + d(TITLE_HEIGHT);
    let mut rc = RECT::default();
    // SAFETY: the main window is live.
    unsafe { GetWindowRect(a.hwnd, &mut rc) };
    let x = rc.left + ((rc.right - rc.left) - outer_w) / 2;
    let y = rc.top + ((rc.bottom - rc.top) - outer_h) / 2;
    let class = wide("CATManagerDialog");
    let text = wide(title);
    // SAFETY: the class is registered in `main`.
    let inst = unsafe { GetModuleHandleW(std::ptr::null()) };
    // SAFETY: a live owner window and an always-registered class.
    let dlg = unsafe {
        CreateWindowExW(
            WS_EX_DLGMODALFRAME,
            class.as_ptr(),
            text.as_ptr(),
            style,
            x,
            y,
            outer_w,
            outer_h,
            a.hwnd,
            std::ptr::null_mut(),
            inst,
            std::ptr::null_mut(),
        )
    };
    // The two controls that still come from Windows are asked for their classic,
    // unthemed drawing, which is what lets WM_CTLCOLOR give them this program's
    // colours.
    // SAFETY: the dialog was created just above.
    unsafe {
        let empty = wide("");
        SetWindowTheme(dlg, empty.as_ptr(), empty.as_ptr());
    }
    dlg
}

/// The control whose caption carries `&<ch>`, if any: the access keys of a dialog.
///
/// These dialogs are windows of this program's own class rather than dialog
/// resources, so the dialog manager does not match their mnemonics; the window
/// procedure asks here instead and turns the key into the button's command.
pub fn mnemonic_target(dlg: HWND, ch: char) -> Option<usize> {
    let want = ch.to_ascii_lowercase();
    // SAFETY: walking the children of a live window, reading their captions.
    unsafe {
        let mut child = GetWindow(dlg, GW_CHILD);
        while !child.is_null() {
            let id = GetDlgCtrlID(child);
            let mut text = [0u16; 128];
            let n = GetWindowTextW(child, text.as_mut_ptr(), text.len() as i32);
            if n > 0 {
                let caption = String::from_utf16_lossy(&text[..n as usize]);
                let mut chars = caption.chars().peekable();
                while let Some(c) = chars.next() {
                    if c == '&' {
                        if let Some(&next) = chars.peek() {
                            if next != '&' && next.to_ascii_lowercase() == want {
                                return Some(id as usize);
                            }
                            chars.next();
                        }
                    }
                }
            }
            child = GetWindow(child, GW_HWNDNEXT);
        }
    }
    None
}

/// Run a dialog modally: disable the window behind it and pump this thread's
/// messages until the dialog closes itself.
pub fn run_modal(dlg: HWND) -> usize {
    let a = app();
    if dlg.is_null() {
        return IDCANCEL;
    }
    // SAFETY: this thread's own windows.
    unsafe { EnableWindow(a.hwnd, 0) };
    // Take the foreground and put the caret on the first stop, which is what a real
    // dialog does for itself: without it a dialog opened while another program is
    // in front would stay behind it, and the keyboard would type into that program.
    // SAFETY: windows of this thread; tab-key message documented for them.
    unsafe {
        BringWindowToTop(dlg);
        SetForegroundWindow(dlg);
        SetActiveWindow(dlg);
        SendMessageW(dlg, 0x0028, 0, 1);
    }
    let mut msg = MSG::default();
    loop {
        if let Some(code) = a.modal.take() {
            // SAFETY: re-enabling the window this call disabled.
            unsafe {
                EnableWindow(a.hwnd, 1);
                SetForegroundWindow(a.hwnd);
            }
            return code;
        }
        // SAFETY: the only message loop that touches these windows.
        let r = unsafe { GetMessageW(&mut msg, NULL_HWND, 0, 0) };
        if r <= 0 {
            // SAFETY: nothing left to pump.
            unsafe { PostQuitMessage(0) };
            return IDCANCEL;
        }
        let handled = unsafe { IsDialogMessageW(dlg, &msg) };
        if handled != 0 {
            continue;
        }
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

pub fn close_progress(code: usize) {
    let a = app();
    if let Some(p) = a.progress.take() {
        a.dialog = NULL_HWND;
        // SAFETY: our own dialog.
        unsafe { DestroyWindow(p.hwnd) };
    }
    a.modal = Some(code);
}

// ------------------------------------------------------------------ progress

pub fn show_progress_dialog(title: &str) -> ProgressUi {
    let a = app();
    let w = d(446);
    let h = d(178);
    let dlg = create_dialog_window(title, w, h);
    let phase = create_window(
        "STATIC",
        title,
        WS_CHILD | WS_VISIBLE | SS_LEFTNOWORDWRAP,
        0,
        dlg,
        0,
    );
    let detail = create_window(
        "STATIC",
        "",
        WS_CHILD | WS_VISIBLE | SS_LEFTNOWORDWRAP,
        0,
        dlg,
        0,
    );
    let bar = create_window(
        controls::PROGRESS_CLASS,
        "",
        WS_CHILD | WS_VISIBLE,
        0,
        dlg,
        0,
    );
    let cancel = create_window(
        "BUTTON",
        "&Cancel",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
        0,
        dlg,
        IDCANCEL,
    );
    // SAFETY: laying out and initialising this dialog's own controls.
    unsafe {
        SendMessageW(bar, PBM_SETRANGE32, 0, 1000);
        SendMessageW(bar, PBM_SETPOS, 0, 0);
        MoveWindow(phase, d(14), d(14), w - d(28), d(18), 1);
        MoveWindow(detail, d(14), d(38), w - d(28), d(18), 1);
        MoveWindow(bar, d(14), d(66), w - d(28), d(20), 1);
        MoveWindow(cancel, w - d(100), h - d(36), d(86), d(23), 1);
        ShowWindow(dlg, SW_SHOW);
        SetForegroundWindow(dlg);
    }
    a.dialog = dlg;
    a.modal = None;
    ProgressUi {
        hwnd: dlg,
        title: phase,
        detail,
        bar,
        cancel,
    }
}

// ------------------------------------------------------------------ add

pub fn show_add_dialog(sources: Vec<PathBuf>) {
    let a = app();
    let advanced = a.settings.advanced;
    let height = if advanced { d(452) } else { d(214) };
    let width = d(566);
    let dlg = create_dialog_window("Add to archive", width, height);
    let dest = a
        .settings
        .last_dir
        .clone()
        .map(|dir| dir.join("archive.catzip"))
        .unwrap_or_else(|| PathBuf::from("archive.catzip"));
    let archive = create_window(
        "EDIT",
        &dest.display().to_string(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
        WS_EX_CLIENTEDGE,
        dlg,
        0,
    );
    let browse = create_window(
        "BUTTON",
        "&Browse...",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
        0,
        dlg,
        0,
    );
    let l1 = create_window("STATIC", "&Archive:", WS_CHILD | WS_VISIBLE, 0, dlg, 0);
    let l2 = create_window("STATIC", "&Profile:", WS_CHILD | WS_VISIBLE, 0, dlg, 0);
    let combo = create_window(
        "COMBOBOX",
        "",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
        0,
        dlg,
        0,
    );
    for p in PROFILES {
        let t = wide(p.label());
        // SAFETY: live combo box.
        unsafe { SendMessageW(combo, CB_ADDSTRING, 0, t.as_ptr() as LPARAM) };
    }
    let selected = PROFILES
        .iter()
        .position(|p| *p == a.settings.profile)
        .unwrap_or_else(|| {
            PROFILES
                .iter()
                .position(|p| *p == catm_core::profile::ProfileChoice::Balanced)
                .unwrap_or(0)
        });
    // SAFETY: live combo box.
    unsafe { SendMessageW(combo, CB_SETCURSEL, selected, 0) };
    let desc = create_window(
        "STATIC",
        PROFILES[selected].description(),
        WS_CHILD | WS_VISIBLE | SS_LEFTNOWORDWRAP,
        0,
        dlg,
        0,
    );

    let mut ui = AddUi {
        hwnd: dlg,
        archive,
        profile: combo,
        desc,
        size: NULL_HWND,
        threads: NULL_HWND,
        memory: NULL_HWND,
        auto: NULL_HWND,
        dedupe: NULL_HWND,
        words: NULL_HWND,
        recovery: NULL_HWND,
        recovery_n: NULL_HWND,
        log: NULL_HWND,
        timings: NULL_HWND,
        sources,
    };

    if advanced {
        let group = create_window(
            "BUTTON",
            "Advanced",
            WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
            0,
            dlg,
            0,
        );
        ui::flatten_group_box(group);
        let l3 = create_window("STATIC", "&Size:", WS_CHILD | WS_VISIBLE, 0, dlg, 0);
        ui.size = create_window(
            "COMBOBOX",
            "",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
            0,
            dlg,
            0,
        );
        for s in [
            "Automatic",
            "1 MiB",
            "2 MiB",
            "4 MiB",
            "8 MiB",
            "16 MiB",
            "32 MiB",
            "64 MiB",
        ] {
            let t = wide(s);
            // SAFETY: live combo box.
            unsafe { SendMessageW(ui.size, CB_ADDSTRING, 0, t.as_ptr() as LPARAM) };
        }
        let size_index = a
            .settings
            .block_mib
            .and_then(|m| {
                [1u32, 2, 4, 8, 16, 32, 64]
                    .iter()
                    .position(|v| *v == m)
                    .map(|i| i + 1)
            })
            .unwrap_or(0);
        // SAFETY: live combo box.
        unsafe { SendMessageW(ui.size, CB_SETCURSEL, size_index, 0) };

        let l4 = create_window("STATIC", "&Threads:", WS_CHILD | WS_VISIBLE, 0, dlg, 0);
        ui.threads = create_window(
            "EDIT",
            &a.settings.threads.to_string(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
            WS_EX_CLIENTEDGE,
            dlg,
            0,
        );
        let l5 = create_window("STATIC", "&Memory (GiB):", WS_CHILD | WS_VISIBLE, 0, dlg, 0);
        ui.memory = create_window(
            "EDIT",
            &a.settings.memory_gib.to_string(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
            WS_EX_CLIENTEDGE,
            dlg,
            0,
        );
        ui.auto = create_window(
            "BUTTON",
            "Memory budgets (&auto)",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP,
            0,
            dlg,
            0,
        );
        ui.dedupe = create_window(
            controls::CHECK_CLASS,
            "&Dedupe",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP,
            0,
            dlg,
            0,
        );
        ui.words = create_window(
            "BUTTON",
            "&Word transform",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP,
            0,
            dlg,
            0,
        );
        ui.recovery = create_window(
            "BUTTON",
            "&Recovery records",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP,
            0,
            dlg,
            0,
        );
        ui.recovery_n = create_window(
            "EDIT",
            &a.settings.recovery.unwrap_or(8).to_string(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
            WS_EX_CLIENTEDGE,
            dlg,
            0,
        );
        let l6 = create_window(
            "STATIC",
            "blocks per group",
            WS_CHILD | WS_VISIBLE,
            0,
            dlg,
            0,
        );
        ui.log = create_window(
            "BUTTON",
            "Write a &log beside the archive",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP,
            0,
            dlg,
            0,
        );
        ui.timings = create_window(
            "BUTTON",
            "Log &timings",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP,
            0,
            dlg,
            0,
        );

        // SAFETY: laying out this dialog's own children.
        unsafe {
            MoveWindow(group, d(10), d(104), width - d(20), d(296), 1);
            MoveWindow(l3, d(24), d(128), d(60), d(18), 1);
            MoveWindow(ui.size, d(96), d(124), d(120), d(240), 1);
            MoveWindow(l4, d(250), d(128), d(66), d(18), 1);
            MoveWindow(ui.threads, d(322), d(124), d(56), d(22), 1);
            MoveWindow(l5, d(24), d(158), d(104), d(18), 1);
            MoveWindow(ui.memory, d(140), d(154), d(56), d(22), 1);
            MoveWindow(ui.auto, d(212), d(154), d(260), d(20), 1);
            MoveWindow(ui.dedupe, d(24), d(184), d(120), d(20), 1);
            MoveWindow(ui.words, d(160), d(184), d(180), d(20), 1);
            MoveWindow(ui.recovery, d(24), d(210), d(140), d(20), 1);
            MoveWindow(ui.recovery_n, d(172), d(208), d(48), d(22), 1);
            MoveWindow(l6, d(228), d(212), d(150), d(18), 1);
            MoveWindow(ui.log, d(24), d(240), d(270), d(20), 1);
            MoveWindow(ui.timings, d(24), d(266), d(160), d(20), 1);
        }
        if a.settings.recovery.is_some() {
            // SAFETY: live check boxes.
            unsafe { SendMessageW(ui.recovery, BM_SETCHECK, BST_CHECKED, 0) };
        }
        if a.settings.dedupe {
            unsafe { SendMessageW(ui.dedupe, BM_SETCHECK, BST_CHECKED, 0) };
        }
        if a.settings.words {
            unsafe { SendMessageW(ui.words, BM_SETCHECK, BST_CHECKED, 0) };
        }
        if a.settings.pool_auto {
            unsafe { SendMessageW(ui.auto, BM_SETCHECK, BST_CHECKED, 0) };
        }
        if a.settings.log {
            unsafe { SendMessageW(ui.log, BM_SETCHECK, BST_CHECKED, 0) };
        }
        if a.settings.timings {
            unsafe { SendMessageW(ui.timings, BM_SETCHECK, BST_CHECKED, 0) };
        }
    }

    let ok = create_window(
        "BUTTON",
        "OK",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW | BS_DEFPUSHBUTTON,
        0,
        dlg,
        IDOK,
    );
    let cancel = create_window(
        "BUTTON",
        "&Cancel",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
        0,
        dlg,
        IDCANCEL,
    );
    let y_ok = height - d(38);
    // SAFETY: layout of this dialog's children.
    unsafe {
        MoveWindow(l1, d(14), d(18), d(70), d(18), 1);
        MoveWindow(archive, d(90), d(14), d(300), d(22), 1);
        MoveWindow(browse, d(398), d(14), d(74), d(23), 1);
        MoveWindow(l2, d(14), d(50), d(70), d(18), 1);
        MoveWindow(combo, d(90), d(46), d(150), d(240), 1);
        MoveWindow(desc, d(14), d(78), width - d(28), d(18), 1);
        MoveWindow(ok, width - d(190), y_ok, d(84), d(23), 1);
        MoveWindow(cancel, width - d(96), y_ok, d(84), d(23), 1);
        ShowWindow(dlg, SW_SHOW);
        SetForegroundWindow(dlg);
        SetFocus(archive);
    }
    a.add = Some(ui);
    a.dialog = dlg;
    a.modal = None;
    trace("add-dialog");
    let code = run_modal(dlg);
    if code == IDOK {
        commit_add_dialog();
    }
    // SAFETY: destroying this dialog, and its children with it.
    unsafe { DestroyWindow(dlg) };
    a.add = None;
    a.dialog = NULL_HWND;
}

fn checked(h: HWND) -> bool {
    if h.is_null() {
        return false;
    }
    // SAFETY: live check box.
    unsafe { SendMessageW(h, BM_GETCHECK, 0, 0) as usize == BST_CHECKED }
}

fn combo_index(h: HWND) -> usize {
    if h.is_null() {
        return 0;
    }
    // SAFETY: live combo box.
    unsafe { SendMessageW(h, CB_GETCURSEL, 0, 0).max(0) as usize }
}

fn commit_add_dialog() {
    let a = app();
    let Some(ui) = a.add.as_ref() else { return };
    let dest = PathBuf::from(window_text(ui.archive));
    let profile = PROFILES[combo_index(ui.profile).min(PROFILES.len() - 1)];
    let mut settings: Settings = a.settings.clone();
    settings.profile = profile;
    if !ui.dedupe.is_null() {
        settings.dedupe = checked(ui.dedupe);
    }
    settings.words = checked(ui.words);
    if !ui.auto.is_null() {
        settings.pool_auto = checked(ui.auto);
    }
    settings.log = checked(ui.log);
    settings.timings = checked(ui.timings);
    if !ui.threads.is_null() {
        if let Ok(n) = window_text(ui.threads).trim().parse::<usize>() {
            settings.threads = n.max(1);
        }
    }
    if !ui.memory.is_null() {
        if let Ok(n) = window_text(ui.memory).trim().parse::<u64>() {
            settings.memory_gib = n.max(1);
        }
    }
    settings.block_mib = match combo_index(ui.size) {
        0 => None,
        i => Some([1u32, 2, 4, 8, 16, 32, 64][(i - 1).min(6)]),
    };
    if checked(ui.recovery) {
        settings.recovery = window_text(ui.recovery_n)
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|n| *n > 0)
            .or(Some(8));
    } else {
        settings.recovery = None;
    }
    if let Some(dir) = dest.parent() {
        if !dir.as_os_str().is_empty() {
            settings.remember_dir(dir);
        }
    }
    a.settings = settings;
    a.settings.save();

    let mut sources = ui.sources.clone();
    if sources.is_empty() {
        if let Some(p) = a.path.clone() {
            sources.push(p);
        }
    }
    let opts = a.settings.add_options();
    trace(&format!(
        "add {} source(s) -> {} profile={}",
        sources.len(),
        dest.display(),
        profile.label()
    ));
    let progress = show_progress_dialog("Adding to archive");
    a.progress = Some(progress);
    let handle = ops::add(dest, sources, opts, sink_for(a.dispatch), Cancel::new());
    start(handle);
    run_modal(a.progress.as_ref().unwrap().hwnd);
}

// ------------------------------------------------------------------ extract

pub fn pick_folder(owner: HWND, start: Option<&Path>) -> Option<PathBuf> {
    let mut display = vec![0u16; 512];
    let title = wide("Extract to");
    let _ = start;
    let bi = BROWSEINFOW {
        hwndOwner: owner,
        pidlRoot: std::ptr::null_mut(),
        pszDisplayName: display.as_mut_ptr(),
        lpszTitle: title.as_ptr(),
        ulFlags: BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE,
        lpfn: std::ptr::null_mut(),
        lParam: 0,
        iImage: 0,
    };
    // SAFETY: a live owner window; the ITEMIDLIST the API returns is freed here.
    unsafe {
        let pidl = SHBrowseForFolderW(&bi);
        if pidl.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let ok = SHGetPathFromIDListW(pidl, buf.as_mut_ptr());
        CoTaskMemFree(pidl);
        if ok == 0 {
            return None;
        }
        Some(PathBuf::from(from_wide(&buf)))
    }
}

pub fn show_extract_dialog() {
    let a = app();
    let Some(path) = a.path.clone() else {
        message_box(
            "Extract to",
            "No archive is open.",
            MB_OK | MB_ICONINFORMATION,
        );
        return;
    };
    let default = a
        .settings
        .last_dir
        .clone()
        .or_else(|| path.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    let Some(dest) = pick_folder(a.hwnd, Some(&default)) else {
        return;
    };
    a.settings.remember_dir(&dest);
    a.settings.save();
    let members = ui::selected_members();
    let plan = match a.view.as_ref() {
        Some(view) => ops::plan_extract(view, &dest, &members),
        None => Default::default(),
    };
    let mut overwrite = Overwrite::Overwrite;
    if !plan.conflicts.is_empty() {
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
        if answer == IDCANCEL {
            trace("extract aborted at the overwrite prompt");
            return;
        }
        if answer == IDNO {
            overwrite = Overwrite::SkipExisting;
        }
    }
    begin_extract(path, dest, members, overwrite);
}

pub fn begin_extract(path: PathBuf, dest: PathBuf, members: Vec<String>, overwrite: Overwrite) {
    let a = app();
    trace(&format!(
        "extract-to {} ({} selected)",
        dest.display(),
        members.len()
    ));
    let progress = show_progress_dialog("Extracting");
    a.progress = Some(progress);
    let handle = ops::extract(
        path,
        dest,
        members,
        ExtractOptions {
            threads: a.settings.threads,
            overwrite,
        },
        sink_for(a.dispatch),
        Cancel::new(),
    );
    start(handle);
    run_modal(a.progress.as_ref().unwrap().hwnd);
}

// ------------------------------------------------------------------ open

pub fn open_archive_dialog() {
    let a = app();
    let mut file = vec![0u16; 1024];
    let filter: Vec<u16> = "CAT archives (*.catzip)\0*.catzip\0All files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title = wide("Open archive");
    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as DWORD,
        hwndOwner: a.hwnd,
        lpstrFilter: filter.as_ptr(),
        lpstrFile: file.as_mut_ptr(),
        nMaxFile: file.len() as DWORD,
        lpstrTitle: title.as_ptr(),
        Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY,
        ..Default::default()
    };
    // SAFETY: every pointer is to a buffer that outlives the call.
    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    if ok == 0 {
        return;
    }
    let path = PathBuf::from(from_wide(&file));
    trace(&format!("open {}", path.display()));
    let handle = ops::open(path, sink_for(a.dispatch), Cancel::new());
    start(handle);
}

// ------------------------------------------------------------------ view

pub fn show_view(p: &PreviewText) {
    let a = app();
    let title = format!("View - {}", p.member);
    let w = d(620);
    let h = d(420);
    let dlg = create_dialog_window(&title, w, h);
    let edit = create_window(
        "EDIT",
        "",
        WS_CHILD
            | WS_VISIBLE
            | WS_TABSTOP
            | WS_VSCROLL
            | WS_HSCROLL
            | ES_MULTILINE
            | ES_AUTOVSCROLL
            | ES_AUTOHSCROLL
            | ES_READONLY,
        WS_EX_CLIENTEDGE,
        dlg,
        0,
    );
    let close = create_window(
        "BUTTON",
        "&Close",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
        0,
        dlg,
        IDOK,
    );
    let body = if p.truncated {
        format!(
            "{} is {} bytes, over the {} MiB this window decodes.\n\nExtract it to read it.",
            p.member,
            catm_core::fmt::group(p.size),
            p.limit >> 20
        )
    } else if p.binary {
        format!(
            "{} is a binary member of {} bytes.",
            p.member,
            catm_core::fmt::group(p.size)
        )
    } else {
        p.text.clone()
    };
    // SAFETY: laying out, filling and showing this dialog's own controls.
    unsafe {
        MoveWindow(edit, d(10), d(10), w - d(20), h - d(60), 1);
        MoveWindow(close, w - d(100), h - d(44), d(88), d(23), 1);
        let text = wide(&body);
        SetWindowTextW(edit, text.as_ptr());
        ShowWindow(dlg, SW_SHOW);
        SetForegroundWindow(dlg);
        SetFocus(close);
    }
    a.dialog = dlg;
    a.modal = None;
    trace(&format!("view-window {}", p.member));
    run_modal(dlg);
    // SAFETY: destroying this dialog.
    unsafe { DestroyWindow(dlg) };
    a.dialog = NULL_HWND;
}

// ------------------------------------------------------------------ find

pub fn show_find_dialog() {
    let a = app();
    let w = d(410);
    let h = d(154);
    let dlg = create_dialog_window("Find", w, h);
    let label = create_window(
        "STATIC",
        "&Name contains:",
        WS_CHILD | WS_VISIBLE,
        0,
        dlg,
        0,
    );
    let edit = create_window(
        "EDIT",
        "",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
        WS_EX_CLIENTEDGE,
        dlg,
        0,
    );
    let ok = create_window(
        "BUTTON",
        "&Find",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
        0,
        dlg,
        IDOK,
    );
    let cancel = create_window(
        "BUTTON",
        "&Cancel",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP,
        0,
        dlg,
        IDCANCEL,
    );
    // SAFETY: layout of live child windows.
    unsafe {
        MoveWindow(label, d(12), d(14), d(160), d(18), 1);
        MoveWindow(edit, d(12), d(36), w - d(24), d(22), 1);
        MoveWindow(ok, w - d(190), h - d(40), d(84), d(23), 1);
        MoveWindow(cancel, w - d(96), h - d(40), d(84), d(23), 1);
        ShowWindow(dlg, SW_SHOW);
        SetForegroundWindow(dlg);
        SetFocus(edit);
    }
    a.dialog = dlg;
    a.modal = None;
    trace("find-dialog");
    let code = run_modal(dlg);
    let pattern = window_text(edit);
    // SAFETY: destroying this dialog.
    unsafe { DestroyWindow(dlg) };
    a.dialog = NULL_HWND;
    if code != IDOK || pattern.trim().is_empty() {
        return;
    }
    a.filter = Some(pattern);
    ui::fill_list();
    trace(&format!("find-filter {}", window_text(a.hwnd)));
}

/// `Info` and `Verify stored` report in a message box: a native dialog with a
/// copyable body, which is what a person does with block counts.
pub fn info_dialog(text: &str) {
    message_box("Info", text, MB_OK | MB_ICONINFORMATION);
}

/// The Add dialog's title text, for the keyboard transcript.
pub fn add_dialog_open() -> bool {
    app().add.is_some()
}

/// Cancel a running job from the progress dialog's button.
pub fn cancel_running_job() {
    let a = app();
    if let Some(job) = a.job.as_ref() {
        // `cancel` removes the staging file or tree on this thread, so the
        // window can say "Cancelled" without waiting for the worker.
        job.cancel();
        trace("cancel");
        a.phase = "Cancelling".to_string();
    }
    if let Some(p) = a.progress.as_ref() {
        set_window_text(p.title, "Cancelling");
        set_window_text(p.detail, "Removing what this job wrote.");
    }
}

/// Whether a job is running, for the dialog procedure.
pub fn job_running() -> bool {
    app().job.as_ref().map(|j| j.is_running()).unwrap_or(false)
}

/// The name of the archive the window is showing, for the transcript.
pub fn open_archive_name() -> String {
    app()
        .path
        .as_ref()
        .map(|p| file_name(p))
        .unwrap_or_default()
}

/// One job's phase, as the status bar shows it.
pub fn phase() -> String {
    app().phase.clone()
}
