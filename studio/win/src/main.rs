//! CAT Manager for Windows: the entry point, the three window procedures and
//! the accelerator table.
//!
//! The window is a `MENU`, a `Toolbar`, a `ListView` in report mode, a
//! `StatusBar`, a row of real `BUTTON`s and real dialogs - every one of them a
//! system control, drawn by Windows, following the system font, the system
//! colours and High Contrast. Nothing here paints a control of its own, and
//! nothing here owns a clock: work runs on the core's worker threads and reaches
//! this thread as a posted message.

#![windows_subsystem = "windows"]

mod app;
mod bar;
mod commands;
mod dialogs;
mod ffi;
mod frame;
mod icons;
mod look;
mod pathbar;
mod shell;
mod surface;
mod theme;
mod ui;

use std::path::PathBuf;

use catm_core::model::Column;
use catm_core::ops;
use catm_core::Cancel;
use catm_core::settings::Settings;
use catm_core::shell::Args;

use app::{app, install, trace, write_dump};
use ffi::*;
use ui::*;

const ACCELS: [ACCEL; 9] = [
    ACCEL { fVirt: FCONTROL | FVIRTKEY, key: b'O' as u16, cmd: CMD_OPEN as u16 },
    ACCEL { fVirt: FCONTROL | FVIRTKEY, key: b'N' as u16, cmd: CMD_ADD as u16 },
    ACCEL { fVirt: FCONTROL | FVIRTKEY, key: b'E' as u16, cmd: CMD_EXTRACT_TO as u16 },
    ACCEL { fVirt: FCONTROL | FVIRTKEY, key: b'H' as u16, cmd: CMD_EXTRACT_HERE as u16 },
    ACCEL { fVirt: FCONTROL | FVIRTKEY, key: b'T' as u16, cmd: CMD_TEST as u16 },
    ACCEL { fVirt: FCONTROL | FVIRTKEY, key: b'I' as u16, cmd: CMD_INFO as u16 },
    ACCEL { fVirt: FCONTROL | FVIRTKEY, key: b'F' as u16, cmd: CMD_FIND as u16 },
    ACCEL { fVirt: FVIRTKEY, key: VK_F3 as u16, cmd: CMD_FIND as u16 },
    ACCEL { fVirt: FVIRTKEY, key: VK_F5 as u16, cmd: CMD_INFO as u16 },
];

// ------------------------------------------------------------------ procs

unsafe extern "system" fn wndproc_dispatch(hwnd: HWND, msg: UINT, w: WPARAM, l: LPARAM) -> LRESULT {
    if msg == commands::WM_CATM_EVENT {
        // SAFETY: the pointer was created by `sink_for` and is owned here.
        let event = Box::from_raw(l as *mut catm_core::Event);
        commands::on_event(*event);
        return 0;
    }
    DefWindowProcW(hwnd, msg, w, l)
}

unsafe extern "system" fn wndproc_dialog(hwnd: HWND, msg: UINT, w: WPARAM, l: LPARAM) -> LRESULT {
    match msg {
        WM_DRAWITEM => {
            // SAFETY: `l` is the DRAWITEMSTRUCT of a button this window owns, and
            // the device context in it is only used for this draw.
            if theme::draw_button(&*(l as *const DRAWITEMSTRUCT)) {
                1
            } else {
                0
            }
        }
        WM_COMMAND => {
            let id = w & 0xffff;
            crate::app::trace(&format!("dialog command {id} code {}", (w >> 16) as u16));
            if id == IDOK {
                app().modal = Some(IDOK);
            } else if id == IDCANCEL {
                if dialogs::job_running() {
                    // The job owns the dialog until it has torn itself down.
                    dialogs::cancel_running_job();
                } else {
                    app().modal = Some(IDCANCEL);
                }
            }
            0
        }
        WM_CLOSE => {
            if dialogs::job_running() {
                dialogs::cancel_running_job();
            } else {
                app().modal = Some(IDCANCEL);
            }
            0
        }
        WM_SYSCHAR => {
            let ch = char::from_u32((w & 0xffff) as u32).unwrap_or('\0');
            if let Some(id) = dialogs::mnemonic_target(hwnd, ch) {
                // SAFETY: our own window, and the command a button would send.
                unsafe { PostMessageW(hwnd, WM_COMMAND, id as WPARAM, 0) };
            }
            0
        }
        WM_ERASEBKGND => theme::erase_face(hwnd, w as HDC),
        WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => theme::face_ctl(w as HDC),
        WM_CTLCOLOREDIT | WM_CTLCOLORLISTBOX => theme::field_ctl(w as HDC),
        _ => DefWindowProcW(hwnd, msg, w, l),
    }
}


unsafe extern "system" fn wndproc_main(hwnd: HWND, msg: UINT, w: WPARAM, l: LPARAM) -> LRESULT {
    match msg {
        // The client area is the whole window: our own paint covers the place a
        // caption and a system border used to take.
        WM_NCCALCSIZE => {
            if w == 0 {
                return DefWindowProcW(hwnd, msg, w, l);
            }
            0
        }
        WM_NCHITTEST => frame::hit_test(hwnd, l),
        WM_GETMINMAXINFO => frame::get_min_max(hwnd, l),
        WM_NCACTIVATE => {
            // Answer 1 - "the frame is painted" - and repaint our own title bar,
            // whose name greys out when the window is not the active one.
            ui::invalidate_title();
            1
        }
        WM_NCPAINT => 0,
        WM_ACTIVATE => {
            app().active = (w & 0xffff) != WA_INACTIVE;
            ui::invalidate_title();
            0
        }
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            paint(hwnd);
            0
        }
        WM_SIZE => {
            layout();
            ui::invalidate_all();
            0
        }
        WM_SETFOCUS => {
            let a = app();
            if !a.list.is_null() {
                SetFocus(a.list);
            }
            0
        }
        WM_TIMER => {
            // The only timer in this program: the hover fade, which kills itself
            // the moment the fill has settled.
            let a = app();
            if w == bar::FADE_TIMER {
                let more = a.bar.tick();
                ui::invalidate_bar();
                if !more {
                    // SAFETY: this timer was started on this window.
                    unsafe {
                        KillTimer(hwnd, bar::FADE_TIMER);
                    }
                }
            }
            0
        }
        WM_MOUSEMOVE => {
            ui::on_mouse_move(l);
            0
        }
        WM_NCMOUSEMOVE => {
            ui::on_mouse_leave();
            // A move over the caption is still a move; the cells must light up
            // again when the pointer comes back to them.
            ui::on_mouse_move(l);
            0
        }
        WM_MOUSELEAVE => {
            ui::on_mouse_leave();
            0
        }
        WM_LBUTTONDOWN => {
            ui::on_lbutton_down(l);
            0
        }
        WM_LBUTTONUP => {
            ui::on_lbutton_up(l);
            0
        }
        WM_COMMAND => {
            let id = w & 0xffff;
            let code = (w >> 16) as u16;
            crate::app::trace(&format!("command {id} code {code}"));
            if code == CBN_SELCHANGE {
                let a = app();
                let mut asked = false;
                if let Some(ui_add) = a.add.as_ref() {
                    if l as HWND == ui_add.profile {
                        let i = dialog_combo_index(ui_add.profile)
                            .min(catm_core::profile::ALL.len() - 1);
                        set_window_text(ui_add.desc, catm_core::profile::ALL[i].description());
                        asked = true;
                    }
                }
                if asked {
                    return 0;
                }
            }
            // A menu or a button reports 0; an accelerator reports 1, which is the
            // same number as CBN_SELCHANGE, so the combo above answers only for its
            // own window and everything else falls through to the command.
            if code == 0 || code == 1 {
                commands::command(id);
            }
            0
        }
        WM_NOTIFY => {
            // SAFETY: `l` is the NMHDR of a notification from one of this
            // window's children, as the message contract says.
            let hdr = &*(l as *const NMHDR);
            let a = app();
            if hdr.idFrom == ID_LIST {
                match hdr.code {
                    LVN_ITEMCHANGED => {
                        update_status();
                        // The transcript records what the keyboard did, not what
                        // the window thinks it did.
                        let info = &*(l as *const NMLISTVIEW);
                        if info.uChanged & LVIS_SELECTED != 0
                            && info.uNewState & LVIS_SELECTED != 0
                        {
                            if let Some(row) = a
                                .view
                                .as_ref()
                                .and_then(|v| v.rows.get(info.iItem.max(0) as usize))
                            {
                                trace(&format!("select {} {}", info.iItem, row.name));
                            }
                        }
                    }
                    LVN_COLUMNCLICK => {
                        let info = &*(l as *const NMLISTVIEW);
                        let col = Column::ALL
                            .get(info.iSubItem.max(0) as usize)
                            .copied()
                            .unwrap_or(Column::Name);
                        if let Some(view) = a.view.as_mut() {
                            let (cur, asc) = view.sort;
                            let ascending = if cur == col { !asc } else { true };
                            view.sort_rows(col, ascending);
                            fill_list();
                        }
                    }
                    LVN_KEYDOWN => {
                        let key = &*(l as *const NMLVKEYDOWN);
                        if key.wVKey as usize == VK_RETURN {
                            commands::command(CMD_VIEW);
                        }
                    }
                    NM_DBLCLK | NM_RETURN => commands::command(CMD_VIEW),
                    _ => {}
                }
            }
            0
        }
        WM_DROPFILES => {
            let drop = l as *mut std::ffi::c_void;
            // SAFETY: `drop` is the HDROP the shell handed us; DragFinish frees it.
            let count = DragQueryFileW(drop, 0xffff_ffff, std::ptr::null_mut(), 0);
            let mut paths: Vec<PathBuf> = Vec::new();
            for i in 0..count {
                let len = DragQueryFileW(drop, i, std::ptr::null_mut(), 0);
                let mut buf = vec![0u16; len as usize + 1];
                DragQueryFileW(drop, i, buf.as_mut_ptr(), buf.len() as UINT);
                paths.push(PathBuf::from(from_wide(&buf)));
            }
            DragFinish(drop);
            let a = app();
            if let Some(archive) = paths.iter().find(|p| {
                p.extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("cat"))
                    .unwrap_or(false)
            }) {
                let path = archive.clone();
                trace(&format!("dropped-archive {}", path.display()));
                let handle = ops::open(path, commands::sink_for(a.dispatch), Cancel::new());
                commands::start(handle);
            } else {
                trace(&format!("dropped {} item(s) for add", paths.len()));
                dialogs::show_add_dialog(paths);
            }
            0
        }
        WM_SETTINGCHANGE => {
            // The palette follows the system when the person asked it to; the
            // accent follows the DWM value.
            let a = app();
            a.hc = is_high_contrast();
            ui::apply_theme();
            0
        }
        WM_DPICHANGED => {
            let new_dpi = (w & 0xffff) as u32;
            let a = app();
            a.dpi = new_dpi;
            let old = a.font;
            a.font = make_font(new_dpi);
            if !old.is_null() {
                DeleteObject(old as HGDIOBJ);
            }
            // SAFETY: `l` is the suggested window rectangle Windows handed us.
            unsafe {
                if l != 0 {
                    let r = &*(l as *const RECT);
                    SetWindowPos(
                        hwnd,
                        NULL_HWND,
                        r.left,
                        r.top,
                        r.right - r.left,
                        r.bottom - r.top,
                        SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                }
            }
            layout();
            ui::invalidate_all();
            0
        }
        WM_CLOSE => {
            let a = app();
            if a.closing {
                return 0;
            }
            a.closing = true;
            if let Some(mut job) = a.job.take() {
                job.cancel();
                job.wait();
            }
            a.settings.save();
            trace("close");
            write_dump();
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, w, l),
    }
}

fn dialog_combo_index(h: HWND) -> usize {
    // SAFETY: live combo box inside a dialog this thread owns.
    unsafe { SendMessageW(h, CB_GETCURSEL, 0, 0).max(0) as usize }
}

// ------------------------------------------------------------------ hooks

fn apply_state_hook() {
    let a = app();
    let state = a.hook_state.clone();
    match state.as_str() {
        "open" | "selection" | "advanced-off" | "advanced-on" => {
            if let Some(p) = a.hook_archive.clone() {
                let handle = ops::open(p, commands::sink_for(a.dispatch), Cancel::new());
                commands::start(handle);
            }
        }
        "failed" => commands::start_failed_hook(),
        "progress" => commands::start_progress_hook(),
        "add" => {
            if let Some(p) = a.hook_archive.clone() {
                let handle = ops::open(p, commands::sink_for(a.dispatch), Cancel::new());
                commands::start(handle);
            } else {
                dialogs::show_add_dialog(a.hook_sources.clone());
            }
        }
        "prompt" => {
            if let Some(p) = a.hook_archive.clone() {
                let handle = ops::open(p, commands::sink_for(a.dispatch), Cancel::new());
                commands::start(handle);
            }
        }
        _ => {
            if let Some(p) = a.hook_archive.clone() {
                let handle = ops::open(p, commands::sink_for(a.dispatch), Cancel::new());
                commands::start(handle);
            } else if !a.hook_sources.is_empty() {
                dialogs::show_add_dialog(a.hook_sources.clone());
            }
        }
    }
}

// ------------------------------------------------------------------ main

fn main() {
    // SAFETY: process-wide setup before any window exists.
    unsafe {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let icc = INITCOMMONCONTROLSEX {
            dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as DWORD,
            dwICC: ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES | ICC_PROGRESS_CLASS | ICC_STANDARD_CLASSES,
        };
        InitCommonControlsEx(&icc);
    }

    let args = Args::parse(std::env::args());
    let exe = std::env::current_exe().unwrap_or_default();
    if let Some(true) = args.shell {
        match shell::apply(&exe) {
            Ok(()) => println!("shell applied"),
            Err(e) => println!("shell failed: {e}"),
        }
        for line in shell::report(&exe) {
            println!("{line}");
        }
        return;
    }
    if let Some(false) = args.shell {
        match shell::remove() {
            Ok(()) => println!("shell removed"),
            Err(e) => println!("shell failed: {e}"),
        }
        for line in shell::report(&exe) {
            println!("{line}");
        }
        return;
    }

    if let Some(home) = app::env("CATM_HOME") {
        std::env::set_var("APPDATA", home);
    }

    // The process-wide dark switch has to be thrown before the first window (and
    // therefore the first menu) is created, or Windows keeps a light menu bar.
    {
        let stored = catm_core::settings::Settings::load();
        let dark = match theme::Theme::from_setting(stored.theme_word()) {
            theme::Theme::Light => false,
            theme::Theme::Dark => true,
            theme::Theme::System => theme::system_is_dark(),
        };
        theme::set_process_dark(dark);
    }

    let trace_file = app::env("CATM_TRACE").and_then(|p| {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .ok()
    });
    let dump_path = app::env("CATM_DUMP").map(PathBuf::from);
    let dpi_override = app::env("CATM_DPI").and_then(|v| {
        v.trim_end_matches('%').trim().parse::<u32>().ok()
    });
    let hc_forced = app::env("CATM_HC").map(|v| v == "1").unwrap_or(false);
    let advanced_forced = app::env("CATM_ADVANCED").map(|v| v == "1").unwrap_or(false);
    let mut settings = Settings::load();
    if advanced_forced {
        settings.advanced = true;
    }
    let advanced = settings.advanced;
    let mut sources: Vec<PathBuf> = app::env("CATM_SOURCES")
        .map(|v| {
            v.split(';')
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .collect()
        })
        .unwrap_or_default();
    sources.extend(args.add.clone());

    let state = app::env("CATM_STATE").unwrap_or_default();
    let archive = app::env("CATM_ARCHIVE").map(PathBuf::from).or_else(|| args.open.clone());
    let dest = app::env("CATM_DEST").map(PathBuf::from);
    let select = app::env("CATM_SELECT").and_then(|v| v.parse::<usize>().ok());

    install(Box::new(app::App {
        hwnd: NULL_HWND,
        dispatch: NULL_HWND,
        dpi: dpi_override.unwrap_or(96),
        hc: is_high_contrast() || hc_forced,
        dark: false,
        bar: crate::bar::Bar::default(),
        accent: crate::look::accent_from(None),
        pal: crate::look::Palette::light(crate::look::accent_from(None)),
        active: false,
        title_hot: None,
        title_pressed: None,
        browse_hot: false,
        empty_hot: None,
        empty_pressed: None,
        font: std::ptr::null_mut(),
        list: NULL_HWND,
        status: NULL_HWND,
        view: None,
        path: None,
        settings,
        job: None,
        dialog: NULL_HWND,
        modal: None,
        progress: None,
        add: None,
        trace: trace_file,
        dump: dump_path,
        phase: String::new(),
        detail: String::new(),
        start_tick: unsafe { GetTickCount64() },
        open_ms: 0,
        advanced_shown: advanced,
        filter: None,
        hook_state: state,
        hook_select: select,
        hook_sources: sources,
        hook_archive: archive,
        hook_dest: dest,
        closing: false,
    }));

    let a = app();
    let inst = unsafe { GetModuleHandleW(std::ptr::null()) };

    // The class for the message-only window every job event is posted to.
    let dispatch_class = wide("CATManagerDispatch");
    let main_class = wide("CATManagerMain");
    let dlg_class = wide("CATManagerDialog");
    let cursor = unsafe { LoadCursorW(std::ptr::null_mut(), 32512 as *const u16) };
    for (class, proc_) in [
        (dispatch_class.as_ptr(), wndproc_dispatch as unsafe extern "system" fn(HWND, UINT, WPARAM, LPARAM) -> LRESULT),
        (main_class.as_ptr(), wndproc_main),
        (dlg_class.as_ptr(), wndproc_dialog),
    ] {
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as UINT,
            // Double clicks come as their own message, and the background brush is
            // none: the paint code fills every pixel itself.
            style: CS_HREDRAW | CS_VREDRAW | CS_DBLCLKS,
            lpfnWndProc: Some(proc_),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: inst,
            hIcon: std::ptr::null_mut(),
            hCursor: cursor,
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: class,
            hIconSm: std::ptr::null_mut(),
        };
        // SAFETY: a fresh class structure for a unique name.
        unsafe {
            RegisterClassExW(&wc);
        }
    }

    // SAFETY: creating this process's windows.
    unsafe {
        a.dispatch = CreateWindowExW(
            0,
            dispatch_class.as_ptr(),
            dispatch_class.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            std::ptr::null_mut(),
            inst,
            std::ptr::null_mut(),
        );
        let title = wide("CAT Manager");
        a.hwnd = CreateWindowExW(
            0,
            main_class.as_ptr(),
            title.as_ptr(),
            // A frame of our own: no caption, a thick frame for the resize
            // border, and both boxes so minimise and maximise work.
            WS_POPUP | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_SYSMENU
                | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            MulDiv(920, a.dpi as i32, 96),
            MulDiv(580, a.dpi as i32, 96),
            NULL_HWND,
            std::ptr::null_mut(),
            inst,
            std::ptr::null_mut(),
        );
    }

    let a = app();
    a.font = make_font(a.dpi);
    // The eight pixel rounded corner, and the frame recalculated now that the
    // client area is the whole window.
    frame::set_rounded_frame(a.hwnd);
    // SAFETY: this window's own frame, recalculated in place.
    unsafe {
        SetWindowPos(
            a.hwnd,
            NULL_HWND,
            0,
            0,
            0,
            0,
            SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }

    a.list = create_window(
        ffi::TLIST,
        "",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | LVS_REPORT | LVS_SHOWSELALWAYS,
        WS_EX_CLIENTEDGE,
        a.hwnd,
        ID_LIST,
    );
    // SAFETY: the list view was created just above.
    unsafe {
        let ex = LVS_EX_FULLROWSELECT | LVS_EX_HEADERDRAGDROP | LVS_EX_DOUBLEBUFFER;
        SendMessageW(a.list, LVM_SETEXTENDEDLISTVIEWSTYLE, ex as WPARAM, ex as LPARAM);
    }
    // The row images: a folder and a sheet, at this window's scale.
    build_list_images(a.list);
    for (i, col) in COLUMNS.iter().enumerate() {
        let title = wide(col.title());
        let mut c = LVCOLUMNW {
            mask: LVCF_FMT | LVCF_WIDTH | LVCF_TEXT | LVCF_SUBITEM,
            fmt: column_format(*col),
            cx: column_width(*col),
            pszText: title.as_ptr() as *mut WCHAR,
            iSubItem: i as i32,
            ..Default::default()
        };
        // SAFETY: as above.
        unsafe {
            SendMessageW(a.list, LVM_INSERTCOLUMNW, i, &mut c as *mut _ as LPARAM);
        }
    }
    a.status = create_window(
        "msctls_statusbar32",
        "",
        WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP,
        0,
        a.hwnd,
        ID_STATUS,
    );
    unsafe {
        SendMessageW(a.status, SB_SETMINHEIGHT, app::d(22) as WPARAM, 0);
        let parts = [app::d(620), -1];
        SendMessageW(a.status, SB_SETPARTS, 2, parts.as_ptr() as LPARAM);
    }
    // Dropping files on the window is an Add.
    unsafe { DragAcceptFiles(a.hwnd, 1) };

    // The palette: the stored choice, or what the system is set to. Applied before
    // the window is shown so nothing is drawn twice.
    ui::apply_theme();

    // SAFETY: showing this process's main window.
    unsafe {
        ShowWindow(a.hwnd, SW_SHOW);
        UpdateWindow(a.hwnd);
        SetForegroundWindow(a.hwnd);
    }
    layout();
    fill_list();
    trace(&format!(
        "start dpi={} hc={} state={} advanced={}",
        a.dpi,
        a.hc as u8,
        a.hook_state,
        a.advanced_shown as u8
    ));

    if a.hook_state == "advanced-on" && !a.advanced_shown {
        a.settings.advanced = true;
        a.advanced_shown = true;
        apply_advanced();
    }
    apply_state_hook();
    if !a.hook_state.is_empty() {
        trace(&format!("hook {}", a.hook_state));
    }
    // The time from process start to a window with its list filled, which is
    // what "cold start" means and what the target measures.
    a.open_ms = unsafe { GetTickCount64() } - a.start_tick;
    commands::dump_now();

    let accel = unsafe { CreateAcceleratorTableW(ACCELS.as_ptr(), ACCELS.len() as i32) };
    let mut msg = MSG::default();
    loop {
        // SAFETY: the only message loop for these windows.
        let r = unsafe { GetMessageW(&mut msg, NULL_HWND, 0, 0) };
        if r <= 0 {
            break;
        }
        if !accel.is_null() && unsafe { TranslateAcceleratorW(app().hwnd, accel, &msg) } != 0 {
            continue;
        }
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    if let Some(mut job) = app().job.take() {
        job.cancel();
        job.wait();
    }
}
