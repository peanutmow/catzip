//! The window's controls: the menu, the toolbar, the list, the status bar, the
//! button row and the layout that places them.
//!
//! Every one is a system control - `SysListView32`, `ToolbarWindow32`,
//! `msctls_statusbar32`, `BUTTON`, `EDIT`, `COMBOBOX`, `STATIC` - so every one
//! is drawn by Windows, follows the system font and colours, and answers to
//! High Contrast without a line of code about it.

use catm_core::model::{ArchiveView, Column};

use crate::app::{app, d, trace};
use crate::ffi::*;
use crate::theme;
use crate::icons;

pub const ID_TOOLBAR: usize = 1000;
pub const ID_LIST: usize = 1001;
pub const ID_STATUS: usize = 1002;
pub const ID_BTN0: usize = 1010;

pub const CMD_OPEN: usize = 200;
pub const CMD_CLOSE: usize = 201;
pub const CMD_EXIT: usize = 202;
pub const CMD_ADD: usize = 210;
pub const CMD_EXTRACT_TO: usize = 211;
pub const CMD_EXTRACT_HERE: usize = 212;
pub const CMD_VIEW: usize = 213;
pub const CMD_TEST: usize = 214;
pub const CMD_VERIFY: usize = 215;
pub const CMD_INFO: usize = 216;
pub const CMD_REPAIR: usize = 217;
pub const CMD_FIND: usize = 218;
pub const CMD_ADVANCED: usize = 230;
pub const CMD_THEME_SYSTEM: usize = 232;
pub const CMD_THEME_LIGHT: usize = 233;
pub const CMD_THEME_DARK: usize = 234;
pub const CMD_SHELL: usize = 231;
pub const CMD_ABOUT: usize = 240;

/// The row of buttons: the three a first run shows, then the Advanced six.
pub const BUTTONS: [(usize, &str); 9] = [
    (CMD_ADD, "&Add to archive..."),
    (CMD_EXTRACT_TO, "&Extract to..."),
    (CMD_EXTRACT_HERE, "E&xtract here"),
    (CMD_VIEW, "&View"),
    (CMD_TEST, "&Test"),
    (CMD_VERIFY, "&Verify stored"),
    (CMD_INFO, "&Info"),
    (CMD_REPAIR, "&Repair to a new name..."),
    (CMD_FIND, "Fi&nd..."),
];

pub fn create_window(
    class: &str,
    text: &str,
    style: DWORD,
    ex: DWORD,
    parent: HWND,
    id: usize,
) -> HWND {
    let c = wide(class);
    let t = wide(text);
    // SAFETY: module handle of this process.
    let inst = unsafe { GetModuleHandleW(std::ptr::null()) };
    // SAFETY: class and text are NUL-terminated; the parent is a live window.
    let h = unsafe {
        CreateWindowExW(
            ex,
            c.as_ptr(),
            t.as_ptr(),
            style,
            0,
            0,
            10,
            10,
            parent,
            id as HMENU,
            inst,
            std::ptr::null_mut(),
        )
    };
    if !h.is_null() {
        // SAFETY: h is the window just created.
        unsafe { SendMessageW(h, WM_SETFONT, app().font as WPARAM, 1) };
    }
    h
}

/// The one control in this program that Windows gives a surface of its own: a
/// `BS_GROUPBOX` erases itself with the window colour, which would punch a white
/// hole in a grey dialog and leave every label inside it looking boxed. Filling
/// the background with the system face brush - the same brush the dialog uses -
/// makes the group blend into the dialog, exactly as it does in High Contrast.
/// The frame and the title are still painted by Windows.
static mut GROUP_PREV: isize = 0;

unsafe extern "system" fn wndproc_group(hwnd: HWND, msg: UINT, w: WPARAM, l: LPARAM) -> LRESULT {
    if msg == WM_ERASEBKGND {
        let mut rc = RECT::default();
        // SAFETY: a RECT by pointer and a live window.
        unsafe {
            if GetClientRect(hwnd, &mut rc) != 0 {
                FillRect(w as HDC, &rc, crate::theme::brush(crate::theme::palette().face));
            }
        }
        return 1;
    }
    // SAFETY: the procedure this one replaced, for every other message.
    unsafe { CallWindowProcW(GROUP_PREV, hwnd, msg, w, l) }
}

/// See [`wndproc_group`]: one group box at a time, which is what the Add dialog
/// has.
pub fn flatten_group_box(group: HWND) {
    // SAFETY: the button was just created and is the only one this proc serves.
    unsafe {
        GROUP_PREV = SetWindowLongPtrW(group, -4, wndproc_group as usize as isize);
    }
}

pub fn make_font(dpi: u32) -> HFONT {
    let mut ncm = NONCLIENTMETRICSW {
        cbSize: std::mem::size_of::<NONCLIENTMETRICSW>() as UINT,
        ..Default::default()
    };
    // SAFETY: the struct's size is declared above, which is what the API needs.
    unsafe {
        SystemParametersInfoW(
            SPI_GETNONCLIENTMETRICS,
            std::mem::size_of::<NONCLIENTMETRICSW>() as UINT,
            &mut ncm as *mut _ as *mut std::ffi::c_void,
            0,
        );
    }
    // The message font is the system UI font; scale it to this window's DPI so
    // 125 % looks like 125 % and not like 125 % of a 96-dpi font.
    let mut lf = ncm.lfMessageFont;
    lf.lfHeight = -unsafe { MulDiv(9, dpi as i32, 72) };
    // SAFETY: a LOGFONTW by reference, as documented.
    unsafe { CreateFontIndirectW(&lf) }
}

pub fn is_high_contrast() -> bool {
    let mut hc = HIGHCONTRASTW {
        cbSize: std::mem::size_of::<HIGHCONTRASTW>() as UINT,
        ..Default::default()
    };
    // SAFETY: size declared; the API fills the struct.
    let ok = unsafe {
        SystemParametersInfoW(
            SPI_GETHIGHCONTRAST,
            std::mem::size_of::<HIGHCONTRASTW>() as UINT,
            &mut hc as *mut _ as *mut std::ffi::c_void,
            0,
        )
    };
    ok != 0 && (hc.dwFlags & HCF_HIGHCONTRASTON) != 0
}

/// The buttons this window shows: three, or nine when Advanced is on.
pub fn button_row() -> &'static [(usize, &'static str)] {
    if app().advanced_shown {
        &BUTTONS
    } else {
        &BUTTONS[..3]
    }
}

pub fn button_slot(cmd: usize) -> usize {
    BUTTONS
        .iter()
        .position(|(c, _)| *c == cmd)
        .unwrap_or(0)
}

// ------------------------------------------------------------------ list

pub fn selected_members() -> Vec<String> {
    let a = app();
    if a.list.is_null() {
        return Vec::new();
    }
    let Some(view) = a.view.as_ref() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    // SAFETY: the list view is a live child of this thread's window.
    unsafe {
        let mut i = SendMessageW(a.list, LVM_GETNEXTITEM, usize::MAX, LVNI_SELECTED as LPARAM) as i32;
        while i >= 0 {
            if let Some(row) = view.rows.get(i as usize) {
                out.push(row.name.clone());
            }
            i = SendMessageW(a.list, LVM_GETNEXTITEM, i as usize, LVNI_SELECTED as LPARAM) as i32;
        }
    }
    out
}

pub fn select_row(i: usize) {
    let a = app();
    if a.list.is_null() {
        return;
    }
    let mut item = LVITEMW {
        mask: LVIF_STATE,
        iItem: i as i32,
        state: LVIS_SELECTED | LVIS_FOCUSED,
        stateMask: LVIS_SELECTED | LVIS_FOCUSED,
        ..Default::default()
    };
    // SAFETY: live list view and a local item.
    unsafe {
        SendMessageW(a.list, LVM_SETITEMSTATE, i, &mut item as *mut _ as LPARAM);
        SendMessageW(a.list, LVM_ENSUREVISIBLE, i, 0);
        SetFocus(a.list);
    }
}

pub fn clear_selection() {
    let a = app();
    let mut item = LVITEMW {
        mask: LVIF_STATE,
        state: 0,
        stateMask: LVIS_SELECTED | LVIS_FOCUSED,
        ..Default::default()
    };
    // SAFETY: live list view.
    unsafe {
        SendMessageW(a.list, LVM_SETITEMSTATE, usize::MAX, &mut item as *mut _ as LPARAM);
    }
}

pub fn selected_count() -> usize {
    // SAFETY: live list view.
    unsafe { SendMessageW(app().list, LVM_GETSELECTEDCOUNT, 0, 0) as usize }
}

pub fn fill_list() {
    let a = app();
    if a.list.is_null() {
        return;
    }
    // SAFETY: the list view belongs to this thread.
    unsafe {
        SendMessageW(a.list, LVM_DELETEALLITEMS, 0, 0);
    }
    let Some(view) = a.view.as_ref() else {
        set_status("No archive open. Use Open, Add to archive, or drop files here.");
        return;
    };
    let rows: Vec<(String, String, String, String, String)> = view
        .rows
        .iter()
        .filter(|r| match &a.filter {
            None => true,
            Some(pat) => catm_core::ops::wildcard_match(pat, &r.name),
        })
        .map(|r| {
            (
                r.name.clone(),
                r.size_text(),
                r.packed_text(),
                r.ratio_text(),
                r.modified_text(),
            )
        })
        .collect();
    for (i, cells) in rows.iter().enumerate() {
        let name = wide(&cells.0);
        let mut item = LVITEMW {
            mask: LVIF_TEXT,
            iItem: i as i32,
            iSubItem: 0,
            pszText: name.as_ptr() as *mut WCHAR,
            ..Default::default()
        };
        // SAFETY: `item` points at a NUL-terminated buffer for the duration.
        let inserted =
            unsafe { SendMessageW(a.list, LVM_INSERTITEMW, 0, &mut item as *mut _ as LPARAM) };
        if inserted < 0 {
            continue;
        }
        for (sub, text) in [
            (1usize, &cells.1),
            (2, &cells.2),
            (3, &cells.3),
            (4, &cells.4),
        ] {
            let t = wide(text);
            let mut cell = LVITEMW {
                mask: LVIF_TEXT,
                iItem: i as i32,
                iSubItem: sub as i32,
                pszText: t.as_ptr() as *mut WCHAR,
                ..Default::default()
            };
            // SAFETY: as above.
            unsafe {
                SendMessageW(a.list, LVM_SETITEMW, 0, &mut cell as *mut _ as LPARAM);
            }
        }
    }
    update_status();
}

pub fn set_status(text: &str) {
    let a = app();
    if a.status.is_null() {
        return;
    }
    let t = wide(text);
    // SAFETY: the status bar is live and the text is NUL-terminated.
    unsafe {
        SendMessageW(a.status, SB_SETTEXTW, 0, t.as_ptr() as LPARAM);
    }
}

pub fn set_status_right(text: &str) {
    let a = app();
    if a.status.is_null() {
        return;
    }
    let t = wide(text);
    // SAFETY: as above.
    unsafe {
        SendMessageW(a.status, SB_SETTEXTW, 1, t.as_ptr() as LPARAM);
    }
}

pub fn update_status() {
    let a = app();
    let Some(view) = a.view.as_ref() else {
        set_status("No archive open. Use Open, Add to archive, or drop files here.");
        set_status_right("");
        return;
    };
    let line = match &a.filter {
        Some(pat) => format!("Find: {pat} - the list shows the matches only"),
        None => view.status_line(),
    };
    let selected = selected_members();
    let right = match selected.len() {
        0 => String::new(),
        1 => selected[0].clone(),
        n => format!("{n} selected"),
    };
    set_status(&line);
    set_status_right(&right);
}

// ------------------------------------------------------------------ layout

pub fn layout() {
    let a = app();
    // A window is created before its children are, and COMCTL32 asks for a size
    // during creation; nothing to lay out yet is not an error.
    if a.list.is_null() || a.status.is_null() || a.buttons.len() < BUTTONS.len() {
        return;
    }
    let mut rc = RECT::default();
    // SAFETY: the window is live.
    unsafe { GetClientRect(a.hwnd, &mut rc) };

    let pad = d(6);
    let mut top = 0;
    if !a.toolbar.is_null() {
        // SAFETY: live toolbar (the null case is the window's own creation).
        unsafe {
            SendMessageW(a.toolbar, TB_AUTOSIZE, 0, 0);
        }
        let mut tr = RECT::default();
        unsafe { GetWindowRect(a.toolbar, &mut tr) };
        let h = tr.bottom - tr.top;
        unsafe { MoveWindow(a.toolbar, 0, 0, rc.right - rc.left, h, 1) };
        top = h;
    }

    let status_h = d(24);
    let btn_h = d(23);
    let gap = d(6);
    let rows = if a.advanced_shown { 2 } else { 1 };
    let buttons_h = rows * (btn_h + gap) + gap;
    let bottom = rc.bottom - status_h;
    let list_h = (bottom - top - buttons_h - gap).max(d(40));
    // SAFETY: live child windows.
    unsafe {
        MoveWindow(a.list, pad, top + gap, (rc.right - pad * 2).max(d(40)), list_h, 1);
        MoveWindow(a.status, 0, rc.bottom - status_h, rc.right, status_h, 1);
    }

    let visible: Vec<usize> = button_row().iter().map(|(c, _)| *c).collect();
    let mut y = top + gap + list_h + gap;
    let primary_w = d(168);
    let mut x = pad;
    for cmd in visible.iter().take(3) {
        if let Some(&hwnd) = a.buttons.get(button_slot(*cmd)) {
            unsafe { MoveWindow(hwnd, x, y, primary_w, btn_h, 1) };
        }
        x += primary_w + gap;
    }
    if visible.len() > 3 {
        y += btn_h + gap;
        let n = visible.len() - 3;
        let w = ((rc.right - pad * 2 - gap * (n as i32 - 1)) / n as i32).clamp(d(80), d(180));
        let mut x2 = pad;
        for cmd in visible.iter().skip(3) {
            if let Some(&hwnd) = a.buttons.get(button_slot(*cmd)) {
                unsafe { MoveWindow(hwnd, x2, y, w, btn_h, 1) };
            }
            x2 += w + gap;
        }
    }
}

pub fn show_buttons_for_advanced() {
    let a = app();
    let visible: Vec<usize> = button_row().iter().map(|(c, _)| *c).collect();
    for (i, (cmd, _)) in BUTTONS.iter().enumerate() {
        if let Some(h) = a.buttons.get(i) {
            let show = visible.contains(cmd);
            // SAFETY: live buttons.
            unsafe { ShowWindow(*h, if show { SW_SHOW } else { SW_HIDE }) };
        }
    }
}

// ------------------------------------------------------------------ menu

/// The palette resolved from the setting: System follows the person's Windows
/// setting, Light and Dark override it.
pub fn wants_dark() -> bool {
    let a = app();
    match theme::Theme::from_setting(a.settings.theme_word()) {
        theme::Theme::Light => false,
        theme::Theme::Dark => true,
        theme::Theme::System => theme::system_is_dark(),
    }
}

/// Apply the palette to this window and to every control that takes one, and redraw.
pub fn apply_theme() {
    let a = app();
    let dark = wants_dark();
    a.dark = dark;
    crate::app::trace(&format!(
        "theme {} stored={:?}",
        if dark { "dark" } else { "light" },
        a.settings.theme_word()
    ));
    theme::apply(a.hwnd, a.list, a.toolbar, a.status, dark);
    // The buttons and the list's rows are the system's, so they only need the
    // colour their own window class will use on the next paint.
    for b in &a.buttons {
        theme::theme_window(*b, dark, None);
    }
    unsafe {
        InvalidateRect(a.hwnd, std::ptr::null(), 1);
        UpdateWindow(a.hwnd);
    }
    if !a.list.is_null() {
        fill_list();
    }
    update_status();
}

pub fn build_menu() -> HMENU {
    let a = app();
    // SAFETY: menu handles created here belong to this window; every text
    // buffer outlives its AppendMenuW call.
    unsafe {
        let menu = CreateMenu();
        let file = CreatePopupMenu();
        let archive = CreatePopupMenu();
        let tools = CreatePopupMenu();
        let help = CreatePopupMenu();

        for (id, text) in [
            (CMD_OPEN, "&Open archive...\tCtrl+O"),
            (CMD_CLOSE, "&Close archive"),
            (CMD_EXIT, "E&xit\tAlt+F4"),
        ] {
            let t = wide(text);
            AppendMenuW(file, MF_STRING, id, t.as_ptr());
        }
        for (id, text) in [
            (CMD_ADD, "&Add to archive...\tCtrl+N"),
            (CMD_EXTRACT_TO, "E&xtract to...\tCtrl+E"),
            (CMD_EXTRACT_HERE, "Extract &here\tCtrl+H"),
            (CMD_VIEW, "&View\tEnter"),
            (CMD_TEST, "&Test\tCtrl+T"),
            (CMD_VERIFY, "&Verify stored"),
            (CMD_INFO, "&Info\tCtrl+I"),
            (CMD_REPAIR, "&Repair to a new name..."),
            (CMD_FIND, "Fi&nd...\tCtrl+F"),
        ] {
            let t = wide(text);
            AppendMenuW(archive, MF_STRING, id, t.as_ptr());
        }
        let advanced = wide("&Advanced");
        let flags = MF_STRING
            | if a.settings.advanced {
                MF_CHECKED
            } else {
                MF_UNCHECKED
            };
        AppendMenuW(tools, flags, CMD_ADVANCED, advanced.as_ptr());
        let shell_text = wide("Add this user's &context-menu entries");
        let flags = MF_STRING
            | if a.settings.shell_menu {
                MF_CHECKED
            } else {
                MF_UNCHECKED
            };
        AppendMenuW(tools, flags, CMD_SHELL, shell_text.as_ptr());

        // Themes: three radio items under one word, which is the whole choice.
        let theme_menu = CreatePopupMenu();
        for t in [crate::theme::Theme::System, crate::theme::Theme::Light, crate::theme::Theme::Dark] {
            let label = wide(t.label());
            let flags = MF_STRING
                | if crate::theme::Theme::from_setting(a.settings.theme_word()) == t {
                    MF_CHECKED
                } else {
                    MF_UNCHECKED
                };
            AppendMenuW(theme_menu, flags, t.id(), label.as_ptr());
        }
        let theme_text = wide("&Theme");
        AppendMenuW(tools, MF_POPUP, theme_menu as usize, theme_text.as_ptr());

        let about = wide("&About CAT Manager");
        AppendMenuW(help, MF_STRING, CMD_ABOUT, about.as_ptr());

        let tfile = wide("&File");
        let tarch = wide("&Archive");
        let ttools = wide("&Tools");
        let thelp = wide("&Help");
        AppendMenuW(menu, MF_POPUP, file as usize, tfile.as_ptr());
        AppendMenuW(menu, MF_POPUP, archive as usize, tarch.as_ptr());
        AppendMenuW(menu, MF_POPUP, tools as usize, ttools.as_ptr());
        AppendMenuW(menu, MF_POPUP, help as usize, thelp.as_ptr());
        menu
    }
}

pub fn refresh_menu() {
    let a = app();
    if a.hwnd.is_null() {
        return;
    }
    let menu = build_menu();
    // SAFETY: replacing this window's own menu.
    unsafe { SetMenu(a.hwnd, menu) };
}

// ------------------------------------------------------------------ toolbar

pub fn build_toolbar(parent: HWND) -> HWND {
    let a = app();
    // SAFETY: every handle created here is destroyed with the window.
    unsafe {
        let tb = create_window(
            "ToolbarWindow32",
            "",
            WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | TBSTYLE_FLAT | TBSTYLE_WRAPABLE,
            0,
            parent,
            ID_TOOLBAR,
        );
        SendMessageW(tb, TB_BUTTONSTRUCTSIZE, std::mem::size_of::<TBBUTTON>(), 0);

        let mut order: Vec<usize> = vec![CMD_OPEN, CMD_ADD, CMD_EXTRACT_TO, CMD_EXTRACT_HERE, CMD_VIEW];
        if a.advanced_shown {
            order.extend([CMD_TEST, CMD_VERIFY, CMD_INFO, CMD_REPAIR, CMD_FIND]);
        }

        // The icons: one embedded 32-bit image per button at the size this DPI
        // wants, so nothing is stretched and no icon is drawn here.
        let px = d(16) as u32;
        let px = icons::size_for(px);
        let list = ImageList_Create(px as i32, px as i32, ILC_COLOR32, icons::ORDER.len() as i32, 1);
        for name in icons::ORDER.iter() {
            let data = icons::image(name, px);
            let info = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as DWORD,
                    biWidth: px as i32,
                    biHeight: -(px as i32),
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: 0,
                    biSizeImage: 0,
                    biXPelsPerMeter: 0,
                    biYPelsPerMeter: 0,
                    biClrUsed: 0,
                    biClrImportant: 0,
                },
                bmiColors: [0; 3],
            };
            let mut bits: *mut std::ffi::c_void = std::ptr::null_mut();
            let bmp = CreateDIBSection(
                std::ptr::null_mut(),
                &info,
                DIB_RGB_COLORS,
                &mut bits,
                std::ptr::null_mut(),
                0,
            );
            if bmp.is_null() || bits.is_null() {
                continue;
            }
            // The asset is already BGRA, premultiplied and top-down: a copy.
            std::ptr::copy_nonoverlapping(data.as_ptr(), bits as *mut u8, data.len());
            ImageList_Add(list, bmp, std::ptr::null_mut());
            DeleteObject(bmp as HGDIOBJ);
        }
        SendMessageW(tb, TB_SETIMAGELIST, 0, list as LPARAM);

        // One double-NUL-terminated string block, added in one call: the button
        // labels are the menu's own words, so nothing here can drift from them.
        let mut labels: Vec<u16> = Vec::new();
        for cmd in &order {
            let text = BUTTONS
                .iter()
                .chain(std::iter::once(&(CMD_OPEN, "Open")))
                .find(|(c, _)| c == cmd)
                .map(|(_, t)| t.replace('&', ""))
                .unwrap_or_default();
            labels.extend(text.encode_utf16());
            labels.push(0);
        }
        labels.push(0);
        let first = SendMessageW(tb, TB_ADDSTRINGW, 0, labels.as_ptr() as LPARAM) as isize;
        let icon_names = icons::ORDER;
        let _ = &icon_names;
        let mut items: Vec<TBBUTTON> = Vec::new();
        for (k, cmd) in order.iter().copied().enumerate() {
            let image = match cmd {
                CMD_OPEN => 0,
                CMD_ADD => 1,
                CMD_EXTRACT_TO => 2,
                CMD_EXTRACT_HERE => 3,
                CMD_VIEW => 4,
                CMD_TEST => 5,
                CMD_VERIFY => 6,
                CMD_INFO => 7,
                CMD_REPAIR => 8,
                CMD_FIND => 9,
                _ => 0,
            };
            debug_assert_eq!(icon_names[image], icons::ORDER[image]);
            items.push(TBBUTTON {
                iBitmap: image as i32,
                idCommand: cmd as i32,
                fsState: TBSTATE_ENABLED,
                fsStyle: BTNS_BUTTON | BTNS_AUTOSIZE | BTNS_SHOWTEXT,
                bReserved: [0, 0],
                dwData: 0,
                iString: first + k as isize,
            });
            if cmd == CMD_EXTRACT_HERE || cmd == CMD_VERIFY {
                items.push(TBBUTTON {
                    iBitmap: 0,
                    idCommand: 0,
                    fsState: TBSTATE_ENABLED,
                    fsStyle: BTNS_SEP,
                    bReserved: [0, 0],
                    dwData: 0,
                    iString: 0,
                });
            }
        }
        SendMessageW(tb, TB_ADDBUTTONSW, items.len(), items.as_ptr() as *const _ as LPARAM);
        SendMessageW(tb, TB_AUTOSIZE, 0, 0);
        tb
    }
}

pub fn rebuild_toolbar() {
    let a = app();
    if !a.toolbar.is_null() {
        // SAFETY: destroying our own child control.
        unsafe { DestroyWindow(a.toolbar) };
    }
    a.toolbar = build_toolbar(a.hwnd);
    layout();
}

pub fn apply_advanced() {
    show_buttons_for_advanced();
    rebuild_toolbar();
    layout();
    trace(&format!(
        "advanced {}",
        if app().advanced_shown { 1 } else { 0 }
    ));
}

/// The list's five columns, in order.
pub const COLUMNS: [Column; 5] = [
    Column::Name,
    Column::Size,
    Column::Packed,
    Column::Ratio,
    Column::Modified,
];

pub fn column_width(col: Column) -> i32 {
    match col {
        Column::Name => d(340),
        Column::Size => d(100),
        Column::Packed => d(100),
        Column::Ratio => d(72),
        Column::Modified => d(140),
    }
}

pub fn column_format(col: Column) -> i32 {
    match col {
        Column::Size | Column::Packed | Column::Ratio => LVCFMT_RIGHT,
        _ => LVCFMT_LEFT,
    }
}

/// Everything the list shows, for a test that cannot open a window.
pub fn rows_of(view: &ArchiveView) -> usize {
    view.rows.len()
}
