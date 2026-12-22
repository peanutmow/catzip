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
use crate::frame;
use crate::icons;
use crate::look::{Palette, TITLE_HEIGHT};
use crate::surface::Surface;
use crate::theme;

pub const ID_TOOLBAR: usize = 1000;
pub const ID_LIST: usize = 1001;
pub const ID_STATUS: usize = 1002;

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
        // A themed part - a text field, a combo box - draws its own frame, so it
        // has to be told about the dark palette as it is created.
        crate::theme::theme_child(h, class);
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
    if msg == WM_PAINT {
        // SAFETY: the paint state is this window's, filled in by BeginPaint and
        // balanced by EndPaint before the device context goes away.
        unsafe { paint_group(hwnd) };
        return 0;
    }
    // SAFETY: the procedure this one replaced, for every other message.
    unsafe { CallWindowProcW(GROUP_PREV, hwnd, msg, w, l) }
}

/// A group box in the palette's own colours: the face behind everything, a one
/// pixel frame whose top edge runs through the caption's middle, and the caption
/// itself on the face. Windows draws those three with the system's light colours,
/// which is why a stock group box leaves a bright rectangle in a dark dialog.
///
/// # Safety
/// `hwnd` must be the group box this procedure was installed on and must be in a
/// paint cycle.
unsafe fn paint_group(hwnd: HWND) {
    let p = crate::theme::palette();
    let mut ps = PAINTSTRUCT::default();
    let hdc = BeginPaint(hwnd, &mut ps);
    if hdc.is_null() {
        return;
    }
    let mut rc = RECT::default();
    GetClientRect(hwnd, &mut rc);
    FillRect(hdc, &rc, crate::theme::brush(p.face));

    // The caption, and a rect tall enough for it, which sets where the frame's top
    // edge sits.
    let mut text = [0u16; 128];
    let len = GetWindowTextW(hwnd, text.as_mut_ptr(), text.len() as i32).max(0) as usize;
    SelectObject(hdc, crate::app::app().font);
    SetBkMode(hdc, BK_TRANSPARENT);
    let mut cap = RECT { left: d(9), top: 0, right: rc.right - d(9), bottom: 0 };
    DrawTextW(hdc, text.as_ptr(), len as i32, &mut cap, DT_SINGLELINE | DT_CALCRECT);
    let top = ((cap.bottom - cap.top) / 2).max(1);

    // The frame: four one pixel strips, so nothing is drawn twice.
    let edge = crate::theme::brush(p.edge);
    let lines = [
        RECT { left: 0, top, right: rc.right, bottom: top + 1 },
        RECT { left: 0, top: rc.bottom - 1, right: rc.right, bottom: rc.bottom },
        RECT { left: 0, top, right: 1, bottom: rc.bottom },
        RECT { left: rc.right - 1, top, right: rc.right, bottom: rc.bottom },
    ];
    for line in lines {
        FillRect(hdc, &line, edge);
    }
    // The caption sits in the frame's gap, so the line does not cross the text.
    let mut gap = RECT { left: d(6), top: 0, right: cap.right + d(9), bottom: top * 2 };
    FillRect(hdc, &gap, crate::theme::brush(p.face));
    let mut cap = RECT { left: d(9), top: 1, right: rc.right - d(9), bottom: top * 2 };
    SetTextColor(hdc, p.text);
    DrawTextW(hdc, text.as_ptr(), len as i32, &mut cap, DT_SINGLELINE | DT_LEFT | DT_VCENTER);
    EndPaint(hwnd, &ps);
}

/// See [`wndproc_group`]: one group box at a time, which is what the Add dialog
/// has.
pub fn flatten_group_box(group: HWND) {
    // SAFETY: the button was just created and is the only one this proc serves.
    unsafe {
        // WS_CLIPCHILDREN: this frame is drawn on the group box's own device
        // context, which must not paint over the fields sitting inside it.
        let style = GetWindowLongPtrW(group, GWL_STYLE) as usize;
        SetWindowLongPtrW(group, GWL_STYLE, (style | WS_CLIPCHILDREN as usize) as isize);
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
    // With nothing open the drop zone is drawn instead of a list of nothing.
    // SAFETY: the list is this thread's own control.
    unsafe {
        ShowWindow(a.list, if a.view.is_some() { SW_SHOW } else { SW_HIDE });
    }
    // SAFETY: the list view belongs to this thread.
    unsafe {
        SendMessageW(a.list, LVM_DELETEALLITEMS, 0, 0);
    }
    let Some(view) = a.view.as_ref() else {
        set_status("No archive open. Use Open, Add to archive, or drop files here.");
        return;
    };
    // The sixth field is the row's image: a folder or a sheet, from the ImageList
    // built in `build_list_images`.
    let rows: Vec<(String, String, String, String, String, i32)> = view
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
                if r.is_dir() { 0 } else { 1 },
            )
        })
        .collect();
    for (i, cells) in rows.iter().enumerate() {
        let name = wide(&cells.0);
        let mut item = LVITEMW {
            mask: LVIF_TEXT | LVIF_IMAGE,
            iItem: i as i32,
            iSubItem: 0,
            pszText: name.as_ptr() as *mut WCHAR,
            iImage: cells.5,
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
    if a.list.is_null() || a.status.is_null() {
        return;
    }
    let mut rc = RECT::default();
    // SAFETY: the window is live.
    unsafe { GetClientRect(a.hwnd, &mut rc) };

    let pad = d(6);
    // The title bar, the toolbar and the path bar are painted, so the first
    // control starts under all three.
    let top = d(TITLE_HEIGHT)
        + d(crate::look::TOOLBAR_HEIGHT)
        + d(crate::look::PATH_HEIGHT);

    let status_h = d(24);
    let gap = d(6);
    let bottom = rc.bottom - status_h;
    let list_h = (bottom - top - gap).max(d(40));
    // SAFETY: live child windows. The list is only shown while an archive is
    // open: with nothing open the drop zone takes its place.
    unsafe {
        MoveWindow(a.list, pad, top + gap, (rc.right - pad * 2).max(d(40)), list_h, 1);
        MoveWindow(a.status, 0, rc.bottom - status_h, rc.right, status_h, 1);
        ShowWindow(a.list, if a.view.is_some() { SW_SHOW } else { SW_HIDE });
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
    a.accent = theme::accent();
    a.pal = Palette::of(dark, a.accent);
    crate::app::trace(&format!(
        "theme {} accent #{:02x}{:02x}{:02x} stored={:?}",
        if dark { "dark" } else { "light" },
        a.pal.accent.r,
        a.pal.accent.g,
        a.pal.accent.b,
        a.settings.theme_word()
    ));
    theme::apply(a.hwnd, a.list, a.status, dark);
    unsafe {
        InvalidateRect(a.hwnd, std::ptr::null(), 1);
        UpdateWindow(a.hwnd);
    }
    if !a.list.is_null() {
        fill_list();
    }
    update_status();
}

#[allow(dead_code)]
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

/// One icon as a 32-bit top-down DIB section, ready for `ImageList_Add`. The asset
/// is already BGRA, premultiplied and top-down, so this is a copy and never a
/// decode.
///
/// # Safety
/// Creates GDI objects; the caller owns the bitmap and must delete it.
unsafe fn dib(name: &str, px: u32) -> Option<HBITMAP> {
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
        return None;
    }
    std::ptr::copy_nonoverlapping(data.as_ptr(), bits as *mut u8, data.len());
    Some(bmp)
}

/// The list's row images - a folder at 0, a sheet at 1 - in one ImageList the
/// list view owns from here on, at the size this DPI wants.
pub fn build_list_images(list: HWND) {
    // SAFETY: GDI and the list view, both live on this thread.
    unsafe {
        let px = icons::size_for(d(16) as u32);
        let count = icons::ROWS.len() as i32;
        let images = ImageList_Create(px as i32, px as i32, ILC_COLOR32, count, 1);
        if images.is_null() {
            return;
        }
        for name in icons::ROWS.iter() {
            let Some(bmp) = dib(name, px) else { continue };
            ImageList_Add(images, bmp, std::ptr::null_mut());
            DeleteObject(bmp as HGDIOBJ);
        }
        SendMessageW(list, LVM_SETIMAGELIST, LVSIL_SMALL as usize, images as LPARAM);
    }
}

/// The Advanced switch changes how many buttons the painted bar has; nothing is
/// created or destroyed, so the window keeps its size and its focus.
pub fn apply_advanced() {
    trace(&format!(
        "advanced {}",
        if app().advanced_shown { 1 } else { 0 }
    ));
    invalidate_all();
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

// ------------------------------------------------------------------ painting

/// Everything the window shows, painted in one place: one `Surface` for the whole
/// client area, then one `BitBlt`. `WM_ERASEBKGND` answers 1 and the background is
/// painted here, which is what removes the flash a resize used to have.
pub fn paint(hwnd: HWND) {
    let mut ps = PAINTSTRUCT::default();
    // SAFETY: the paint cycle of a live window, opened and closed around one blit.
    let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
    if hdc.is_null() {
        return;
    }
    let a = app();
    // Copied out first: the paint reads the palette and writes nothing.
    let pal = a.pal;
    let title = a.title_text();
    let active = a.active;
    if let Some(s) = Surface::begin(hwnd) {
        let (w, h) = s.size();
        s.fill(rect(0, 0, w, h), pal.bg);
        frame::paint(&s, &pal, &title, active);
        crate::bar::paint(&s, &pal);
        crate::pathbar::paint(&s, &pal);
        s.present(hdc);
        s.finish();
    }
    // SAFETY: the paint cycle opened above.
    unsafe {
        EndPaint(hwnd, &ps);
    }
}

/// Invalidate the whole window, without erasing: the paint code owns every pixel.
pub fn invalidate_all() {
    let a = app();
    if a.hwnd.is_null() {
        return;
    }
    // SAFETY: this thread's own window.
    unsafe {
        InvalidateRect(a.hwnd, std::ptr::null(), 0);
    }
}

/// Invalidate the toolbar's strip: the only region a hover fill touches.
pub fn invalidate_bar() {
    let a = app();
    if a.hwnd.is_null() {
        return;
    }
    let mut r = crate::bar::strip();
    if r.right > 1 << 15 {
        let mut rc = RECT::default();
        // SAFETY: a live window and a local rectangle.
        if unsafe { GetClientRect(a.hwnd, &mut rc) } == 0 {
            return;
        }
        r.right = rc.right;
    }
    // SAFETY: this thread's own window and a local rectangle.
    unsafe {
        InvalidateRect(a.hwnd, &r, 0);
    }
}

/// Invalidate the title bar's strip only, which is all a hover changes.
pub fn invalidate_title() {
    let a = app();
    if a.hwnd.is_null() {
        return;
    }
    let r = rect(0, 0, 1 << 16, d(TITLE_HEIGHT));
    // SAFETY: as above, with a local rectangle.
    unsafe {
        InvalidateRect(a.hwnd, &r, 0);
    }
}

/// The client coordinates in a mouse message's `LPARAM`.
pub fn mouse_point(l: LPARAM) -> POINT {
    POINT {
        x: (l & 0xffff) as u16 as i16 as i32,
        y: ((l >> 16) & 0xffff) as u16 as i16 as i32,
    }
}

/// Ask for one `WM_MOUSELEAVE` when the pointer leaves the window, so a hover
/// fill does not stay behind. Cheap enough to ask for on every move: Windows only
/// posts the message once per entry.
fn track_leave() {
    let a = app();
    let mut tme = TRACKMOUSEEVENT {
        cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as DWORD,
        dwFlags: TME_LEAVE,
        hwndTrack: a.hwnd,
        dwHoverTime: 0,
    };
    // SAFETY: the struct is the documented size and names this thread's window.
    unsafe {
        TrackMouseEvent(&mut tme);
    }
}

/// A pointer move inside the client area: the title bar's cells, and, from here
/// on, the painted bar, path row, list and status bar.
pub fn on_mouse_move(l: LPARAM) {
    track_leave();
    let a = app();
    let pt = mouse_point(l);
    let mut rc = RECT::default();
    // SAFETY: a live window and a local rectangle.
    if unsafe { GetClientRect(a.hwnd, &mut rc) } == 0 {
        return;
    }
    let hot = if pt.y < d(TITLE_HEIGHT) {
        frame::button_at(pt.x, rc.right)
    } else {
        None
    };
    if hot != a.title_hot {
        a.title_hot = hot;
        invalidate_title();
    }
    let browse = crate::pathbar::hit_browse(pt.x, pt.y, rc.right);
    if browse != a.browse_hot {
        a.browse_hot = browse;
        invalidate_all();
    }
    let empty = crate::pathbar::empty_hit(pt.x, pt.y).map(|b| {
        crate::pathbar::EMPTY_BUTTONS
            .iter()
            .position(|x| *x == b)
            .unwrap_or(0)
    });
    if empty != a.empty_hot {
        a.empty_hot = empty;
        invalidate_all();
    }
    a.bar.on_move(pt.x, pt.y);
}

/// The pointer left the window or the caption: nothing is hot any more.
pub fn on_mouse_leave() {
    let a = app();
    a.bar.on_leave();
    let mut changed = false;
    if a.title_hot.take().is_some() {
        changed = true;
    }
    if a.title_pressed.take().is_some() {
        changed = true;
    }
    if changed {
        invalidate_title();
    }
}

/// A left button press: a title bar cell is armed, and from step 5 on the list and
/// the bar answer here too.
pub fn on_lbutton_down(l: LPARAM) {
    let a = app();
    let pt = mouse_point(l);
    let mut rc = RECT::default();
    // SAFETY: a live window and a local rectangle.
    if unsafe { GetClientRect(a.hwnd, &mut rc) } == 0 {
        return;
    }
    if pt.y < d(TITLE_HEIGHT) {
        a.title_pressed = frame::button_at(pt.x, rc.right);
        a.title_hot = a.title_pressed;
        invalidate_title();
    }
    if crate::pathbar::hit_browse(pt.x, pt.y, rc.right) {
        a.browse_hot = true;
        return;
    }
    a.empty_pressed = crate::pathbar::empty_hit(pt.x, pt.y).map(|b| {
        crate::pathbar::EMPTY_BUTTONS
            .iter()
            .position(|x| *x == b)
            .unwrap_or(0)
    });
    if a.empty_pressed.is_some() {
        return;
    }
    a.bar.on_down(pt.x, pt.y);
}

/// A left button release: a title bar cell fires if the pointer is still on it.
pub fn on_lbutton_up(l: LPARAM) {
    let a = app();
    let pt = mouse_point(l);
    let mut rc = RECT::default();
    // SAFETY: a live window and a local rectangle.
    if unsafe { GetClientRect(a.hwnd, &mut rc) } == 0 {
        return;
    }
    let _ = rc;
    // The path bar's browse button opens the same picker as File > Open.
    if crate::pathbar::hit_browse(pt.x, pt.y, 1 << 15) || app().browse_hot {
        let hit_browse = {
            let mut rc = RECT::default();
            // SAFETY: a live window and a local rectangle.
            unsafe { GetClientRect(app().hwnd, &mut rc) };
            crate::pathbar::hit_browse(pt.x, pt.y, rc.right)
        };
        app().browse_hot = false;
        if hit_browse {
            crate::dialogs::open_archive_dialog();
            return;
        }
    }
    // The drop zone's buttons.
    let empty = crate::pathbar::empty_hit(pt.x, pt.y);
    let pressed_empty = app().empty_pressed.take();
    if let (Some(which), Some(index)) = (empty, pressed_empty) {
        let same = crate::pathbar::EMPTY_BUTTONS
            .iter()
            .position(|x| *x == which)
            .unwrap_or(usize::MAX)
            == index;
        if same {
            crate::commands::command(which.cmd());
            return;
        }
    }
    app().empty_hot = None;
    a.bar.on_up(pt.x, pt.y);
    let pressed = a.title_pressed.take();
    if let Some(which) = pressed {
        let still = pt.y < d(TITLE_HEIGHT) && frame::button_at(pt.x, rc.right) == Some(which);
        invalidate_title();
        if still {
            let cmd = match which {
                frame::TitleButton::Minimise => SC_MINIMIZE,
                frame::TitleButton::Maximise => {
                    // SAFETY: a pure query on a live window.
                    if unsafe { IsZoomed(a.hwnd) } != 0 {
                        SC_RESTORE
                    } else {
                        SC_MAXIMIZE
                    }
                }
                frame::TitleButton::Close => SC_CLOSE,
            };
            // SAFETY: asking this window to minimise, maximise or close through
            // the same system commands a caption would send.
            unsafe { PostMessageW(a.hwnd, WM_SYSCOMMAND, cmd, 0) };
        }
    }
}
