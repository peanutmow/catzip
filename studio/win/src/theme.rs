// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! Light and dark, done the way WinRAR does it: the window and its controls are
//! still the system's controls, but the colours a window is allowed to choose -
//! its own background, its text, its list - follow a palette, and the platform is
//! asked for the dark variants of the parts it draws (title bars, scroll bars, the
//! list's header, menus).
//!
//! Nothing here imitates a control. A theme picks colours and asks `uxtheme` for
//! the dark theme class for each window; where Windows refuses to go dark (a
//! message box, a system dialog) the program does not pretend otherwise.

use crate::ffi::*;

/// Which palette the window uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Theme {
    /// Follow the system setting, which is what a program should do by default.
    #[default]
    System,
    Light,
    Dark,
}

impl Theme {
    pub fn label(self) -> &'static str {
        match self {
            Theme::System => "&System",
            Theme::Light => "&Light",
            Theme::Dark => "&Dark",
        }
    }

    pub fn id(self) -> usize {
        match self {
            Theme::System => crate::ui::CMD_THEME_SYSTEM,
            Theme::Light => crate::ui::CMD_THEME_LIGHT,
            Theme::Dark => crate::ui::CMD_THEME_DARK,
        }
    }

    pub fn from_id(id: usize) -> Option<Theme> {
        use crate::ui::{CMD_THEME_DARK, CMD_THEME_LIGHT, CMD_THEME_SYSTEM};
        match id {
            CMD_THEME_SYSTEM => Some(Theme::System),
            CMD_THEME_LIGHT => Some(Theme::Light),
            CMD_THEME_DARK => Some(Theme::Dark),
            _ => None,
        }
    }

    pub fn from_setting(s: &str) -> Theme {
        match s.trim().to_ascii_lowercase().as_str() {
            "light" => Theme::Light,
            "dark" => Theme::Dark,
            _ => Theme::System,
        }
    }

    pub fn setting(self) -> &'static str {
        match self {
            Theme::System => "system",
            Theme::Light => "light",
            Theme::Dark => "dark",
        }
    }
}

/// The colours the program paints with. Light is the system's own palette, so a
/// High Contrast scheme is honoured without this table having an opinion; dark is
/// a fixed set of greys with one blue, which is what WinRAR's dark mode is.
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub dark: bool,
    /// A dialog's face.
    pub face: DWORD,
    /// The list's background, and the well a text field sits in.
    pub window: DWORD,
    pub text: DWORD,
    /// Text that is there but not the point, such as a column's totals.
    pub dim: DWORD,
    pub selection: DWORD,
    pub selection_text: DWORD,
    /// 1px edges drawn by the program, not by Windows.
    pub edge: DWORD,
    /// The rule under the toolbar.
    pub divider: DWORD,
}

impl Palette {
    /// The palette the window paints with, in the `COLORREF` form the four
    /// remaining system controls want for their background and text. There is one
    /// palette in this program - `look::Palette` - and this is a view of it, not a
    /// second opinion.
    pub fn of_window() -> Palette {
        let p = crate::app::app().pal;
        Palette {
            dark: p.dark,
            face: p.bg.to_colorref(),
            window: p.surface.to_colorref(),
            text: p.text.to_colorref(),
            dim: p.dim.to_colorref(),
            selection: p.selection.to_colorref(),
            selection_text: p.selection_text.to_colorref(),
            edge: p.border.to_colorref(),
            divider: p.border.to_colorref(),
        }
    }
}

pub const fn rgb(r: u8, g: u8, b: u8) -> DWORD {
    // COLORREF is 0x00BBGGRR.
    (r as DWORD) | ((g as DWORD) << 8) | ((b as DWORD) << 16)
}

/// The palette in force on this thread.
static mut PALETTE: Palette = Palette {
    dark: false,
    face: 0,
    window: 0,
    text: 0,
    dim: 0,
    selection: 0,
    selection_text: 0,
    edge: 0,
    divider: 0,
};

#[allow(static_mut_refs)]
pub fn palette() -> Palette {
    Palette::of_window()
}

/// The accent colour the person set in Windows: `HKCU\Software\Microsoft/// \Windows\DWM\AccentColor`, a DWORD in RRGGBB order. A build with no value
/// stored, or a value that could not carry text, falls back through
/// [`crate::look::accent_from`] to the blue this program ships with.
pub fn accent() -> crate::look::Rgb {
    let sub = wide(r"Software\Microsoft\Windows\DWM");
    let name = wide("AccentColor");
    let mut value: DWORD = 0;
    let mut bytes: DWORD = std::mem::size_of::<DWORD>() as DWORD;
    // SAFETY: a DWORD out-parameter and NUL-terminated names; a read of this
    // user's own settings.
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            sub.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            &mut value as *mut DWORD as *mut std::ffi::c_void,
            &mut bytes,
        )
    };
    crate::look::accent_from(if rc == 0 { Some(value) } else { None })
}

/// Whether the system is set to dark apps.
pub fn system_is_dark() -> bool {
    let sub = wide("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize");
    let name = wide("AppsUseLightTheme");
    let mut value: DWORD = 1;
    let mut bytes: DWORD = std::mem::size_of::<DWORD>() as DWORD;
    // SAFETY: a DWORD out-parameter and NUL-terminated names; a read.
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            sub.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            &mut value as *mut DWORD as *mut std::ffi::c_void,
            &mut bytes,
        )
    };
    rc == 0 && value == 0
}

// ---------------------------------------------------------------- uxtheme

/// `uxtheme`'s undocumented dark-mode entry points, which are the only way a
/// plain Win32 window gets dark menus, dark scroll bars and dark toolbars.
/// Resolved by ordinal because they are not exported by name.
type SetPreferredAppMode = unsafe extern "system" fn(i32) -> i32;
type AllowDarkModeForWindow = unsafe extern "system" fn(HWND, BOOL) -> BOOL;
type FlushMenuThemes = unsafe extern "system" fn();

const PAM_DEFAULT: i32 = 0;
const PAM_FORCE_DARK: i32 = 2;
const PAM_FORCE_LIGHT: i32 = 3;
const ORD_ALLOW_DARK_MODE_FOR_WINDOW: usize = 133;
const ORD_SET_PREFERRED_APP_MODE: usize = 135;
const ORD_FLUSH_MENU_THEMES: usize = 136;

struct DarkApi {
    module: HMODULE,
}

impl DarkApi {
    fn load() -> Option<DarkApi> {
        let name = wide("uxtheme.dll");
        // SAFETY: loading a system library by name.
        let module = unsafe { LoadLibraryExW(name.as_ptr(), std::ptr::null_mut(), 0) };
        if module.is_null() {
            None
        } else {
            Some(DarkApi { module })
        }
    }

    unsafe fn proc(&self, ordinal: usize) -> Option<*mut std::ffi::c_void> {
        // SAFETY: an ordinal lookup in a module that is loaded.
        let p = unsafe { GetProcAddress(self.module, ordinal as usize as PCSTR) };
        if p.is_null() {
            None
        } else {
            Some(p as *mut std::ffi::c_void)
        }
    }

    fn set_preferred(&self, mode: i32) {
        // SAFETY: the signature is the one every dark-mode Win32 app uses.
        if let Some(p) = unsafe { self.proc(ORD_SET_PREFERRED_APP_MODE) } {
            let f: SetPreferredAppMode = unsafe { std::mem::transmute(p) };
            unsafe { f(mode) };
        }
    }

    fn allow_window(&self, hwnd: HWND, allow: bool) {
        // SAFETY: as above.
        if let Some(p) = unsafe { self.proc(ORD_ALLOW_DARK_MODE_FOR_WINDOW) } {
            let f: AllowDarkModeForWindow = unsafe { std::mem::transmute(p) };
            unsafe { f(hwnd, allow as BOOL) };
        }
    }

    fn flush_menus(&self) {
        // SAFETY: as above; no arguments.
        if let Some(p) = unsafe { self.proc(ORD_FLUSH_MENU_THEMES) } {
            let f: FlushMenuThemes = unsafe { std::mem::transmute(p) };
            unsafe { f() };
        }
    }
}

/// Make the rest of this process dark (or light), which is a process-wide switch.
pub fn set_process_dark(dark: bool) {
    let Some(api) = DarkApi::load() else { return };
    api.set_preferred(if dark {
        PAM_FORCE_DARK
    } else {
        PAM_FORCE_LIGHT
    });
    api.flush_menus();
    // The menus are rebuilt from the theme on the next open, which is why the
    // caller re-sets the window text afterwards.
    api.set_preferred(if dark { PAM_FORCE_DARK } else { PAM_DEFAULT });
}

/// Ask for one window's dark variant, and, when it is a list or a toolbar, for the
/// theme class that makes its parts follow.
pub fn theme_window(hwnd: HWND, dark: bool, class: Option<&str>) {
    if hwnd.is_null() {
        return;
    }
    if let Some(api) = DarkApi::load() {
        api.allow_window(hwnd, dark);
    }
    let name = match (dark, class) {
        (true, Some(c)) => c,
        (true, None) => "DarkMode_Explorer",
        (false, _) => "",
    };
    let w = wide(name);
    let empty = wide("");
    // SAFETY: a live window and NUL-terminated strings.
    unsafe { SetWindowTheme(hwnd, w.as_ptr(), empty.as_ptr()) };
}

/// The title bar: DWMWA_USE_IMMERSIVE_DARK_MODE (20) on Windows 10 1809+, and the
/// pre-20 constant (19) on the builds that used it.
pub fn title_bar(hwnd: HWND, dark: bool) {
    let value: BOOL = dark as BOOL;
    let bytes = std::mem::size_of::<BOOL>() as DWORD;
    // SAFETY: a BOOL by pointer, and a DWM call on a live window.
    unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            &value as *const BOOL as *const std::ffi::c_void,
            bytes,
        );
        DwmSetWindowAttribute(
            hwnd,
            19,
            &value as *const BOOL as *const std::ffi::c_void,
            bytes,
        );
    }
}

/// A solid brush from a colour, made once and kept for the life of the process:
/// the message loop asks for the same two or three brushes on every paint, and a
/// brush per paint would leak one per message.
pub fn brush(colour: DWORD) -> HBRUSH {
    BRUSHES.with(|c| {
        let mut cache = c.borrow_mut();
        if let Some((_, b)) = cache.iter().find(|(c, _)| *c == colour) {
            return *b;
        }
        // SAFETY: a brush this process owns and never deletes, like a system brush.
        let b = unsafe { CreateSolidBrush(colour) };
        cache.push((colour, b));
        b
    })
}

thread_local! {
    static BRUSHES: std::cell::RefCell<Vec<(DWORD, HBRUSH)>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Set a window's palette: its own background and text, and each child's theme
/// class. Called at start and whenever the person picks another theme.
pub fn apply(hwnd: HWND, dark: bool) {
    // SAFETY: this thread's windows; the palette is this thread's too.
    unsafe {
        PALETTE = Palette::of_window();
    }
    palette();
    set_process_dark(dark);
    title_bar(hwnd, dark);
    theme_window(hwnd, dark, None);

    // The list is one of the few controls whose colours a program is allowed to
    // set outright, so the rows follow the palette instead of the system's.
    // SAFETY: messages to our own controls.
    unsafe {
        InvalidateRect(hwnd, std::ptr::null(), 1);
    }
}

/// Whether the palette in force is the dark one.
pub fn is_dark() -> bool {
    palette().dark
}

/// Ask `uxtheme` for the dark part of a control's own class. Windows' dark themes
/// are per class: an edit field and a combo box answer to `DarkMode_CFD`, a push
/// button and a scroll bar to `DarkMode_Explorer`. Called as each control is
/// created, because a themed part draws itself with the theme it was given and
/// not with the colours the parent reports.
pub fn theme_child(hwnd: HWND, class: &str) {
    if hwnd.is_null() || !is_dark() {
        return;
    }
    let name = match class {
        "EDIT" | "COMBOBOX" => "DarkMode_CFD",
        "BUTTON" | "SCROLLBAR" => "DarkMode_Explorer",
        _ => return,
    };
    if let Some(api) = DarkApi::load() {
        api.allow_window(hwnd, true);
    }
    let w = wide(name);
    let empty = wide("");
    // SAFETY: a live window and NUL-terminated strings.
    unsafe { SetWindowTheme(hwnd, w.as_ptr(), empty.as_ptr()) };
}

/// `WM_CTLCOLORSTATIC` / `WM_CTLCOLORBTN`: a label or a checkbox on the window's
/// face, in the palette's text colour. Both the brush and the device context's
/// text background have to be set, or Windows leaves a patch of the default white
/// behind every caption.
pub fn face_ctl(hdc: HDC) -> LRESULT {
    let p = palette();
    // SAFETY: the device context Windows handed the window for this draw.
    unsafe {
        SetTextColor(hdc, p.text);
        SetBkColor(hdc, p.face);
    }
    brush(p.face) as LRESULT
}

/// `WM_CTLCOLOREDIT` / `WM_CTLCOLORLISTBOX`: a text field, which is a well in the
/// face, in the palette's window colour.
pub fn field_ctl(hdc: HDC) -> LRESULT {
    let p = palette();
    // SAFETY: as above.
    unsafe {
        SetTextColor(hdc, p.text);
        SetBkColor(hdc, p.window);
    }
    brush(p.window) as LRESULT
}

/// `WM_ERASEBKGND`: the window's own face.
pub fn erase_face(hwnd: HWND, hdc: HDC) -> LRESULT {
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: a live window, a RECT by pointer, the device context given with the
    // message.
    unsafe {
        if GetClientRect(hwnd, &mut rc) != 0 {
            FillRect(hdc, &rc, brush(palette().face));
        }
    }
    1
}

/// Paint one button, the way WinRAR paints its own: the face, a 1px edge that is
/// lighter on the top and left and darker on the bottom and right, the caption in
/// the palette's text colour, and a dotted focus rectangle when it has the focus.
/// Drawn with the window's own font, so it follows the system font and the DPI.
///
/// Returns true when it painted, which is what `WM_DRAWITEM` answers with.
pub fn draw_button(dis: &DRAWITEMSTRUCT) -> bool {
    let look = crate::app::app().pal;
    let rc = dis.rcItem;
    if rc.right <= rc.left || rc.bottom <= rc.top {
        return false;
    }
    let pressed = dis.itemState & ODS_SELECTED != 0;
    let default = dis.itemState & ODS_DEFAULT != 0 || dis.itemState & ODS_FOCUS != 0;
    let radius = crate::app::d(crate::look::BUTTON_RADIUS);

    // The fill: the accent for the dialog's own action, a hover/pressed shade for
    // the rest, and nothing at all while a flat button sits idle.
    let (fill, ink, edge) = if default || pressed {
        let accent = if pressed {
            look.accent.mix(look.text, 60)
        } else {
            look.accent
        };
        (Some(accent), look.on_accent, accent)
    } else {
        (Some(look.raised), look.text, look.border)
    };

    // SAFETY: the device context Windows handed this button for this draw, and
    // a brush and font this program owns.
    unsafe {
        if let Some(c) = fill {
            let brush = CreateSolidBrush(c.to_colorref());
            // A rounded fill, row by row, in the button's own device context.
            for span in crate::surface::rounded_spans(rc, radius) {
                FillRect(dis.hDC, &span, brush);
            }
            DeleteObject(brush as HGDIOBJ);
        }
        // The edge, one pixel, so a flat button still reads as a button.
        let brush = CreateSolidBrush(edge.to_colorref());
        for line in [
            RECT {
                left: rc.left,
                top: rc.top,
                right: rc.right,
                bottom: rc.top + 1,
            },
            RECT {
                left: rc.left,
                top: rc.bottom - 1,
                right: rc.right,
                bottom: rc.bottom,
            },
            RECT {
                left: rc.left,
                top: rc.top,
                right: rc.left + 1,
                bottom: rc.bottom,
            },
            RECT {
                left: rc.right - 1,
                top: rc.top,
                right: rc.right,
                bottom: rc.bottom,
            },
        ] {
            FillRect(dis.hDC, &line, brush);
        }
        DeleteObject(brush as HGDIOBJ);

        // The caption.
        let text = button_text(dis.hwndItem);
        let mut wide_text: Vec<u16> = text.encode_utf16().collect();
        let mut inner = rc;
        inner.left += crate::app::d(6);
        inner.right -= crate::app::d(6);
        if pressed {
            inner.top += 1;
        }
        SetBkMode(dis.hDC, TRANSPARENT_BK);
        SetTextColor(dis.hDC, ink.to_colorref());
        DrawTextW(
            dis.hDC,
            wide_text.as_mut_ptr(),
            wide_text.len() as i32,
            &mut inner,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        if dis.itemState & ODS_FOCUS != 0 && !pressed {
            let mut focus = rc;
            focus.left += 3;
            focus.top += 3;
            focus.right -= 3;
            focus.bottom -= 3;
            DrawFocusRect(dis.hDC, &focus);
        }
    }
    true
}

/// A button's caption, with the access-key marker removed: Windows draws the
/// underline itself in a real button, and an owner-drawn one would show the
/// ampersand.
fn button_text(hwnd: HWND) -> String {
    let n = unsafe { GetWindowTextLengthW(hwnd) };
    if n <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; n as usize + 1];
    // SAFETY: a buffer the length the call just reported.
    let got = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    let s = String::from_utf16_lossy(&buf[..got.max(0) as usize]);
    s.replace('&', "")
}

/// A colour moved up or down by `by` (positive is lighter), clamped.
pub fn shade(colour: DWORD, by: i32) -> DWORD {
    let f = |c: u32| -> u32 { ((c as i32 + by).clamp(0, 255)) as u32 };
    let r = colour & 0xff;
    let g = (colour >> 8) & 0xff;
    let b = (colour >> 16) & 0xff;
    f(r) | (f(g) << 8) | (f(b) << 16)
}
