// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! Our own window frame: no caption, no system border, and a title bar this
//! program paints.
//!
//! The window is a `WS_POPUP | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX |
//! WS_SYSMENU` and it answers `WM_NCCALCSIZE` with 0, so the client area covers
//! the whole frame: every pixel a person sees belongs to the paint code, and the
//! only thing Windows still adds is the drop shadow and, on Windows 11, the eight
//! pixel rounded corners (`DWMWA_WINDOW_CORNER_PREFERENCE = 33`). The contents stay
//! square, because the rounding never reaches past the frame's corner.
//!
//! Dragging comes from `WM_NCHITTEST` returning `HTCAPTION` for the bar, and so
//! does double-click-to-maximise. The three buttons return `HTCLIENT` so they get
//! their own clicks, with `HTMAXBUTTON` for the maximise cell on top of that,
//! which is what makes Windows 11 offer its snap layouts over it.

use crate::app::{app, d};
use crate::ffi::*;
use crate::icons;
use crate::look::{Palette, FRAME_RADIUS, TITLE_HEIGHT};
use crate::surface::Surface;

/// The grab border of a resize handle, in pixels at 96 dpi.
pub const RESIZE_BORDER: i32 = 6;
/// One title bar cell, in pixels at 96 dpi.
pub const CELL_WIDTH: i32 = 46;
/// The close cell under the pointer: Windows' own red, and the darker one for
/// when it is held down.
pub const CLOSE_HOVER: (u8, u8, u8) = (0xc4, 0x2b, 0x1c);
pub const CLOSE_PRESSED: (u8, u8, u8) = (0xb0, 0x24, 0x17);

/// The three cells at the right of the title bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TitleButton {
    Minimise,
    Maximise,
    Close,
}

/// Tell the DWM this window draws its own frame and wants rounded corners. A
/// Windows 10 build has no such attribute and refuses it, which is not an error:
/// the frame is square there and nothing else differs.
pub fn set_rounded_frame(hwnd: HWND) {
    let corner: DWORD = DWMWCP_ROUND;
    // SAFETY: a DWORD out-parameter for a documented window attribute on a live
    // window; the call fails harmlessly on a build that has no such attribute.
    unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            &corner as *const DWORD as *const std::ffi::c_void,
            std::mem::size_of::<DWORD>() as DWORD,
        );
    }
    let _ = FRAME_RADIUS;
}

/// Keep a maximised window inside the work area: with no non-client frame
/// Windows would otherwise let a maximised window hang off the screen by the
/// thickness of the caption it thinks is there.
///
/// # Safety
/// `l` must be the `MINMAXINFO` pointer `WM_GETMINMAXINFO` hands the procedure.
pub unsafe fn get_min_max(hwnd: HWND, l: LPARAM) -> LRESULT {
    if l == 0 {
        return 0;
    }
    let info = l as *mut MINMAXINFO;
    // SAFETY: the pointer is the one the message contract guarantees.
    unsafe {
        let monitor = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        if !monitor.is_null() {
            let mut mi = MONITORINFO {
                cbSize: std::mem::size_of::<MONITORINFO>() as DWORD,
                ..Default::default()
            };
            if GetMonitorInfoW(monitor, &mut mi) != 0 {
                let work = mi.rcWork;
                let full = mi.rcMonitor;
                (*info).ptMaxPosition.x = work.left - full.left;
                (*info).ptMaxPosition.y = work.top - full.top;
                (*info).ptMaxSize.x = work.right - work.left;
                (*info).ptMaxSize.y = work.bottom - work.top;
                (*info).ptMaxTrackSize.x = work.right - work.left;
                (*info).ptMaxTrackSize.y = work.bottom - work.top;
            }
        }
        // Small enough to still be a window, large enough to hold the chrome.
        (*info).ptMinTrackSize.x = d(640);
        (*info).ptMinTrackSize.y = d(420);
    }
    0
}

/// Where the pointer is, in client coordinates.
fn client_point(hwnd: HWND, l: LPARAM) -> POINT {
    let mut pt = POINT {
        x: (l & 0xffff) as u16 as i16 as i32,
        y: ((l >> 16) & 0xffff) as u16 as i16 as i32,
    };
    // SAFETY: a live window and a local point, converted in place.
    unsafe {
        ScreenToClient(hwnd, &mut pt);
    }
    pt
}

/// The three cells at the top right, right to left: close, maximise, minimise.
pub fn button_rect(which: TitleButton, width: i32) -> RECT {
    let h = d(TITLE_HEIGHT);
    let cw = d(CELL_WIDTH);
    let right = width;
    match which {
        TitleButton::Close => rect(right - cw, 0, right, h),
        TitleButton::Maximise => rect(right - cw * 2, 0, right - cw, h),
        TitleButton::Minimise => rect(right - cw * 3, 0, right - cw * 2, h),
    }
}

/// The cell under a point on the title bar, if any.
pub fn button_at(x: i32, width: i32) -> Option<TitleButton> {
    for which in [
        TitleButton::Minimise,
        TitleButton::Maximise,
        TitleButton::Close,
    ] {
        let cell = button_rect(which, width);
        if x >= cell.left && x < cell.right {
            return Some(which);
        }
    }
    None
}

/// What `WM_NCHITTEST` answers for a point in the window's frame.
pub fn hit_test(hwnd: HWND, l: LPARAM) -> LRESULT {
    let pt = client_point(hwnd, l);
    let mut rc = RECT::default();
    // SAFETY: a live window and a local rectangle.
    if unsafe { GetClientRect(hwnd, &mut rc) } == 0 {
        return HTNOWHERE;
    }
    let (w, h) = (rc.right, rc.bottom);
    if w <= 0 || h <= 0 {
        return HTNOWHERE;
    }
    let border = d(RESIZE_BORDER);
    // SAFETY: a pure query on a live window.
    let maximised = unsafe { IsZoomed(hwnd) } != 0;

    if !maximised && border > 0 {
        let left = pt.x < border;
        let right = pt.x >= w - border;
        let top = pt.y < border;
        let bottom = pt.y >= h - border;
        match (left, right, top, bottom) {
            (true, _, true, _) => return HTTOPLEFT,
            (_, true, true, _) => return HTTOPRIGHT,
            (true, _, _, true) => return HTBOTTOMLEFT,
            (_, true, _, true) => return HTBOTTOMRIGHT,
            (true, _, _, _) => return HTLEFT,
            (_, true, _, _) => return HTRIGHT,
            (_, _, true, _) => return HTTOP,
            (_, _, _, true) => return HTBOTTOM,
            _ => {}
        }
    }

    if pt.y < d(TITLE_HEIGHT) {
        // The cells get their clicks; the maximise one also names itself so that
        // Windows 11 hangs its snap layouts over it. Everything else is the
        // caption, which is what drags and double-clicks to maximise the window.
        return match button_at(pt.x, w) {
            Some(TitleButton::Maximise) => HTMAXBUTTON,
            Some(_) => HTCLIENT,
            None => HTCAPTION,
        };
    }
    HTCLIENT
}

/// Paint the title bar: the palette's background, the app icon, the archive's
/// name, and the three cells.
pub fn paint(s: &Surface, pal: &Palette, title: &str, active: bool) {
    let (w, _) = s.size();
    let th = d(TITLE_HEIGHT);
    let a = app();

    s.fill(rect(0, 0, w, th), pal.bg);
    s.hairline(0, th - 1, w, pal.border);

    // The app icon on the left, in the accent.
    let icon_px = icons::size_for(d(16) as u32) as i32;
    let icon_x = d(12);
    s.icon("logo", icon_px, icon_x, (th - icon_px) / 2, pal.accent);

    // The archive's name, or the program's, in the palette's text colour; greyed
    // while the window is not the active one, which is what every title bar does.
    let text_left = icon_x + icon_px + d(10);
    let text_right = w - d(CELL_WIDTH) * 3 - d(8);
    let colour = if active { pal.text } else { pal.dim };
    s.text(
        rect(text_left, 0, text_right, th),
        title,
        colour,
        DT_LEFT | DT_END_ELLIPSIS | DT_VCENTER,
    );

    // The cells.
    let hovering = a.title_hot;
    let pressed = a.title_pressed;
    for which in [
        TitleButton::Minimise,
        TitleButton::Maximise,
        TitleButton::Close,
    ] {
        let cell = button_rect(which, w);
        let hot = hovering == Some(which);
        let down = pressed == Some(which) && hot;
        let (fill, ink) = match which {
            TitleButton::Close => {
                let c = if down {
                    CLOSE_PRESSED
                } else if hot {
                    CLOSE_HOVER
                } else {
                    (0, 0, 0)
                };
                let ink = if hot {
                    crate::look::Rgb::new(0xff, 0xff, 0xff)
                } else if active {
                    pal.text
                } else {
                    pal.dim
                };
                (Some(crate::look::Rgb::new(c.0, c.1, c.2)), ink)
            }
            _ => {
                let ink = if active { pal.text } else { pal.dim };
                let fill = if down {
                    Some(pal.active)
                } else if hot {
                    Some(pal.hover)
                } else {
                    None
                };
                (fill, ink)
            }
        };
        let filled = match which {
            TitleButton::Close => hot || down,
            _ => fill.is_some(),
        };
        if filled {
            if let Some(c) = fill {
                s.fill(cell, c);
            }
        }
        let glyph = match which {
            TitleButton::Minimise => "min",
            TitleButton::Close => "close",
            // The maximised state shows the restore glyph, which is what the
            // button would do if it were pressed.
            TitleButton::Maximise => {
                // SAFETY: a pure query on a live window.
                if unsafe { IsZoomed(app().hwnd) } != 0 {
                    "restore"
                } else {
                    "max"
                }
            }
        };
        let px = icons::size_for(d(10) as u32) as i32;
        let cx = (cell.left + cell.right) / 2 - px / 2;
        let cy = (cell.top + cell.bottom) / 2 - px / 2;
        s.icon(glyph, px, cx, cy, ink);
    }
}

/// Whether a client point is on the title bar's caption (the draggable part).
pub fn on_caption(x: i32, y: i32, width: i32) -> bool {
    y < d(TITLE_HEIGHT) && button_at(x, width).is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_three_cells_tile_the_right_of_the_bar() {
        let w = 1000;
        let close = button_rect(TitleButton::Close, w);
        let max = button_rect(TitleButton::Maximise, w);
        let min = button_rect(TitleButton::Minimise, w);
        assert_eq!(close.right, w);
        assert_eq!(close.left, max.right);
        assert_eq!(max.left, min.right);
        assert_eq!(min.left, w - d(CELL_WIDTH) * 3);
        // And they are inside the title bar's height.
        for r in [close, max, min] {
            assert!(r.bottom <= d(TITLE_HEIGHT));
            assert!(r.top >= 0);
        }
    }

    #[test]
    fn a_title_point_names_its_cell_or_nothing() {
        let w = 1000;
        let close = button_rect(TitleButton::Close, w);
        assert_eq!(button_at(close.left + 3, w), Some(TitleButton::Close));
        let max = button_rect(TitleButton::Maximise, w);
        assert_eq!(button_at(max.left + 3, w), Some(TitleButton::Maximise));
        // The left of the bar is caption, not a cell.
        assert_eq!(button_at(20, w), None);
    }
}
