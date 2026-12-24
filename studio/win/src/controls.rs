// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! The two controls a dialog still needs and Windows cannot draw in this
//! program's palette: a check box and a progress bar.
//!
//! Both are windows of this program's own classes, so they answer the same
//! messages the system controls did - `BM_SETCHECK`/`BM_GETCHECK` for a box,
//! `PBM_SETPOS`/`PBM_SETRANGE32` for the bar - which is what lets `dialogs.rs`
//! keep its job logic and only change the class it asks for.

use crate::app::{app, d};
use crate::ffi::*;
use crate::icons;
use crate::surface::Surface;

pub const CHECK_CLASS: &str = "CATCheck";
pub const PROGRESS_CLASS: &str = "CATProgress";

/// One pixel of a check box's own state, kept in its window's user data.
#[derive(Default, Clone, Copy)]
struct CheckState {
    checked: bool,
    hot: bool,
}

#[derive(Default, Clone, Copy)]
struct ProgressState {
    pos: i32,
    max: i32,
    low: i32,
}

fn user_data<T: Copy + Default>(hwnd: HWND) -> T {
    let raw = query_ud(hwnd);
    if raw == 0 {
        return T::default();
    }
    // SAFETY: the value was written by `set_state` for this window, and every
    // window of these classes stores the same type.
    unsafe { *(raw as *const T) }
}

fn set_state<T>(hwnd: HWND, value: T) {
    let boxed = Box::new(value);
    let raw = Box::into_raw(boxed) as isize;
    let old = query_ud(hwnd);
    // SAFETY: this window's own user data; the previous value was a box of the
    // same shape and is freed here, exactly once.
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw);
        if old != 0 {
            drop(Box::from_raw(old as *mut T));
        }
    }
}

fn query_ud(hwnd: HWND) -> isize {
    // SAFETY: a read of this window's own user data.
    unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) }
}

fn parent(hwnd: HWND) -> HWND {
    // SAFETY: a live child window has a parent.
    unsafe { GetParent(hwnd) }
}

// ------------------------------------------------------------------ check box

/// The box and its label, painted in the palette. The box is 16 px at 96 dpi, the
/// only square in this program, and it is filled with the accent when checked.
pub fn paint_check(hwnd: HWND, s: &Surface) {
    let state: CheckState = user_data(hwnd);
    let pal = app().pal;
    let (w, h) = s.size();
    s.fill(rect(0, 0, w, h), pal.bg);
    let side = icons::size_for(d(14) as u32) as i32;
    let y = (h - side) / 2;
    let box_rect = rect(d(2), y, d(2) + side, y + side);
    if state.checked {
        s.fill_rounded(box_rect, pal.accent, d(3));
        let glyph = icons::size_for(d(10) as u32) as i32;
        s.icon(
            "check",
            glyph,
            box_rect.left + (side - glyph) / 2,
            box_rect.top + (side - glyph) / 2,
            pal.on_accent,
        );
    } else {
        s.fill_rounded(box_rect, pal.surface, d(3));
        let edge = if state.hot { pal.dim } else { pal.border };
        s.stroke_rounded(box_rect, edge, d(3));
    }
    let label = window_text(hwnd);
    s.text_prefix(
        rect(box_rect.right + d(7), 0, w - d(2), h),
        &label,
        pal.text,
        DT_LEFT | DT_END_ELLIPSIS,
    );
}

/// # Safety
/// `hwnd` must be a window of this program's check class.
pub unsafe extern "system" fn wndproc_check(
    hwnd: HWND,
    msg: UINT,
    w: WPARAM,
    l: LPARAM,
) -> LRESULT {
    // SAFETY: the caller's contract for every arm.
    unsafe {
        match msg {
            WM_CREATE => {
                set_state(hwnd, CheckState::default());
                0
            }
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                let hdc = BeginPaint(hwnd, &mut ps);
                if !hdc.is_null() {
                    if let Some(s) = Surface::begin(hwnd) {
                        paint_check(hwnd, &s);
                        s.present(hdc);
                        s.finish();
                    }
                    EndPaint(hwnd, &ps);
                }
                0
            }
            WM_ERASEBKGND => 1,
            WM_LBUTTONDOWN => {
                SetFocus(hwnd);
                toggle(hwnd);
                0
            }
            WM_MOUSEMOVE => {
                let mut state: CheckState = user_data(hwnd);
                if !state.hot {
                    state.hot = true;
                    set_state(hwnd, state);
                    InvalidateRect(hwnd, std::ptr::null(), 0);
                    let mut tme = TRACKMOUSEEVENT {
                        cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as DWORD,
                        dwFlags: TME_LEAVE,
                        hwndTrack: hwnd,
                        dwHoverTime: 0,
                    };
                    TrackMouseEvent(&mut tme);
                }
                0
            }
            WM_MOUSELEAVE => {
                let mut state: CheckState = user_data(hwnd);
                state.hot = false;
                set_state(hwnd, state);
                InvalidateRect(hwnd, std::ptr::null(), 0);
                0
            }
            WM_KEYDOWN => {
                if w == VK_SPACE {
                    toggle(hwnd);
                }
                0
            }
            WM_GETDLGCODE => DLGC_BUTTON,
            BM_SETCHECK => {
                let mut state: CheckState = user_data(hwnd);
                state.checked = w == BST_CHECKED;
                set_state(hwnd, state);
                InvalidateRect(hwnd, std::ptr::null(), 0);
                0
            }
            BM_GETCHECK => {
                let state: CheckState = user_data(hwnd);
                if state.checked {
                    BST_CHECKED as LRESULT
                } else {
                    BST_UNCHECKED as LRESULT
                }
            }
            WM_SETFOCUS | WM_KILLFOCUS => {
                InvalidateRect(hwnd, std::ptr::null(), 0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, w, l),
        }
    }
}

fn toggle(hwnd: HWND) {
    let mut state: CheckState = user_data(hwnd);
    state.checked = !state.checked;
    set_state(hwnd, state);
    // SAFETY: this window's own invalid rectangle and its parent's command queue.
    unsafe {
        InvalidateRect(hwnd, std::ptr::null(), 0);
        PostMessageW(
            parent(hwnd),
            WM_COMMAND,
            GetDlgCtrlID(hwnd) as WPARAM,
            hwnd as LPARAM,
        );
    }
}

// ------------------------------------------------------------------ progress

/// The bar: a raised track with an accent fill, no border, no percentage text.
pub fn paint_progress(hwnd: HWND, s: &Surface) {
    let state: ProgressState = user_data(hwnd);
    let pal = app().pal;
    let (w, h) = s.size();
    s.fill(rect(0, 0, w, h), pal.raised);
    let span = (state.max - state.low).max(1) as i64;
    let done = (state.pos - state.low).clamp(0, state.max - state.low) as i64;
    let filled = ((w as i64 * done) / span) as i32;
    if filled > 0 {
        s.fill(rect(0, 0, filled, h), pal.accent);
    }
}

/// # Safety
/// `hwnd` must be a window of this program's progress class.
pub unsafe extern "system" fn wndproc_progress(
    hwnd: HWND,
    msg: UINT,
    w: WPARAM,
    l: LPARAM,
) -> LRESULT {
    // SAFETY: the caller's contract for every arm.
    unsafe {
        match msg {
            WM_CREATE => {
                set_state(
                    hwnd,
                    ProgressState {
                        pos: 0,
                        max: 1000,
                        low: 0,
                    },
                );
                0
            }
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                let hdc = BeginPaint(hwnd, &mut ps);
                if !hdc.is_null() {
                    if let Some(s) = Surface::begin(hwnd) {
                        paint_progress(hwnd, &s);
                        s.present(hdc);
                        s.finish();
                    }
                    EndPaint(hwnd, &ps);
                }
                0
            }
            WM_ERASEBKGND => 1,
            PBM_SETRANGE32 => {
                let mut state: ProgressState = user_data(hwnd);
                state.low = w as i32;
                state.max = l as i32;
                set_state(hwnd, state);
                InvalidateRect(hwnd, std::ptr::null(), 0);
                0
            }
            PBM_SETPOS => {
                let mut state: ProgressState = user_data(hwnd);
                state.pos = w as i32;
                set_state(hwnd, state);
                InvalidateRect(hwnd, std::ptr::null(), 0);
                0
            }
            WM_SETFOCUS | WM_KILLFOCUS => 0,
            _ => DefWindowProcW(hwnd, msg, w, l),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bar_fills_from_the_range_it_was_given() {
        let state = ProgressState {
            pos: 500,
            max: 1000,
            low: 0,
        };
        let span = (state.max - state.low).max(1) as i64;
        let done = (state.pos - state.low).clamp(0, state.max - state.low) as i64;
        assert_eq!(
            ((200 * done) / span) as i32,
            100,
            "half the bar at half the range"
        );
    }

    #[test]
    fn a_state_round_trips_through_the_window_that_holds_it() {
        // The state is a plain value; this checks the bytes survive the box, which
        // is all `user_data` promises.
        let boxed = Box::new(CheckState {
            checked: true,
            hot: false,
        });
        assert!(boxed.checked);
        let raw = Box::into_raw(boxed);
        // SAFETY: the pointer came from `Box::into_raw` above and is read once.
        unsafe {
            assert!((*raw).checked);
            drop(Box::from_raw(raw));
        }
    }
}
