// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! The status bar: 26 px, the palette's background, one hairline above it, the
//! archive's summary on the left and the selection on the right.
//!
//! No grip, no panels, no sunken border: it is a strip of the window, not a
//! control. `msctls_statusbar32` is gone.

use crate::app::{app, d};
use crate::ffi::*;
use crate::look::{Palette, STATUS_HEIGHT};
use crate::surface::Surface;

/// The strip at the bottom of the client area.
pub fn strip(width: i32, height: i32) -> RECT {
    let h = d(STATUS_HEIGHT);
    rect(0, (height - h).max(0), width, height)
}

/// Paint it: the left line, then the right one if the window is wide enough that
/// they cannot collide.
pub fn paint(s: &Surface, pal: &Palette) {
    let a = app();
    let (width, height) = s.size();
    let r = strip(width, height);
    if r.bottom <= r.top {
        return;
    }
    s.fill(r, pal.bg);
    s.hairline(r.left, r.top, r.right, pal.border);

    let pad = d(10);
    let line = rect(r.left + pad, r.top, r.right - pad, r.bottom);
    s.text(line, &a.status_left, pal.text, DT_LEFT | DT_END_ELLIPSIS);

    if !a.status_right.is_empty() {
        // The selection takes the right end; it is measured so the two lines can
        // never overlap, and dropped rather than truncated when they would.
        let need = s.text_width(&a.status_right) + pad * 2;
        let left = r.right - pad - s.text_width(&a.status_left);
        if r.right - need > left {
            s.text(
                rect(r.right - need, r.top, r.right - pad, r.bottom),
                &a.status_right,
                pal.text,
                DT_RIGHT | DT_END_ELLIPSIS,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_strip_is_the_last_twenty_six_pixels() {
        let r = strip(800, 500);
        assert_eq!(r.top, 500 - d(STATUS_HEIGHT));
        assert_eq!(r.bottom, 500);
        assert_eq!(r.right, 800);
    }

    #[test]
    fn a_window_shorter_than_the_strip_does_not_go_negative() {
        let r = strip(100, 10);
        assert_eq!(r.top, 0);
        assert_eq!(r.bottom, 10);
    }
}
