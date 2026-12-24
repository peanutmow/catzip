// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! The path bar and the empty state: the row under the toolbar that names the
//! archive, and the drop zone a window with nothing open shows.
//!
//! The bar is 36 px: the `folder` glyph, the archive's path in a raised field with
//! a hairline border, and a browse button at the right that calls the same
//! `File > Open` picker as the menu and the accelerator. The field is a field, not
//! an edit control: a path is read here, never typed.
//!
//! The empty state is the list area with nothing in it: the `drop` glyph, one line
//! of text, and the three actions a person can start from here. Add is filled with
//! the accent because adding is what this program is for.

use crate::app::{app, d};
use crate::ffi::*;
use crate::icons;
use crate::look::{Palette, BUTTON_RADIUS, PATH_HEIGHT};
use crate::surface::Surface;
use crate::ui::{CMD_ADD, CMD_EXTRACT_HERE, CMD_EXTRACT_TO};

/// The three actions in the drop zone, in drawing order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmptyButton {
    Add,
    ExtractTo,
    ExtractHere,
}

pub const EMPTY_BUTTONS: [EmptyButton; 3] = [
    EmptyButton::Add,
    EmptyButton::ExtractTo,
    EmptyButton::ExtractHere,
];

impl EmptyButton {
    pub fn label(self) -> &'static str {
        match self {
            EmptyButton::Add => "Add to archive",
            EmptyButton::ExtractTo => "Extract to",
            EmptyButton::ExtractHere => "Extract here",
        }
    }

    pub fn cmd(self) -> usize {
        match self {
            EmptyButton::Add => CMD_ADD,
            EmptyButton::ExtractTo => CMD_EXTRACT_TO,
            EmptyButton::ExtractHere => CMD_EXTRACT_HERE,
        }
    }

    /// The one filled with the accent.
    pub fn primary(self) -> bool {
        matches!(self, EmptyButton::Add)
    }
}

/// The bar's strip in the client area.
pub fn strip() -> RECT {
    let top = crate::ui::path_top();
    rect(0, top, 1 << 16, top + d(PATH_HEIGHT))
}

/// The raised field that holds the path, and the browse button beside it.
pub fn field(width: i32) -> RECT {
    let top = crate::ui::path_top();
    let left = d(12) + d(16) + d(10);
    let right = width - d(12) - browse_width() - d(8);
    rect(
        left,
        top + d(6),
        right.max(left + d(40)),
        top + d(PATH_HEIGHT) - d(6),
    )
}

pub fn browse(width: i32) -> RECT {
    let top = crate::ui::path_top();
    let w = browse_width();
    rect(
        width - d(12) - w,
        top + d(6),
        width - d(12),
        top + d(PATH_HEIGHT) - d(6),
    )
}

fn browse_width() -> i32 {
    d(96)
}

/// The button under a client point, if any.
pub fn hit_browse(x: i32, y: i32, width: i32) -> bool {
    y >= crate::ui::path_top()
        && y < crate::ui::path_top() + d(PATH_HEIGHT)
        && hit(&browse(width), x, y)
}

/// The drop zone's area: what the list would fill.
pub fn empty_area(width: i32, height: i32) -> RECT {
    let top = crate::ui::list_top();
    rect(
        0,
        top,
        width,
        (height - d(crate::look::STATUS_HEIGHT)).max(top),
    )
}

/// The three buttons of the drop zone, side by side under its text.
pub fn empty_button(which: usize, area: RECT) -> RECT {
    let h = d(30);
    let gap = d(10);
    let widths: [i32; 3] = [d(140), d(120), d(120)];
    let total = widths[0] + widths[1] + widths[2] + gap * 2;
    let mut x = (area.left + area.right) / 2 - total / 2;
    let y = (area.top + area.bottom) / 2 + d(34);
    for &width in widths.iter().take(which) {
        x += width + gap;
    }
    rect(x, y, x + widths[which], y + h)
}

/// A point in the drop zone resolved to a button.
pub fn empty_hit(x: i32, y: i32) -> Option<EmptyButton> {
    if app().view.is_some() {
        return None;
    }
    let mut rc = RECT::default();
    // SAFETY: a live window and a local rectangle.
    if unsafe { GetClientRect(app().hwnd, &mut rc) } == 0 {
        return None;
    }
    let area = empty_area(rc.right, rc.bottom);
    for (i, which) in EMPTY_BUTTONS.iter().enumerate() {
        if hit(&empty_button(i, area), x, y) {
            return Some(*which);
        }
    }
    None
}

/// Paint the path bar and, when nothing is open, the drop zone.
pub fn paint(s: &Surface, pal: &Palette) {
    let a = app();
    let (width, height) = s.size();
    let top = crate::ui::path_top();
    let bottom = top + d(PATH_HEIGHT);
    s.fill(rect(0, top, width, bottom), pal.bg);
    s.hairline(0, bottom - 1, width, pal.border);

    // The glyph, in the dim colour: it names the row, it is not a button.
    let px = icons::size_for(d(16) as u32) as i32;
    s.icon("folder", px, d(12), (top + bottom) / 2 - px / 2, pal.dim);

    // The field.
    let f = field(width);
    s.fill_rounded(f, pal.raised, d(BUTTON_RADIUS));
    s.stroke_rounded(f, pal.border, d(BUTTON_RADIUS));
    let path = a
        .path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "No archive open".to_string());
    let colour = if a.path.is_some() { pal.text } else { pal.dim };
    s.text(
        rect(f.left + d(8), f.top, f.right - d(8), f.bottom),
        &path,
        colour,
        DT_LEFT | DT_PATH_ELLIPSIS,
    );

    // The browse button: flat, with a fill only under the pointer.
    let b = browse(width);
    if a.browse_hot {
        s.fill_rounded(b, pal.hover, d(BUTTON_RADIUS));
    }
    s.stroke_rounded(b, pal.border, d(BUTTON_RADIUS));
    let icon_x = b.left + d(8);
    s.icon(
        "open",
        px,
        icon_x,
        (b.top + b.bottom) / 2 - px / 2,
        pal.text,
    );
    s.text(
        rect(icon_x + px + d(6), b.top, b.right - d(6), b.bottom),
        "Browse",
        pal.text,
        DT_LEFT,
    );

    if a.view.is_none() {
        paint_empty(s, pal, width, height);
    }
}

/// The drop zone: one glyph, one line, three buttons.
fn paint_empty(s: &Surface, pal: &Palette, width: i32, height: i32) {
    let a = app();
    let area = empty_area(width, height);
    let cx = (area.left + area.right) / 2;
    let cy = (area.top + area.bottom) / 2;

    let glyph = icons::size_for(d(48) as u32) as i32;
    s.icon("drop", glyph, cx - glyph / 2, cy - d(104), pal.dim);

    s.text(
        rect(
            area.left + d(20),
            cy - d(44),
            area.right - d(20),
            cy - d(16),
        ),
        "Drop files or folders here to add them to a new archive",
        pal.text,
        DT_CENTER | DT_END_ELLIPSIS,
    );

    for (i, which) in EMPTY_BUTTONS.iter().enumerate() {
        let r = empty_button(i, area);
        let hot = a.empty_hot == Some(i);
        if which.primary() {
            let fill = if hot && a.empty_pressed == Some(i) {
                pal.accent.mix(pal.text, 40)
            } else {
                pal.accent
            };
            s.fill_rounded(r, fill, d(BUTTON_RADIUS));
            s.text(r, which.label(), pal.on_accent, DT_CENTER);
        } else {
            if hot {
                let fill = if a.empty_pressed == Some(i) {
                    pal.active
                } else {
                    pal.hover
                };
                s.fill_rounded(r, fill, d(BUTTON_RADIUS));
            }
            s.stroke_rounded(r, pal.border, d(BUTTON_RADIUS));
            s.text(r, which.label(), pal.text, DT_CENTER);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_field_and_the_browse_button_do_not_overlap() {
        for width in [640, 920, 1600] {
            let f = field(width);
            let b = browse(width);
            assert!(f.right <= b.left, "the field ends before browse begins");
            assert!(b.right <= width, "browse is inside the window");
            assert!(f.left < f.right);
        }
    }

    #[test]
    fn the_drop_zone_buttons_are_centred_and_ordered() {
        let area = rect(0, 112, 800, 500);
        let add = empty_button(0, area);
        let to = empty_button(1, area);
        let here = empty_button(2, area);
        assert!(add.right <= to.left);
        assert!(to.right <= here.left);
        // The row is centred on the area.
        let left_gap = add.left - area.left;
        let right_gap = area.right - here.right;
        assert!((left_gap - right_gap).abs() <= 2, "the row is centred");
        // And every button is the same height, below the text line.
        assert_eq!(add.bottom - add.top, here.bottom - here.top);
        assert!(add.top > (area.top + area.bottom) / 2);
    }

    #[test]
    fn the_actions_are_the_three_the_window_offers() {
        assert_eq!(EMPTY_BUTTONS[0].cmd(), CMD_ADD);
        assert_eq!(EMPTY_BUTTONS[1].cmd(), CMD_EXTRACT_TO);
        assert_eq!(EMPTY_BUTTONS[2].cmd(), CMD_EXTRACT_HERE);
        assert!(EMPTY_BUTTONS[0].primary(), "add is the accent button");
        assert!(!EMPTY_BUTTONS[1].primary());
    }
}
