// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! The toolbar, painted: a 48 px icon with its label underneath, in groups
//! divided by hairlines, and a hover fill that fades in over `look::FADE_MS`.
//!
//! Every click ends in `commands::command(id)`, which is the same function the
//! popup menus and the accelerators call, so a button and its menu entry can
//! never drift apart. There is no toolbar control any more: this module owns the
//! geometry, the hit test and the paint, and the window owns one `Bar` of state.

use crate::app::{app, d};
use crate::ffi::*;
use crate::icons;
use crate::look::{Palette, BUTTON_RADIUS, FADE_MS, FADE_STEP_MS, TOOLBAR_HEIGHT};
use crate::surface::Surface;
use crate::ui::{
    CMD_ADD, CMD_EXTRACT_HERE, CMD_EXTRACT_TO, CMD_FIND, CMD_INFO, CMD_OPEN, CMD_REPAIR, CMD_TEST,
    CMD_VERIFY, CMD_VIEW,
};

/// The one timer this program owns: the hover fade, killed the moment the fill
/// has settled.
pub const FADE_TIMER: usize = 1;

/// One button.
#[derive(Debug, Clone, Copy)]
pub struct Item {
    pub cmd: usize,
    pub icon: &'static str,
    pub label: &'static str,
}

/// The five buttons a person meets first, and the five Advanced adds. The
/// separator positions are the group breaks: open/add, extract, then the
/// verification tools.
pub const BASIC: [Item; 5] = [
    Item {
        cmd: CMD_OPEN,
        icon: "open",
        label: "Open",
    },
    Item {
        cmd: CMD_ADD,
        icon: "add",
        label: "Add",
    },
    Item {
        cmd: CMD_EXTRACT_TO,
        icon: "extract_to",
        label: "Extract to",
    },
    Item {
        cmd: CMD_EXTRACT_HERE,
        icon: "extract_here",
        label: "Extract here",
    },
    Item {
        cmd: CMD_VIEW,
        icon: "view",
        label: "View",
    },
];

pub const ADVANCED: [Item; 5] = [
    Item {
        cmd: CMD_TEST,
        icon: "test",
        label: "Test",
    },
    Item {
        cmd: CMD_VERIFY,
        icon: "verify",
        label: "Verify",
    },
    Item {
        cmd: CMD_INFO,
        icon: "info",
        label: "Info",
    },
    Item {
        cmd: CMD_REPAIR,
        icon: "repair",
        label: "Repair",
    },
    Item {
        cmd: CMD_FIND,
        icon: "find",
        label: "Find",
    },
];

/// Every button in force, in order.
pub fn items() -> Vec<Item> {
    let mut all: Vec<Item> = BASIC.to_vec();
    if app().advanced_shown {
        all.extend(ADVANCED.iter().copied());
    }
    all
}

/// A group break sits before this index: View starts its own group, and the
/// Advanced tools are one group of their own.
pub fn separated(index: usize, advanced: bool) -> bool {
    index == 4 || (advanced && index == 7)
}

/// One cell's width: wide enough for the widest label under a 48 px icon.
pub fn cell_width() -> i32 {
    d(78)
}

/// The bar's strip in the client area.
pub fn strip() -> RECT {
    let top = crate::ui::bar_top();
    rect(0, top, 1 << 16, top + d(TOOLBAR_HEIGHT))
}

/// Where a cell starts, separators included.
fn cursor(index: usize, advanced: bool) -> i32 {
    let mut x = d(6);
    for i in 0..index {
        x += cell_width();
        if separated(i + 1, advanced) {
            x += d(10);
        }
    }
    x
}

/// One cell, hairline separators excluded.
pub fn cell(index: usize, advanced: bool) -> RECT {
    let top = crate::ui::bar_top();
    let x = cursor(index, advanced);
    let w = cell_width();
    rect(
        x + d(2),
        top + d(4),
        x + w - d(2),
        top + d(TOOLBAR_HEIGHT) - d(4),
    )
}

/// Where the separator before `index` is drawn.
fn separator(index: usize, advanced: bool) -> i32 {
    cursor(index, advanced) - d(5)
}

/// The button under a client point, if any.
pub fn hit(x: i32, y: i32) -> Option<usize> {
    if y < crate::ui::bar_top() || y >= crate::ui::bar_top() + d(TOOLBAR_HEIGHT) {
        return None;
    }
    let advanced = app().advanced_shown;
    for i in 0..items().len() {
        if crate::ffi::hit(&cell(i, advanced), x, y) {
            return Some(i);
        }
    }
    None
}

/// The bar's state: which cell is hot, which is held down, and the fade that is
/// running between the two.
#[derive(Debug, Default)]
pub struct Bar {
    pub hot: Option<usize>,
    pub pressed: Option<usize>,
    /// The cell the fade is leaving, so a fill arrives on one button as it leaves
    /// the other instead of snapping.
    prev: Option<usize>,
    t0: u64,
    ticking: bool,
}

fn now() -> u64 {
    // SAFETY: a read of the millisecond counter, which is not a timer.
    unsafe { GetTickCount64() }
}

impl Bar {
    /// How far the hover fill has come, 0 to 255.
    pub fn fraction(&self) -> u8 {
        if self.prev.is_none() && self.hot.is_none() {
            return 0;
        }
        crate::look::fade(now().saturating_sub(self.t0) as i32)
    }

    /// The fill fraction for one cell: its own when it is hot, the reverse while
    /// the fill is leaving it.
    pub fn fill_of(&self, index: usize) -> u8 {
        let t = self.fraction();
        if self.hot == Some(index) {
            t
        } else if self.prev == Some(index) && t < 255 {
            255 - t
        } else {
            0
        }
    }

    fn move_to(&mut self, hot: Option<usize>) {
        if self.hot == hot {
            return;
        }
        let old = self.hot;
        self.hot = hot;
        self.prev = old;
        self.t0 = now();
        if !self.ticking {
            self.ticking = true;
            // SAFETY: this window's one timer, at a frame of a 60 Hz display.
            unsafe {
                SetTimer(
                    app().hwnd,
                    FADE_TIMER,
                    FADE_STEP_MS as UINT,
                    std::ptr::null_mut(),
                );
            }
        }
    }

    /// A pointer move: light the cell under the pointer, or none.
    pub fn on_move(&mut self, x: i32, y: i32) {
        let hot = hit(x, y);
        if hot != self.hot {
            self.move_to(hot);
            crate::ui::invalidate_bar();
        }
    }

    /// The pointer left the window.
    pub fn on_leave(&mut self) {
        if self.hot.is_some() {
            self.move_to(None);
            crate::ui::invalidate_bar();
        }
        self.pressed = None;
    }

    /// A press: arm the cell under the pointer.
    pub fn on_down(&mut self, x: i32, y: i32) {
        self.pressed = hit(x, y);
        if self.pressed.is_some() {
            crate::ui::invalidate_bar();
        }
    }

    /// A release: fire the cell if the pointer is still on it.
    pub fn on_up(&mut self, x: i32, y: i32) {
        let pressed = self.pressed.take();
        crate::ui::invalidate_bar();
        if let Some(index) = pressed {
            if hit(x, y) == Some(index) {
                if let Some(item) = items().get(index).copied() {
                    crate::commands::command(item.cmd);
                }
            }
        }
    }

    /// One timer step. Returns true while the fade still has work to do: the
    /// caller kills the timer when it answers false, which is how the only timer
    /// in this program stops itself.
    pub fn tick(&mut self) -> bool {
        let running = self.prev.is_some() || self.hot.is_some();
        if !running {
            self.ticking = false;
            return false;
        }
        let elapsed = now().saturating_sub(self.t0);
        if elapsed >= FADE_MS as u64 {
            self.prev = None;
            self.ticking = false;
            return false;
        }
        true
    }
}

/// Paint the bar: the palette's background, a hairline under it, the group
/// separators, and each cell's icon and label.
pub fn paint(s: &Surface, pal: &Palette) {
    let a = app();
    let (width, _) = s.size();
    let top = crate::ui::bar_top();
    let bottom = top + d(TOOLBAR_HEIGHT);
    s.fill(rect(0, top, width, bottom), pal.bg);
    s.hairline(0, bottom - 1, width, pal.border);

    let all = items();
    let advanced = a.advanced_shown;
    // The separators first, so a cell's fill cannot cover one.
    for i in 1..all.len() {
        if separated(i, advanced) {
            s.vline(
                separator(i, advanced),
                top + d(10),
                bottom - d(10),
                pal.border,
            );
        }
    }

    let px = icons::size_for(d(48) as u32) as i32;
    for (index, item) in all.iter().enumerate() {
        let r = cell(index, advanced);
        let t = a.bar.fill_of(index);
        let pressed = a.bar.pressed == Some(index);
        if let Some(fill) = pal.button_fill(t, pressed) {
            s.fill_rounded(r, fill, d(BUTTON_RADIUS));
        }
        let icon_x = (r.left + r.right) / 2 - px / 2;
        let icon_y = r.top + d(4);
        s.icon(item.icon, px, icon_x, icon_y, pal.text);
        s.text(
            rect(r.left - d(4), icon_y + px, r.right + d(4), bottom - d(4)),
            item.label,
            pal.dim,
            DT_CENTER | DT_END_ELLIPSIS,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn five_buttons_first_and_ten_with_advanced() {
        // `items` reads the window's state, so the two tables are what a test can
        // check without one.
        assert_eq!(BASIC.len(), 5);
        assert_eq!(ADVANCED.len(), 5);
        assert_eq!(BASIC[0].cmd, CMD_OPEN);
        assert_eq!(BASIC[4].cmd, CMD_VIEW);
        let all: Vec<usize> = BASIC.iter().chain(ADVANCED.iter()).map(|i| i.cmd).collect();
        let mut unique = all.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), all.len(), "no command appears twice");
    }

    #[test]
    fn cells_do_not_overlap_and_leave_room_for_the_separators() {
        for advanced in [false, true] {
            let mut last_right = 0;
            for i in 0..if advanced { 10 } else { 5 } {
                let c = cell(i, advanced);
                assert!(c.right > c.left, "cell {i} has width");
                assert!(c.left >= last_right, "cell {i} starts after cell {}", i - 1);
                last_right = c.right;
            }
        }
        assert!(separated(4, false), "view starts its own group");
        assert!(separated(7, true), "the advanced tools are their own group");
        assert!(!separated(2, false), "extract to is not a group break");
        assert!(!separated(7, false), "no advanced group when it is off");
    }

    #[test]
    fn the_fade_arrives_leaves_and_stops_itself() {
        let mut b = Bar::default();
        // A fill that has just started is still nearly invisible.
        b.hot = Some(1);
        b.prev = Some(0);
        b.t0 = unsafe { GetTickCount64() };
        assert!(b.fill_of(1) < 40, "the new fill has barely begun");
        assert!(b.fill_of(0) > 210, "the old one is still nearly there");
        // Long after the fade, the new cell is full and the old one is empty...
        b.t0 = 0;
        assert_eq!(b.fill_of(1), 255);
        assert_eq!(b.fill_of(0), 0, "the leaving fill has gone");
        // ...and the timer has no reason to keep running.
        assert!(!b.tick(), "a settled fade stops the only timer");
        assert!(!b.ticking);
    }

    #[test]
    fn a_point_above_the_bar_is_not_a_button() {
        assert_eq!(hit(10, 2), None, "the title bar is not the toolbar");
        assert_eq!(
            hit(10, strip().bottom + 2),
            None,
            "the path bar is not either"
        );
    }
}
