// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! The list, painted: a 32 px header with a sort arrow, 32 px rows with a hover
//! fill and the palette's selection, five columns, and a 12 px scrollbar of our
//! own.
//!
//! There is no `SysListView32` any more. What the rest of the program asks for -
//! `ui::fill_list`, `ui::selected_members`, `ui::select_row`,
//! `ui::clear_selection`, `ui::selected_count`, `ui::update_status` - keeps its
//! name and signature and is answered from this row model instead, so
//! `commands.rs` and `dialogs.rs` did not move.
//!
//! The model keeps the *visible* order: `visible` holds the indices into the
//! archive's own rows after the filter has been applied, so sorting and filtering
//! stay the core's job (`ArchiveView::sort_rows`) and this module only decides
//! where a row lands on the glass.

use std::collections::BTreeSet;

use catm_core::model::{ArchiveView, Column};

use crate::app::{app, d};
use crate::ffi::*;
use crate::icons;
use crate::look::{Palette, HEADER_HEIGHT, ROW_HEIGHT, STATUS_HEIGHT};
use crate::surface::Surface;
use crate::ui;

/// The drawn scrollbar's width.
pub const SCROLLBAR_WIDTH: i32 = 12;
/// One pixel line between two columns, and the padding inside a cell.
const CELL_PAD: i32 = 8;

/// The row model and what is selected in it.
#[derive(Debug, Default)]
pub struct ListState {
    /// Indices into the archive's rows, in the order they are drawn.
    pub visible: Vec<usize>,
    /// Selected positions in `visible`.
    pub selected: BTreeSet<usize>,
    /// Where a shift-click or shift-arrow measures from.
    pub anchor: Option<usize>,
    /// The row with the keyboard, which may differ from a multi-selection's.
    pub focus: Option<usize>,
    /// The first row on screen.
    pub top: usize,
    pub hot_row: Option<usize>,
    pub hot_header: Option<usize>,
    /// The scrollbar's thumb is being dragged, and where the drag began.
    pub dragging: bool,
    drag_origin: i32,
    drag_top: usize,
}

impl ListState {
    /// Everything the filter lets through, in the view's order.
    pub fn rebuild(&mut self, view: Option<&ArchiveView>, filter: Option<&str>) {
        self.visible.clear();
        if let Some(view) = view {
            for (i, row) in view.rows.iter().enumerate() {
                let keep = match filter {
                    None => true,
                    Some(pat) => catm_core::ops::wildcard_match(pat, &row.name),
                };
                if keep {
                    self.visible.push(i);
                }
            }
        }
        self.clear_selection();
        self.top = 0;
        self.hot_row = None;
    }

    pub fn clear_selection(&mut self) {
        self.selected.clear();
        self.anchor = None;
        self.focus = None;
    }

    /// One row, alone.
    pub fn select_only(&mut self, row: usize) {
        self.selected.clear();
        if row < self.visible.len() {
            self.selected.insert(row);
            self.anchor = Some(row);
            self.focus = Some(row);
        }
    }

    /// Ctrl-click: this row on or off, without touching the others.
    pub fn toggle(&mut self, row: usize) {
        if row >= self.visible.len() {
            return;
        }
        if !self.selected.remove(&row) {
            self.selected.insert(row);
            self.anchor = Some(row);
        }
        self.focus = Some(row);
    }

    /// Shift-click and shift-arrow: everything from the anchor to `row`.
    pub fn extend_to(&mut self, row: usize) {
        if row >= self.visible.len() {
            return;
        }
        let anchor = self.anchor.unwrap_or(row);
        let (from, to) = if anchor <= row {
            (anchor, row)
        } else {
            (row, anchor)
        };
        self.selected.clear();
        for i in from..=to {
            self.selected.insert(i);
        }
        self.focus = Some(row);
    }

    /// Arrows, Home, End, Page Up and Page Down.
    pub fn move_focus(&mut self, to: usize, page: usize, shift: bool) {
        if self.visible.is_empty() {
            return;
        }
        let to = to.min(self.visible.len() - 1);
        let _ = page;
        if shift {
            if self.anchor.is_none() {
                self.anchor = self.focus.or(Some(to));
            }
            self.extend_to(to);
        } else {
            self.select_only(to);
        }
        self.focus = Some(to);
    }

    pub fn scroll_by(&mut self, rows: i32, page: usize) {
        let max = self.visible.len().saturating_sub(page);
        let top = self.top as i32 + rows;
        self.top = top.clamp(0, max as i32) as usize;
    }

    /// Keep the focused row on screen, given how many rows fit.
    pub fn ensure_visible(&mut self, page: usize) {
        let Some(focus) = self.focus else { return };
        let page = page.max(1);
        if focus < self.top {
            self.top = focus;
        } else if focus >= self.top + page {
            self.top = focus + 1 - page;
        }
    }

    /// How many rows fit in the body, at least one.
    pub fn page(&self) -> usize {
        let (w, h) = client();
        let a = area(w, h);
        let body = body(a);
        ((body.bottom - body.top) / d(ROW_HEIGHT)).max(1) as usize
    }
}

fn client() -> (i32, i32) {
    let mut rc = RECT::default();
    // SAFETY: a live window and a local rectangle; 0 for a window with no area.
    unsafe {
        if GetClientRect(app().hwnd, &mut rc) == 0 {
            return (0, 0);
        }
    }
    (rc.right, rc.bottom)
}

// ------------------------------------------------------------------ geometry

/// The list's whole region: under the path bar, above the status bar.
pub fn area(width: i32, height: i32) -> RECT {
    let top = ui::list_top();
    rect(0, top, width, (height - d(STATUS_HEIGHT)).max(top))
}

/// The header strip, which does not scroll.
pub fn header(a: RECT) -> RECT {
    rect(
        a.left,
        a.top,
        a.right,
        (a.top + d(HEADER_HEIGHT)).min(a.bottom),
    )
}

/// The rows, scrolled.
pub fn body(a: RECT) -> RECT {
    rect(a.left, a.top + d(HEADER_HEIGHT), a.right, a.bottom)
}

/// The drawn scrollbar, at the right of the rows only.
pub fn scrollbar(a: RECT) -> RECT {
    let b = body(a);
    rect(
        (b.right - d(SCROLLBAR_WIDTH)).max(b.left),
        b.top,
        b.right,
        b.bottom,
    )
}

/// The columns in force: Name, then four fixed ones. Name takes what is left,
/// which is what makes a wider window show longer names.
pub fn columns(width: i32) -> [(Column, i32, i32); 5] {
    let fixed = [
        Column::Size,
        Column::Packed,
        Column::Ratio,
        Column::Modified,
    ];
    let fixed_width: i32 = fixed.iter().map(|c| ui::column_width(*c)).sum();
    let name = (width - d(SCROLLBAR_WIDTH) - fixed_width).max(d(160));
    let mut out = [(Column::Name, 0, name); 5];
    let mut x = 0;
    for (i, c) in fixed.iter().enumerate() {
        out[i + 1] = (*c, x + name, x + name + ui::column_width(*c));
        x += ui::column_width(*c);
    }
    out
}

/// A column's left and right edge, in client coordinates.
pub fn column_at(x: i32, width: i32) -> Option<usize> {
    for (i, (_, left, right)) in columns(width).iter().enumerate() {
        if x >= *left && x < *right {
            return Some(i);
        }
    }
    None
}

/// One row's rectangle, for the row at position `index` of the visible order.
pub fn row_rect(a: RECT, index: usize, top: usize) -> RECT {
    let b = body(a);
    let y = b.top + (index - top) as i32 * d(ROW_HEIGHT);
    rect(b.left, y, b.right - d(SCROLLBAR_WIDTH), y + d(ROW_HEIGHT))
}

/// The row under a client point, in visible-order terms.
pub fn hit_row(x: i32, y: i32) -> Option<usize> {
    let (w, h) = client();
    let a = area(w, h);
    let b = body(a);
    if x < b.left || x >= b.right - d(SCROLLBAR_WIDTH) || y < b.top || y >= b.bottom {
        return None;
    }
    let state = &app().rows;
    let index = state.top + ((y - b.top) / d(ROW_HEIGHT)) as usize;
    if index < state.visible.len() {
        Some(index)
    } else {
        None
    }
}

/// The header column under a client point.
pub fn hit_header(x: i32, y: i32) -> Option<usize> {
    let (w, h) = client();
    let a = area(w, h);
    let hd = header(a);
    if y < hd.top || y >= hd.bottom {
        return None;
    }
    column_at(x, w)
}

/// Whether a point is on the drawn scrollbar.
pub fn hit_scrollbar(x: i32, y: i32) -> bool {
    let (w, h) = client();
    let a = area(w, h);
    let sb = scrollbar(a);
    hit(&sb, x, y)
}

/// How far down the scrollbar a point is, 0 to 255.
fn scroll_fraction(y: i32) -> u8 {
    let (w, h) = client();
    let a = area(w, h);
    let sb = scrollbar(a);
    let height = (sb.bottom - sb.top).max(1);
    (((y - sb.top).clamp(0, height - 1) as i64 * 255) / height as i64) as u8
}

// ------------------------------------------------------------------ paint

/// Paint the list: header, rows, scrollbar, and the line a filtered-empty list
/// shows.
pub fn paint(s: &Surface, pal: &Palette) {
    let a = app();
    let (width, height) = s.size();
    let region = area(width, height);
    if region.bottom <= region.top {
        return;
    }
    s.fill(region, pal.surface);
    let hd = header(region);
    s.fill(hd, pal.bg);
    s.hairline(hd.left, hd.bottom - 1, hd.right, pal.border);

    let cols = columns(width);
    // The header's labels and its column rules.
    for (i, (col, left, right)) in cols.iter().enumerate() {
        if i > 0 {
            s.vline(*left, hd.top + d(6), hd.bottom - d(6), pal.border);
        }
        let right_aligned = matches!(col, Column::Size | Column::Packed | Column::Ratio);
        let sort = a
            .view
            .as_ref()
            .map(|v| v.sort)
            .unwrap_or((Column::Name, true));
        let arrow = if sort.0 == *col { Some(sort.1) } else { None };
        let arrow_w = if arrow.is_some() { d(20) } else { 0 };
        let text = if right_aligned {
            rect(
                left + CELL_PAD,
                hd.top,
                right - CELL_PAD - arrow_w,
                hd.bottom,
            )
        } else {
            rect(
                left + CELL_PAD + if i == 0 { d(20) } else { 0 },
                hd.top,
                right - CELL_PAD - arrow_w,
                hd.bottom,
            )
        };
        let colour = if a.rows.hot_header == Some(i) {
            pal.text
        } else {
            pal.dim
        };
        s.text(
            text,
            col.title(),
            colour,
            if right_aligned { DT_RIGHT } else { DT_LEFT },
        );
        if let Some(ascending) = arrow {
            let px = icons::size_for(d(10) as u32) as i32;
            let x = right - CELL_PAD - px;
            let y = (hd.top + hd.bottom) / 2 - px / 2;
            s.icon(if ascending { "up" } else { "down" }, px, x, y, pal.accent);
        }
    }

    // The rows.
    let b = body(region);
    let page = ((b.bottom - b.top) / d(ROW_HEIGHT)).max(1) as usize;
    let shown = page.min(a.rows.visible.len().saturating_sub(a.rows.top));
    let saved = s.push_clip(rect(b.left, b.top, b.right - d(SCROLLBAR_WIDTH), b.bottom));
    for i in 0..shown {
        let index = a.rows.top + i;
        let Some(row) = a
            .rows
            .visible
            .get(index)
            .and_then(|i| a.view.as_ref().and_then(|v| v.rows.get(*i)))
        else {
            continue;
        };
        let r = row_rect(region, index, a.rows.top);
        let selected = a.rows.selected.contains(&index);
        if selected {
            s.fill(r, pal.selection);
        } else if a.rows.hot_row == Some(index) {
            s.fill(r, pal.hover);
        }
        let ink = if selected {
            pal.selection_text
        } else {
            pal.text
        };
        // The row's glyph, at this DPI's size.
        let px = icons::size_for(d(16) as u32) as i32;
        s.icon(
            if row.is_dir() { "folder" } else { "file" },
            px,
            cols[0].1 + CELL_PAD,
            (r.top + r.bottom) / 2 - px / 2,
            if selected {
                pal.selection_text
            } else {
                pal.dim
            },
        );
        let texts = [
            row.name.clone(),
            row.size_text(),
            row.packed_text(),
            row.ratio_text(),
            row.modified_text(),
        ];
        for (c, (_, left, right)) in cols.iter().enumerate() {
            let right_aligned = c > 0 && c < 4;
            let cell = if right_aligned {
                rect(*left + CELL_PAD, r.top, *right - CELL_PAD, r.bottom)
            } else {
                rect(
                    *left + CELL_PAD + if c == 0 { d(22) } else { 0 },
                    r.top,
                    *right - CELL_PAD,
                    r.bottom,
                )
            };
            s.text(
                cell,
                &texts[c],
                ink,
                if right_aligned { DT_RIGHT } else { DT_LEFT },
            );
        }
    }
    s.pop_clip(saved);

    // A list with nothing in it still says why.
    if a.rows.visible.is_empty() && a.view.is_some() {
        let line = match &a.filter {
            Some(_) => "No member matches",
            None => "The archive has no members",
        };
        s.text(
            rect(b.left, b.top + d(8), b.right, b.top + d(8 + ROW_HEIGHT)),
            line,
            pal.dim,
            DT_LEFT,
        );
    }

    paint_scrollbar(s, pal, region, page);
}

fn paint_scrollbar(s: &Surface, pal: &Palette, region: RECT, page: usize) {
    let a = app();
    let sb = scrollbar(region);
    if sb.bottom <= sb.top {
        return;
    }
    s.fill(sb, pal.raised);
    s.vline(sb.left, sb.top, sb.bottom, pal.border);
    let total = a.rows.visible.len();
    let height = sb.bottom - sb.top;
    if total <= page.max(1) {
        return;
    }
    let thumb_h =
        ((page as i64 * height as i64) / total as i64).clamp(d(24) as i64, height as i64) as i32;
    let track = (height - thumb_h).max(1);
    let top = ((a.rows.top as i64 * track as i64) / (total - page) as i64) as i32;
    let thumb = rect(
        sb.left + d(3),
        sb.top + top,
        sb.right - d(3),
        sb.top + top + thumb_h,
    );
    s.fill_rounded(thumb, pal.border, d(3));
}

/// Mark the list's region for repaint after a selection change from elsewhere in
/// the program (`ui::select_row` and friends).
pub fn paint_ready() {
    ui::invalidate_all();
}

// ------------------------------------------------------------------ input

/// A pointer move over the list.
pub fn on_move(x: i32, y: i32) {
    let a = app();
    let row = hit_row(x, y);
    let header = hit_header(x, y);
    if row != a.rows.hot_row || header != a.rows.hot_header {
        a.rows.hot_row = row;
        a.rows.hot_header = header;
        ui::invalidate_all();
    }
    if a.rows.dragging {
        drag_to(y);
    }
}

/// A left press: a header click sorts, a row click selects, the scrollbar drags.
pub fn on_down(x: i32, y: i32) {
    let a = app();
    if hit_scrollbar(x, y) {
        a.rows.dragging = true;
        a.rows.drag_origin = y;
        a.rows.drag_top = a.rows.top;
        // SAFETY: the press began on this window.
        unsafe {
            SetCapture(a.hwnd);
        }
        drag_to(y);
        return;
    }
    if let Some(column) = hit_header(x, y) {
        let col = Column::ALL.get(column).copied().unwrap_or(Column::Name);
        if let Some(view) = a.view.as_mut() {
            let (current, ascending) = view.sort;
            let ascending = if current == col { !ascending } else { true };
            view.sort_rows(col, ascending);
        }
        ui::fill_list();
        return;
    }
    if let Some(row) = hit_row(x, y) {
        // SAFETY: a pure read of the modifier keys.
        let (ctrl, shift) = unsafe { (GetKeyState(VK_CONTROL) < 0, GetKeyState(VK_SHIFT) < 0) };
        if shift {
            a.rows.extend_to(row);
        } else if ctrl {
            a.rows.toggle(row);
        } else {
            a.rows.select_only(row);
        }
        a.rows.ensure_visible(a.rows.page());
        log_selection();
        ui::invalidate_all();
    }
}

/// A left release: the drag, if there was one, ends.
pub fn on_up() {
    let a = app();
    if a.rows.dragging {
        a.rows.dragging = false;
        // SAFETY: the capture this module set.
        unsafe {
            ReleaseCapture();
        }
    }
}

/// A double click on a row: the same command Enter sends.
pub fn on_double_click(x: i32, y: i32) {
    if let Some(row) = hit_row(x, y) {
        app().rows.select_only(row);
        ui::invalidate_all();
        crate::commands::command(ui::CMD_VIEW);
    }
}

fn drag_to(y: i32) {
    let a = app();
    let total = a.rows.visible.len();
    let page = a.rows.page().max(1);
    let max = total.saturating_sub(page);
    let a2 = area(client().0, client().1);
    let sb = scrollbar(a2);
    let height = (sb.bottom - sb.top).max(1);
    let fraction = ((y - sb.top).clamp(0, height - 1) as f64) / height as f64;
    a.rows.top = (fraction * max as f64).round() as usize;
    a.rows.top = a.rows.top.min(max);
    ui::invalidate_all();
}

/// One wheel step, three rows at a time, clamped to the list.
pub fn on_wheel(delta: i32) {
    let a = app();
    let page = a.rows.page();
    a.rows.scroll_by(-delta / 120 * 3, page);
    ui::invalidate_all();
}

/// A key the list answers. Returns true when it was one of its own, so the
/// window can leave the rest alone.
pub fn on_key(vk: usize, ctrl: bool, shift: bool) -> bool {
    let a = app();
    let page = a.rows.page();
    let count = a.rows.visible.len();
    if count == 0 && vk != VK_RETURN {
        return false;
    }
    let focus = a.rows.focus.unwrap_or(0);
    match vk {
        VK_DOWN => {
            let to = a.rows.focus.map(|f| f + 1).unwrap_or(0);
            a.rows.move_focus(to, page, shift);
        }
        VK_UP => {
            let to = a.rows.focus.map(|f| f.saturating_sub(1)).unwrap_or(0);
            a.rows.move_focus(to, page, shift);
        }
        VK_HOME => a.rows.move_focus(0, page, shift),
        VK_END => a.rows.move_focus(count.saturating_sub(1), page, shift),
        VK_PRIOR => {
            let to = focus.saturating_sub(page);
            a.rows.move_focus(to, page, shift);
        }
        VK_NEXT => a.rows.move_focus(focus + page, page, shift),
        VK_RETURN => {
            if a.rows.selected.is_empty() {
                return false;
            }
            crate::commands::command(ui::CMD_VIEW);
            return true;
        }
        _ if ctrl && (vk == b'A' as usize) => {
            a.rows.selected = (0..count).collect();
            a.rows.focus = if count > 0 { Some(0) } else { None };
            a.rows.anchor = a.rows.focus;
        }
        _ => return false,
    }
    a.rows.ensure_visible(page);
    log_selection();
    ui::invalidate_all();
    true
}

/// Write what the keyboard did, which is what the gate reads, and refresh the
/// status bar's right-hand side.
fn log_selection() {
    let a = app();
    let (index, name) = match a
        .rows
        .focus
        .and_then(|f| a.rows.visible.get(f).copied())
        .and_then(|i| {
            a.view
                .as_ref()
                .and_then(|v| v.rows.get(i).map(|r| (i, r.name.clone())))
        }) {
        Some(pair) => pair,
        None => return,
    };
    crate::app::trace(&format!("select {index} {name}"));
    ui::update_status();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(rows: usize) -> ListState {
        ListState {
            visible: (0..rows).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn one_click_selects_one_row_and_ctrl_click_adds() {
        let mut s = state(10);
        s.select_only(3);
        assert_eq!(s.selected.iter().copied().collect::<Vec<_>>(), vec![3]);
        s.toggle(5);
        assert_eq!(s.selected.iter().copied().collect::<Vec<_>>(), vec![3, 5]);
        s.toggle(3);
        assert_eq!(s.selected.iter().copied().collect::<Vec<_>>(), vec![5]);
        assert_eq!(s.focus, Some(3));
    }

    #[test]
    fn shift_click_takes_the_range_from_the_anchor_both_ways() {
        let mut s = state(10);
        s.select_only(2);
        s.extend_to(5);
        assert_eq!(
            s.selected.iter().copied().collect::<Vec<_>>(),
            vec![2, 3, 4, 5]
        );
        // And back up, which replaces the range rather than growing it.
        s.extend_to(0);
        assert_eq!(
            s.selected.iter().copied().collect::<Vec<_>>(),
            vec![0, 1, 2]
        );
        assert_eq!(s.anchor, Some(2), "the anchor does not move");
    }

    #[test]
    fn arrows_walk_the_list_and_keep_the_focus_on_screen() {
        let mut s = state(100);
        s.move_focus(0, 10, false);
        for _ in 0..20 {
            let next = s.focus.unwrap() + 1;
            s.move_focus(next, 10, false);
        }
        assert_eq!(s.focus, Some(20));
        s.ensure_visible(10);
        assert!(s.top <= 20 && 20 < s.top + 10, "the focus is on screen");
        // Page down moves a page, and the end of the list is the end of it.
        s.move_focus(99, 10, false);
        s.ensure_visible(10);
        assert_eq!(s.top, 90);
    }

    #[test]
    fn scrolling_clamps_to_the_last_page() {
        let mut s = state(30);
        s.scroll_by(5, 10);
        assert_eq!(s.top, 5);
        s.scroll_by(-100, 10);
        assert_eq!(s.top, 0);
        s.scroll_by(100, 10);
        assert_eq!(s.top, 20, "the last page, not past it");
    }

    #[test]
    fn the_five_columns_fill_the_window_and_never_overlap() {
        for width in [640, 920, 1400] {
            let cols = columns(width);
            assert_eq!(cols[0].0, Column::Name);
            assert_eq!(cols[0].1, 0);
            for i in 1..5 {
                assert_eq!(
                    cols[i].1,
                    cols[i - 1].2,
                    "column {i} starts where {}",
                    i - 1
                );
                assert_eq!(cols[i].0, Column::ALL[i]);
            }
            assert!(cols[4].2 <= width, "the last column is inside the window");
        }
    }

    #[test]
    fn a_row_rect_sits_under_the_header_and_one_row_apart() {
        let a = area(920, 580);
        let r0 = row_rect(a, 0, 0);
        let r1 = row_rect(a, 1, 0);
        assert_eq!(r0.top, body(a).top);
        assert_eq!(r1.top, r0.top + d(ROW_HEIGHT));
        assert_eq!(r0.bottom - r0.top, d(ROW_HEIGHT));
        // Scrolled down, row 5 is drawn where row 0 was.
        let r5 = row_rect(a, 5, 5);
        assert_eq!(r5.top, r0.top);
    }
}
