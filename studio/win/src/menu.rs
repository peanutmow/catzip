// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! The menus, drawn by us: a four-title bar under the title bar, and popup
//! windows painted from the palette.
//!
//! A native `HMENU` follows the system colours and nothing else, so it cannot be
//! part of a window whose every other pixel comes from `look::Palette`. The four
//! menus are therefore data - `Item` tables - and a popup is a small `WS_POPUP`
//! window of its own class that draws items, separators, check marks, submenu
//! arrows and access-key underlines, and answers Alt, the arrows, Enter and
//! Escape.
//!
//! Every click ends in `commands::command(id)`, the same function the toolbar's
//! buttons and the accelerators call.

use crate::app::{app, d};
use crate::ffi::*;
use crate::icons;
use crate::look::{Palette, BUTTON_RADIUS, TITLE_HEIGHT};
use crate::surface::Surface;
use crate::ui::*;

/// The menu bar's height, one row of title text under the title bar.
pub const BAR_HEIGHT: i32 = 24;
/// One item's height, and the padding around the widest label.
const ITEM_HEIGHT: i32 = 26;
const PAD: i32 = 12;
const CHECK_WIDTH: i32 = 24;
const SHORTCUT_GAP: i32 = 28;

/// What a check mark on an item reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    Never,
    Advanced,
    Shell,
    ThemeSystem,
    ThemeLight,
    ThemeDark,
}

impl Check {
    fn is_on(self) -> bool {
        let a = app();
        match self {
            Check::Never => false,
            Check::Advanced => a.settings.advanced,
            Check::Shell => a.settings.shell_menu,
            Check::ThemeSystem => {
                a.settings.theme_word().eq_ignore_ascii_case("system")
                    || a.settings.theme_word().is_empty()
            }
            Check::ThemeLight => a.settings.theme_word().eq_ignore_ascii_case("light"),
            Check::ThemeDark => a.settings.theme_word().eq_ignore_ascii_case("dark"),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Kind {
    Command,
    Separator,
    Submenu(&'static [Item]),
}

impl PartialEq for Kind {
    fn eq(&self, other: &Kind) -> bool {
        match (self, other) {
            (Kind::Command, Kind::Command) => true,
            (Kind::Separator, Kind::Separator) => true,
            (Kind::Submenu(a), Kind::Submenu(b)) => std::ptr::eq(*a, *b),
            _ => false,
        }
    }
}

impl Eq for Kind {}

#[derive(Debug, Clone, Copy)]
pub struct Item {
    /// The caption, with `&` before its access letter and an optional `\t`.
    pub label: &'static str,
    pub cmd: usize,
    pub kind: Kind,
    pub check: Check,
}

const fn entry(label: &'static str, cmd: usize) -> Item {
    Item {
        label,
        cmd,
        kind: Kind::Command,
        check: Check::Never,
    }
}

const fn checked(label: &'static str, cmd: usize, check: Check) -> Item {
    Item {
        label,
        cmd,
        kind: Kind::Command,
        check,
    }
}

const fn separator() -> Item {
    Item {
        label: "",
        cmd: 0,
        kind: Kind::Separator,
        check: Check::Never,
    }
}

const fn submenu(label: &'static str, items: &'static [Item]) -> Item {
    Item {
        label,
        cmd: 0,
        kind: Kind::Submenu(items),
        check: Check::Never,
    }
}

pub const THEME: &[Item] = &[
    checked("&System", CMD_THEME_SYSTEM, Check::ThemeSystem),
    checked("&Light", CMD_THEME_LIGHT, Check::ThemeLight),
    checked("&Dark", CMD_THEME_DARK, Check::ThemeDark),
];

pub const FILE: &[Item] = &[
    entry("&Open archive...\tCtrl+O", CMD_OPEN),
    entry("&Close archive", CMD_CLOSE),
    separator(),
    entry("E&xit\tAlt+F4", CMD_EXIT),
];

pub const ARCHIVE: &[Item] = &[
    entry("&Add to archive...\tCtrl+N", CMD_ADD),
    entry("E&xtract to...\tCtrl+E", CMD_EXTRACT_TO),
    entry("Extract &here\tCtrl+H", CMD_EXTRACT_HERE),
    separator(),
    entry("&View\tEnter", CMD_VIEW),
    entry("&Test\tCtrl+T", CMD_TEST),
    entry("&Verify stored", CMD_VERIFY),
    entry("&Info\tCtrl+I", CMD_INFO),
    entry("&Repair to a new name...", CMD_REPAIR),
    entry("Fi&nd...\tCtrl+F", CMD_FIND),
];

pub const TOOLS: &[Item] = &[
    checked("&Advanced", CMD_ADVANCED, Check::Advanced),
    checked(
        "Add this user's &context-menu entries",
        CMD_SHELL,
        Check::Shell,
    ),
    submenu("&Theme", THEME),
];

pub const HELP: &[Item] = &[entry("&About CAT Manager", CMD_ABOUT)];

/// The four titles, in order.
pub const ROOTS: [(&str, &[Item]); 4] = [
    ("&File", FILE),
    ("&Archive", ARCHIVE),
    ("&Tools", TOOLS),
    ("&Help", HELP),
];

/// The menu bar's strip.
pub fn bar() -> RECT {
    let top = d(TITLE_HEIGHT);
    rect(0, top, 1 << 16, top + d(BAR_HEIGHT))
}

/// One title's rectangle, laid out from the left.
pub fn title_rect(index: usize) -> RECT {
    let mut x = d(10);
    for i in 0..index {
        x += title_width(i);
    }
    let top = d(TITLE_HEIGHT);
    rect(x, top, x + title_width(index), top + d(BAR_HEIGHT))
}

fn title_width(index: usize) -> i32 {
    // Measured once per paint would need a DC; a fixed cell keeps the bar stable
    // while the pointer moves, and the four words are short.
    let extra = match index {
        1 => d(66),
        2 => d(24),
        _ => 0,
    };
    d(64) + extra
}

pub fn title_at(x: i32, y: i32) -> Option<usize> {
    let bar = bar();
    if y < bar.top || y >= bar.bottom {
        return None;
    }
    for i in 0..ROOTS.len() {
        if hit(&title_rect(i), x, y) {
            return Some(i);
        }
    }
    None
}

/// One popup in the stack: a top-level menu, or a submenu hanging off it.
pub struct Popup {
    pub hwnd: HWND,
    pub items: &'static [Item],
    pub hot: Option<usize>,
    /// The submenu item whose popup is open, and that popup's index in the stack.
    pub open_sub: Option<(usize, usize)>,
    pub rect: RECT,
}

/// What the menu bar and its popups know.
#[derive(Default)]
pub struct Menus {
    pub bar_hot: Option<usize>,
    pub open: Option<usize>,
    pub stack: Vec<Popup>,
    /// Opened by Alt or F10, so the keyboard owns it until it closes.
    pub keyboard: bool,
}

impl Menus {
    pub fn is_open(&self) -> bool {
        !self.stack.is_empty()
    }
}

fn item_rect(popup: &Popup, index: usize) -> RECT {
    let mut y = popup.rect.top + d(4);
    for i in 0..index {
        y += if popup.items[i].kind == Kind::Separator {
            d(9)
        } else {
            d(ITEM_HEIGHT)
        };
    }
    let h = if popup.items[index].kind == Kind::Separator {
        d(9)
    } else {
        d(ITEM_HEIGHT)
    };
    rect(popup.rect.left + d(4), y, popup.rect.right - d(4), y + h)
}

fn popup_height(items: &[Item]) -> i32 {
    let mut h = d(8);
    for item in items {
        h += if item.kind == Kind::Separator {
            d(9)
        } else {
            d(ITEM_HEIGHT)
        };
    }
    h
}

fn label_parts(label: &str) -> (&str, Option<&str>) {
    match label.split_once('\t') {
        Some((l, s)) => (l, Some(s)),
        None => (label, None),
    }
}

fn plain(label: &str) -> String {
    label.replace('&', "")
}

fn label_width(s: &str) -> i32 {
    // The window's font at this DPI: 7 px a character is close enough for a menu
    // of short words, and the alternative is a device context in a layout call.
    (plain(s).chars().count() as i32) * d(7)
}

fn popup_width(items: &[Item]) -> i32 {
    let mut widest = 0;
    for item in items {
        let (label, shortcut) = label_parts(item.label);
        let mut w = label_width(label) + d(CHECK_WIDTH) + d(PAD) * 2;
        if let Some(s) = shortcut {
            w += d(SHORTCUT_GAP) + label_width(s);
        }
        if matches!(item.kind, Kind::Submenu(_)) {
            w += d(20);
        }
        widest = widest.max(w);
    }
    widest.max(d(140))
}

// ------------------------------------------------------------------ painting

/// Paint the menu bar's four titles.
pub fn paint_bar(s: &Surface, pal: &Palette) {
    let a = app();
    let (width, _) = s.size();
    let r = rect(0, bar().top, width, bar().bottom);
    s.fill(r, pal.bg);

    for (index, (label, _)) in ROOTS.iter().enumerate() {
        let cell = title_rect(index);
        let open = a.menus.open == Some(index);
        let hot = a.menus.bar_hot == Some(index);
        if open {
            let fill = rect(cell.left, cell.top, cell.right, cell.bottom);
            s.fill(fill, pal.selection);
        } else if hot {
            s.fill_rounded(cell, pal.hover, d(BUTTON_RADIUS));
        }
        s.text_prefix(
            cell,
            label,
            if open { pal.selection_text } else { pal.text },
            DT_CENTER,
        );
    }
}

/// Paint one popup: its frame, its items, their checks and their shortcuts.
pub fn paint_popup(s: &Surface, pal: &Palette, popup: &Popup) {
    let (w, h) = s.size();
    s.fill(rect(0, 0, w, h), pal.raised);
    s.stroke_rounded(rect(0, 0, w, h), pal.border, d(BUTTON_RADIUS));

    for (index, item) in popup.items.iter().enumerate() {
        let r = item_rect(popup, index);
        let local = rect(
            r.left - popup.rect.left,
            r.top - popup.rect.top,
            r.right - popup.rect.left,
            r.bottom - popup.rect.top,
        );
        match item.kind {
            Kind::Separator => {
                s.hairline(
                    local.left + d(8),
                    local.top + local.bottom / 2 - local.top,
                    local.right - d(8),
                    pal.border,
                );
                continue;
            }
            _ => {}
        }
        if popup.hot == Some(index) {
            s.fill_rounded(local, pal.selection, d(BUTTON_RADIUS));
        }
        let ink = if popup.hot == Some(index) {
            pal.selection_text
        } else {
            pal.text
        };
        let dim = if popup.hot == Some(index) {
            pal.selection_text
        } else {
            pal.dim
        };

        // The check mark, in the icon's own tint.
        if item.check.is_on() {
            let px = icons::size_for(d(12) as u32) as i32;
            s.icon(
                "check",
                px,
                local.left + d(8),
                (local.top + local.bottom) / 2 - px / 2,
                ink,
            );
        }
        let (label, shortcut) = label_parts(item.label);
        let right = if matches!(item.kind, Kind::Submenu(_)) {
            local.right - d(22)
        } else if shortcut.is_some() {
            local.right - d(SHORTCUT_GAP) - label_width(shortcut.unwrap_or(""))
        } else {
            local.right - d(PAD)
        };
        s.text_prefix(
            rect(local.left + d(CHECK_WIDTH), local.top, right, local.bottom),
            label,
            ink,
            DT_LEFT,
        );
        if let Some(s_text) = shortcut {
            s.text(
                rect(
                    local.right - d(PAD) - label_width(s_text),
                    local.top,
                    local.right - d(PAD),
                    local.bottom,
                ),
                s_text,
                dim,
                DT_RIGHT,
            );
        }
        if let Kind::Submenu(_) = item.kind {
            arrow(s, local.right - d(14), (local.top + local.bottom) / 2, ink);
        }
    }
}

/// A small right-pointing triangle, drawn because the icon set has no `right`.
fn arrow(s: &Surface, x: i32, y: i32, colour: crate::look::Rgb) {
    for i in 0..4 {
        s.fill(rect(x + i, y - 3 + i, x + i + 1, y + 3 - i), colour);
    }
}

// ------------------------------------------------------------------ behaviour

/// Open a top-level menu under its title.
pub fn open_menu(index: usize, keyboard: bool) {
    close();
    let a = app();
    let Some((_, items)) = ROOTS.get(index) else {
        return;
    };
    let title = title_rect(index);
    let width = popup_width(items);
    let mut left = title.left;
    let top = title.bottom;
    let mut rc = RECT::default();
    // SAFETY: a live window and a local rectangle.
    unsafe {
        GetClientRect(a.hwnd, &mut rc);
    }
    if left + width > rc.right - d(4) {
        left = (rc.right - width - d(4)).max(d(4));
    }
    if let Some(hwnd) = create_popup(items, left, top) {
        let rect = RECT {
            left,
            top,
            right: left + width,
            bottom: top + popup_height(items),
        };
        a.menus.stack.push(Popup {
            hwnd,
            items,
            hot: None,
            open_sub: None,
            rect,
        });
        a.menus.open = Some(index);
        a.menus.keyboard = keyboard;
        invalidate_all();
    }
}

fn create_popup(items: &'static [Item], left: i32, top: i32) -> Option<HWND> {
    let a = app();
    let width = popup_width(items);
    let height = popup_height(items);
    let class = wide("CATMenu");
    let text = wide("");
    // SAFETY: the class is registered in this program's `main`; the strings are
    // NUL-terminated and outlive the call.
    let inst = unsafe { GetModuleHandleW(std::ptr::null()) };
    // SAFETY: creating a popup owned by this thread's window.
    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_TOOLWINDOW,
            class.as_ptr(),
            text.as_ptr(),
            WS_POPUP,
            left,
            top,
            width,
            height,
            a.hwnd,
            std::ptr::null_mut(),
            inst,
            std::ptr::null_mut(),
        )
    };
    if hwnd.is_null() {
        return None;
    }
    // SAFETY: the window was created just above. The first popup takes the focus
    // for the keyboard; a submenu is mouse-only, which is what lets the window
    // under the pointer keep receiving its moves.
    unsafe {
        ShowWindow(hwnd, SW_SHOW);
        if app().menus.stack.is_empty() {
            SetFocus(hwnd);
        }
    }
    Some(hwnd)
}

/// Close every popup and put the focus back on the window.
pub fn close() {
    let a = app();
    for popup in a.menus.stack.drain(..) {
        // SAFETY: our own popup window.
        unsafe {
            DestroyWindow(popup.hwnd);
        }
    }
    a.menus.open = None;
    a.menus.keyboard = false;
    if !a.hwnd.is_null() {
        // SAFETY: this thread's own window.
        unsafe {
            SetFocus(a.hwnd);
        }
    }
    invalidate_all();
}

/// A click on the menu bar's title.
pub fn on_bar_down(index: usize) {
    if app().menus.open == Some(index) {
        close();
    } else {
        let keyboard = app().menus.keyboard;
        open_menu(index, keyboard);
    }
}

/// The pointer moved over the menu bar.
pub fn on_bar_move(x: i32, y: i32) {
    let a = app();
    let hot = title_at(x, y);
    if hot != a.menus.bar_hot {
        a.menus.bar_hot = hot;
        invalidate_all();
    }
    // With a menu open, sliding along the bar switches menus, which is what every
    // menu bar does.
    if let (Some(open), Some(hover)) = (a.menus.open, hot) {
        if open != hover {
            let keyboard = a.menus.keyboard;
            open_menu(hover, keyboard);
        }
    }
}

fn popup_index(hwnd: HWND) -> Option<usize> {
    app().menus.stack.iter().position(|p| p.hwnd == hwnd)
}

fn popup_ref(hwnd: HWND) -> Option<&'static Popup> {
    let at = popup_index(hwnd)?;
    // SAFETY: the popup lives in this thread's own state, and the reference is
    // dropped before anything mutates the stack.
    unsafe { app().menus.stack.get(at).map(|p| &*(p as *const Popup)) }
}

/// The popup's window procedure. Every popup this program creates comes here.
///
/// # Safety
/// `hwnd` must be a `CATMenu` window of this thread, and the other arguments are
/// the ones the message names.
pub unsafe extern "system" fn wndproc_popup(
    hwnd: HWND,
    msg: UINT,
    w: WPARAM,
    l: LPARAM,
) -> LRESULT {
    // SAFETY: the contract above; `l` and `w` are read as their messages define.
    unsafe {
        match msg {
            WM_PAINT => {
                paint_popup_window(hwnd);
                0
            }
            WM_ERASEBKGND => 1,
            WM_MOUSEMOVE => {
                on_popup_move(hwnd, mouse_point(l));
                0
            }
            WM_MOUSELEAVE => {
                track_leave(hwnd);
                0
            }
            WM_LBUTTONUP => {
                on_popup_click(hwnd, mouse_point(l));
                0
            }
            WM_KEYDOWN => {
                popup_key(hwnd, w & 0xffff);
                0
            }
            WM_KILLFOCUS => {
                // A submenu never takes the focus, so losing it means the person
                // clicked somewhere else: the menu is finished.
                if popup_index(hwnd) == Some(0) {
                    close();
                }
                0
            }
            WM_CLOSE => {
                close();
                0
            }
            _ => DefWindowProcW(hwnd, msg, w, l),
        }
    }
}

fn on_popup_move(hwnd: HWND, pt: POINT) {
    let Some(popup) = popup_ref(hwnd) else { return };
    let index = index_at(popup, pt.x, pt.y);
    let previous = popup.hot;
    let open_sub = popup.open_sub.map(|(i, _)| i);
    if index == previous && index.is_some() {
        return;
    }
    let kind = index.map(|i| popup.items[i].kind);
    if let Some(p) = app().menus.stack.iter_mut().find(|p| p.hwnd == hwnd) {
        p.hot = index;
    }
    invalidate_popup(hwnd);
    match (index, kind) {
        (Some(index), Some(Kind::Submenu(items))) => {
            if open_sub != Some(index) {
                open_submenu(hwnd, index, items);
            }
        }
        _ => {
            if open_sub.is_some() {
                close_submenus_after(hwnd);
            }
        }
    }
}

fn on_popup_click(hwnd: HWND, pt: POINT) {
    let Some(popup) = popup_ref(hwnd) else { return };
    let Some(index) = index_at(popup, pt.x, pt.y) else {
        return;
    };
    match popup.items[index].kind {
        Kind::Command => {
            let cmd = popup.items[index].cmd;
            close();
            crate::commands::command(cmd);
        }
        Kind::Submenu(items) => open_submenu(hwnd, index, items),
        Kind::Separator => {}
    }
}

fn paint_popup_window(hwnd: HWND) {
    let mut ps = PAINTSTRUCT::default();
    // SAFETY: the paint cycle of our own popup.
    let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
    if hdc.is_null() {
        return;
    }
    let pal = app().pal;
    let found = popup_ref(hwnd).map(|p| (p.items, p.hot, p.open_sub, p.rect));
    if let Some(s) = Surface::begin(hwnd) {
        if let Some((items, hot, open_sub, rect)) = found {
            let popup = Popup {
                hwnd,
                items,
                hot,
                open_sub,
                rect,
            };
            paint_popup(&s, &pal, &popup);
        }
        s.present(hdc);
        s.finish();
    }
    // SAFETY: the cycle opened above.
    unsafe {
        EndPaint(hwnd, &ps);
    }
}

fn index_at(popup: &Popup, x: i32, y: i32) -> Option<usize> {
    for i in 0..popup.items.len() {
        if popup.items[i].kind != Kind::Separator && hit(&item_rect(popup, i), x, y) {
            return Some(i);
        }
    }
    None
}

fn invalidate_popup(hwnd: HWND) {
    // SAFETY: a popup of our own.
    unsafe {
        InvalidateRect(hwnd, std::ptr::null(), 0);
    }
}

fn open_submenu(parent: HWND, index: usize, items: &'static [Item]) {
    close_submenus_after(parent);
    let Some(parent_rect) = popup_ref(parent).map(|p| item_rect(p, index)) else {
        return;
    };
    let left = parent_rect.right - d(4);
    let top = parent_rect.top - d(4);
    if let Some(hwnd) = create_popup(items, left, top) {
        let rect = RECT {
            left,
            top,
            right: left + popup_width(items),
            bottom: top + popup_height(items),
        };
        let position = app().menus.stack.len();
        app().menus.stack.push(Popup {
            hwnd,
            items,
            hot: None,
            open_sub: None,
            rect,
        });
        if let Some(p) = app().menus.stack.get_mut(position - 1) {
            p.open_sub = Some((index, position));
        }
    }
}

/// Close every popup above `parent`, which is what leaving a submenu does.
fn close_submenus_after(parent: HWND) {
    let a = app();
    let Some(at) = a.menus.stack.iter().position(|p| p.hwnd == parent) else {
        return;
    };
    while a.menus.stack.len() > at + 1 {
        if let Some(popup) = a.menus.stack.pop() {
            // SAFETY: our own popup window.
            unsafe {
                DestroyWindow(popup.hwnd);
            }
        }
    }
    if let Some(p) = a.menus.stack.get_mut(at) {
        p.open_sub = None;
    }
}

fn track_leave(hwnd: HWND) {
    let mut tme = TRACKMOUSEEVENT {
        cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as DWORD,
        dwFlags: TME_LEAVE,
        hwndTrack: hwnd,
        dwHoverTime: 0,
    };
    // SAFETY: the struct is the documented size and names this popup.
    unsafe {
        TrackMouseEvent(&mut tme);
    }
}

fn popup_key(hwnd: HWND, vk: usize) {
    let Some(at) = popup_index(hwnd) else { return };
    let a = app();
    let items = a.menus.stack[at].items;
    let hot = a.menus.stack[at].hot;
    match vk {
        VK_ESCAPE => close(),
        VK_DOWN | VK_UP => {
            let count = items.len();
            if count == 0 {
                return;
            }
            let mut next = match hot {
                None => {
                    if vk == VK_DOWN {
                        0
                    } else {
                        count - 1
                    }
                }
                Some(current) => {
                    if vk == VK_DOWN {
                        (current + 1) % count
                    } else {
                        (current + count - 1) % count
                    }
                }
            };
            for _ in 0..count {
                if items[next].kind != Kind::Separator {
                    break;
                }
                next = (next + 1) % count;
            }
            if let Some(p) = a.menus.stack.get_mut(at) {
                p.hot = Some(next);
            }
            invalidate_popup(hwnd);
        }
        VK_RETURN | VK_SPACE => {
            if let Some(index) = hot {
                match items[index].kind {
                    Kind::Command => {
                        let cmd = items[index].cmd;
                        close();
                        crate::commands::command(cmd);
                    }
                    Kind::Submenu(sub) => open_submenu(hwnd, index, sub),
                    Kind::Separator => {}
                }
            }
        }
        VK_RIGHT => {
            if at == 0 {
                let submenu = hot.and_then(|index| match items[index].kind {
                    Kind::Submenu(sub) => Some((index, sub)),
                    _ => None,
                });
                match submenu {
                    Some((index, sub)) => open_submenu(hwnd, index, sub),
                    None => {
                        if let Some(open) = a.menus.open {
                            let keyboard = a.menus.keyboard;
                            open_menu((open + 1) % ROOTS.len(), keyboard);
                        }
                    }
                }
            }
        }
        VK_LEFT => {
            if at == 0 {
                if let Some(open) = a.menus.open {
                    let keyboard = a.menus.keyboard;
                    open_menu((open + ROOTS.len() - 1) % ROOTS.len(), keyboard);
                }
            } else {
                let parent = a.menus.stack[at - 1].hwnd;
                close_submenus_after(parent);
            }
        }
        _ => {}
    }
}

/// Alt or F10: open the first menu for the keyboard, or close what is open.
pub fn on_alt() {
    if app().menus.is_open() {
        close();
    } else {
        open_menu(0, true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_root_has_a_title_and_items() {
        assert_eq!(ROOTS.len(), 4);
        for (title, items) in ROOTS {
            assert!(title.starts_with('&'), "{title} has an access key");
            assert!(!items.is_empty(), "{title} has items");
        }
    }

    #[test]
    fn an_item_either_has_a_command_or_is_a_separator_or_has_a_submenu() {
        let all = [FILE, ARCHIVE, TOOLS, HELP];
        for menu in all {
            for item in menu {
                match item.kind {
                    Kind::Command => assert!(item.cmd > 0, "{} has a command", item.label),
                    Kind::Separator => assert!(item.label.is_empty()),
                    Kind::Submenu(sub) => {
                        assert!(item.cmd == 0);
                        assert!(!sub.is_empty(), "{} has items", item.label);
                    }
                }
            }
        }
    }

    #[test]
    fn the_labels_and_shortcuts_split_at_the_tab() {
        assert_eq!(
            label_parts("&Open archive...\tCtrl+O"),
            ("&Open archive...", Some("Ctrl+O"))
        );
        assert_eq!(label_parts("&Close archive"), ("&Close archive", None));
        assert_eq!(plain("&Open"), "Open");
        assert_eq!(plain("E&xit"), "Exit");
    }

    #[test]
    fn the_four_titles_do_not_overlap() {
        let mut last = 0;
        for i in 0..4 {
            let r = title_rect(i);
            assert!(r.left >= last);
            assert!(r.right > r.left);
            last = r.right;
        }
    }
}
