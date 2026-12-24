// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! Drawing without flicker: a paint module, not a toolkit.
//!
//! One [`Surface`] per `WM_PAINT` - a 32-bit top-down memory bitmap the whole
//! client area is composed on - and then a single `BitBlt` onto the window. The
//! window answers `WM_ERASEBKGND` with 1 and paints its background here instead,
//! which is what removes the flash a resize used to show.
//!
//! The primitives are the ones this program's own chrome needs and no more:
//! rectangles, rounded rectangles, hairlines, text in the one system font, and an
//! icon tinted to a colour. An icon is the one thing that needs a real blend: the
//! assets are white premultiplied BGRA, so tinting is a per-channel multiply and
//! `AlphaBlend` with `AC_SRC_ALPHA` puts it down with its own antialiased edges.

use std::cell::RefCell;

use crate::app::app;
use crate::ffi::*;
use crate::look::Rgb;

/// A memory surface the size of the window's client area.
pub struct Surface {
    pub hdc: HDC,
    bitmap: HBITMAP,
    old: HGDIOBJ,
    width: i32,
    height: i32,
    bits: *mut u8,
}

impl Surface {
    /// Begin a paint on `hwnd`: a memory DC with a 32-bit bitmap of its client
    /// size, and the window's font selected into it.
    ///
    /// Returns `None` for a window with no area, which happens for one frame
    /// while a window is being created or minimised; nothing is painted then.
    pub fn begin(hwnd: HWND) -> Option<Surface> {
        let mut rc = RECT::default();
        // SAFETY: `hwnd` is a live window of this thread and `rc` is a local.
        if unsafe { GetClientRect(hwnd, &mut rc) } == 0 {
            return None;
        }
        Surface::new(rc.right - rc.left, rc.bottom - rc.top, app().font)
    }

    /// A surface of a given size with a given font selected, which is what a test
    /// drives without a window.
    pub fn new(width: i32, height: i32, font: HFONT) -> Option<Surface> {
        if width <= 0 || height <= 0 {
            return None;
        }
        // SAFETY: a DIB section of the size just measured, selected into a fresh
        // memory DC; every handle is owned by the returned `Surface` and released
        // by `finish`.
        unsafe {
            let hdc = CreateCompatibleDC(std::ptr::null_mut());
            if hdc.is_null() {
                return None;
            }
            let info = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as DWORD,
                    biWidth: width,
                    // Negative: a top-down bitmap, so row 0 is the top row and the
                    // coordinates below are the ones the caller thinks in.
                    biHeight: -height,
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
            let bitmap = CreateDIBSection(
                hdc,
                &info,
                DIB_RGB_COLORS,
                &mut bits,
                std::ptr::null_mut(),
                0,
            );
            if bitmap.is_null() || bits.is_null() {
                DeleteDC(hdc);
                return None;
            }
            let old = SelectObject(hdc, bitmap as HGDIOBJ);
            if !font.is_null() {
                SelectObject(hdc, font as HGDIOBJ);
            }
            SetBkMode(hdc, TRANSPARENT_BK);
            Some(Surface {
                hdc,
                bitmap,
                old,
                width,
                height,
                bits: bits as *mut u8,
            })
        }
    }

    pub fn size(&self) -> (i32, i32) {
        (self.width, self.height)
    }

    /// Fill a rectangle.
    pub fn fill(&self, r: RECT, c: Rgb) {
        if r.right <= r.left || r.bottom <= r.top {
            return;
        }
        // SAFETY: a device context this surface owns and a local rectangle; the
        // brush is made for this call and deleted after it.
        unsafe {
            let brush = CreateSolidBrush(c.to_colorref());
            if brush.is_null() {
                return;
            }
            FillRect(self.hdc, &r, brush);
            DeleteObject(brush as HGDIOBJ);
        }
    }

    /// Fill a rectangle with rounded corners of `radius`: the middle band in one
    /// fill and a narrower strip per corner row, so the edge is a quarter circle
    /// without a pen or a path.
    pub fn fill_rounded(&self, r: RECT, c: Rgb, radius: i32) {
        for span in rounded_spans(r, radius) {
            self.fill(span, c);
        }
    }

    /// A one pixel line along the inside of `r`, rounded like `fill_rounded`.
    pub fn stroke_rounded(&self, r: RECT, c: Rgb, radius: i32) {
        let radius = radius.clamp(0, r.right - r.left).clamp(0, r.bottom - r.top);
        if radius <= 0 {
            self.hairline(r.left, r.top, r.right, c);
            self.hairline(r.left, r.bottom - 1, r.right, c);
            self.vline(r.left, r.top, r.bottom, c);
            self.vline(r.right - 1, r.top, r.bottom, c);
            return;
        }
        // The corners: one pixel per row on each side, following the same circle
        // the fill follows.
        let h = r.bottom - r.top;
        for y in 0..radius {
            let inset = corner_inset(y, radius);
            let top = r.top + y;
            let bottom = r.bottom - 1 - y;
            self.fill(rect(r.left + inset, top, r.left + inset + 1, top + 1), c);
            self.fill(rect(r.right - 1 - inset, top, r.right - inset, top + 1), c);
            let _ = h;
            self.fill(
                rect(r.left + inset, bottom, r.left + inset + 1, bottom + 1),
                c,
            );
            self.fill(
                rect(r.right - 1 - inset, bottom, r.right - inset, bottom + 1),
                c,
            );
        }
        // The four straight edges, between the corners.
        if r.right - radius > r.left + radius {
            self.hairline(r.left + radius, r.top, r.right - radius, c);
            self.hairline(r.left + radius, r.bottom - 1, r.right - radius, c);
        }
        if r.bottom - radius > r.top + radius {
            self.vline(r.left, r.top + radius, r.bottom - radius, c);
            self.vline(r.right - 1, r.top + radius, r.bottom - radius, c);
        }
    }

    /// A horizontal one pixel line from `x0` to `x1` at `y`.
    pub fn hairline(&self, x0: i32, y: i32, x1: i32, c: Rgb) {
        self.fill(rect(x0, y, x1, y + 1), c);
    }

    /// A vertical one pixel line from `y0` to `y1` at `x`.
    pub fn vline(&self, x: i32, y0: i32, y1: i32, c: Rgb) {
        self.fill(rect(x, y0, x + 1, y1), c);
    }

    /// Draw one line of text in the surface's font, clipped to `r`.
    pub fn text(&self, r: RECT, s: &str, c: Rgb, flags: UINT) -> i32 {
        if s.is_empty() || r.right <= r.left {
            return 0;
        }
        let wide: Vec<u16> = s.encode_utf16().collect();
        let mut r = r;
        // SAFETY: a NUL-free slice of UTF-16 with its length, a device context
        // this surface owns, and a local rectangle.
        unsafe {
            SetTextColor(self.hdc, c.to_colorref());
            SetBkMode(self.hdc, TRANSPARENT_BK);
            DrawTextW(
                self.hdc,
                wide.as_ptr(),
                wide.len() as i32,
                &mut r,
                flags | DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX,
            )
        }
    }

    /// Draw one line of text, letting `&` mark an access key: Windows underlines
    /// the letter after it, which is what a menu wants.
    pub fn text_prefix(&self, r: RECT, s: &str, c: Rgb, flags: UINT) -> i32 {
        if s.is_empty() || r.right <= r.left {
            return 0;
        }
        let wide: Vec<u16> = s.encode_utf16().collect();
        let mut r = r;
        // SAFETY: a slice of UTF-16 with its length, this surface's device
        // context, and a local rectangle.
        unsafe {
            SetTextColor(self.hdc, c.to_colorref());
            SetBkMode(self.hdc, TRANSPARENT_BK);
            DrawTextW(
                self.hdc,
                wide.as_ptr(),
                wide.len() as i32,
                &mut r,
                flags | DT_SINGLELINE | DT_VCENTER,
            )
        }
    }

    /// The width one line of text takes in the surface's font, for laying out a
    /// menu or a label before it is drawn.
    pub fn text_width(&self, s: &str) -> i32 {
        let wide: Vec<u16> = s.encode_utf16().collect();
        let mut size = POINT::default();
        // SAFETY: a slice and its length, and a local out-parameter.
        let ok =
            unsafe { GetTextExtentPoint32W(self.hdc, wide.as_ptr(), wide.len() as i32, &mut size) };
        if ok == 0 {
            0
        } else {
            size.x
        }
    }

    /// Draw an icon tinted to `c`, its top-left at (`x`, `y`), at `px` pixels.
    pub fn icon(&self, name: &str, px: i32, x: i32, y: i32, c: Rgb) {
        let Some((bmp_hdc, _)) = icon_surface(name, px, c) else {
            return;
        };
        let blend = BLENDFUNCTION {
            BlendOp: AC_SRC_OVER,
            BlendFlags: 0,
            SourceConstantAlpha: 255,
            AlphaFormat: AC_SRC_ALPHA,
        };
        // SAFETY: two device contexts owned by this program and the icon's own
        // size; the source pixels are premultiplied BGRA, which is what the
        // AC_SRC_ALPHA flag means.
        unsafe {
            AlphaBlend(self.hdc, x, y, px, px, bmp_hdc, 0, 0, px, px, blend);
        }
    }

    /// Clip every later drawing operation to `r` until the returned token is
    /// handed back to [`Surface::pop_clip`].
    pub fn push_clip(&self, r: RECT) -> i32 {
        // SAFETY: this surface's own device context, and coordinates inside it.
        unsafe {
            let saved = SaveDC(self.hdc);
            IntersectClipRect(self.hdc, r.left, r.top, r.right, r.bottom);
            saved
        }
    }

    pub fn pop_clip(&self, saved: i32) {
        // SAFETY: the token `push_clip` returned, restored once.
        unsafe {
            RestoreDC(self.hdc, saved);
        }
    }

    /// Blit the composed surface onto a device context - the window's, from
    /// `BeginPaint` - and never the other way round.
    pub fn present(&self, target: HDC) {
        if target.is_null() {
            return;
        }
        // SAFETY: both contexts are live for the duration of the call and the
        // source is exactly the rectangle copied.
        unsafe {
            BitBlt(
                target,
                0,
                0,
                self.width,
                self.height,
                self.hdc,
                0,
                0,
                SRCCOPY,
            );
        }
    }

    /// One pixel of the composed surface, for a test that checks what a paint
    /// actually put down. Debug builds and tests only: a paint never reads back.
    pub fn pixel(&self, x: i32, y: i32) -> (u8, u8, u8, u8) {
        if x < 0 || y < 0 || x >= self.width || y >= self.height {
            return (0, 0, 0, 0);
        }
        let idx = ((y * self.width + x) as usize) * 4;
        // SAFETY: the index is inside the bitmap `new` allocated, whose size is
        // width * height * 4 bytes and whose pixels are exactly that layout.
        let p = unsafe { std::slice::from_raw_parts(self.bits.add(idx), 4) };
        (p[0], p[1], p[2], p[3])
    }

    /// Release the memory bitmap and its device context.
    pub fn finish(self) {
        // SAFETY: the handles were created in `new` and are released exactly once,
        // here; the bitmap is deselected before it is deleted.
        unsafe {
            SelectObject(self.hdc, self.old);
            DeleteObject(self.bitmap as HGDIOBJ);
            DeleteDC(self.hdc);
        }
    }
}

/// How far a corner row is inset from the rectangle's edge: the quarter circle
/// `radius` pixels across, expressed in whole pixels.
fn corner_inset(y: i32, radius: i32) -> i32 {
    if y >= radius {
        return 0;
    }
    let dy = (radius - 1 - y) as f64;
    let r = radius as f64;
    let dx = (r * r - dy * dy).max(0.0).sqrt();
    (r - dx).round().max(0.0) as i32
}

/// The rectangles that make up a rounded fill, in paint order: one strip per
/// corner row and the full body between them. Pure arithmetic, so the geometry of
/// a rounded button can be tested without a window.
pub fn rounded_spans(r: RECT, radius: i32) -> Vec<RECT> {
    let w = r.right - r.left;
    let h = r.bottom - r.top;
    if w <= 0 || h <= 0 {
        return Vec::new();
    }
    let radius = radius.min(w / 2).min(h / 2).max(0);
    if radius == 0 {
        return vec![r];
    }
    let mut out = Vec::with_capacity((radius * 2 + 1) as usize);
    for y in 0..h {
        let inset = if y < radius {
            corner_inset(y, radius)
        } else if y >= h - radius {
            corner_inset(h - 1 - y, radius)
        } else {
            0
        };
        out.push(rect(
            r.left + inset,
            r.top + y,
            r.right - inset,
            r.top + y + 1,
        ));
    }
    out
}

/// One tinted icon bitmap and the device context it is selected into, kept for
/// the life of the process: the window asks for the same dozen icons on every
/// paint, and a bitmap per paint would leak one per message.
struct Tinted {
    name: &'static str,
    px: u32,
    colour: u32,
    hdc: HDC,
}

thread_local! {
    static ICONS: RefCell<Vec<Tinted>> = const { RefCell::new(Vec::new()) };
}

fn icon_surface(name: &str, px: i32, c: Rgb) -> Option<(HDC, u32)> {
    if px <= 0 {
        return None;
    }
    let px = px as u32;
    ICONS.with(|cache| {
        let mut cache = cache.borrow_mut();
        if let Some(hit) = cache
            .iter()
            .find(|t| t.name == name && t.px == px && t.colour == c.to_colorref())
        {
            return Some((hit.hdc, px));
        }
        // SAFETY: every handle is owned here for the life of the process, which
        // is what a cache of a dozen icons wants.
        unsafe {
            let data = crate::icons::image(name, px);
            let side = crate::icons::size_for(px);
            let info = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as DWORD,
                    biWidth: side as i32,
                    biHeight: -(side as i32),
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
            let hdc = CreateCompatibleDC(std::ptr::null_mut());
            if hdc.is_null() {
                return None;
            }
            let bitmap = CreateDIBSection(
                hdc,
                &info,
                DIB_RGB_COLORS,
                &mut bits,
                std::ptr::null_mut(),
                0,
            );
            if bitmap.is_null() || bits.is_null() {
                DeleteDC(hdc);
                return None;
            }
            SelectObject(hdc, bitmap as HGDIOBJ);
            // The asset is white premultiplied, so its red channel *is* its
            // alpha: multiplying every channel by the wanted colour keeps the
            // coverage and changes the hue in one pass, straight into the DIB.
            let dst = std::slice::from_raw_parts_mut(bits as *mut u8, data.len());
            let (r, g, b) = (c.r as u32, c.g as u32, c.b as u32);
            for (pixel, src) in dst.chunks_exact_mut(4).zip(data.chunks_exact(4)) {
                // The coverage is the asset's own alpha; a Lucide glyph also has
                // its colour in the same channel, a shaded Papirus glyph does not.
                let a = src[3] as u32;
                pixel[0] = ((b * a) / 255) as u8;
                pixel[1] = ((g * a) / 255) as u8;
                pixel[2] = ((r * a) / 255) as u8;
                pixel[3] = a as u8;
            }
            cache.push(Tinted {
                // The name is a `&'static str` from `icons::image`'s match arms;
                // storing the one in `icons::ORDER` keeps the borrow static.
                name: static_name(name),
                px,
                colour: c.to_colorref(),
                hdc,
            });
            Some((hdc, px))
        }
    })
}

/// A static name for an icon, so the cache can hold it: every name is one of the
/// literals in `icons.rs`, and an unknown one is a programming error there.
fn static_name(name: &str) -> &'static str {
    for known in crate::icons::ALL {
        if known == name {
            return known;
        }
    }
    crate::icons::ALL[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rounded_fill_covers_every_row_exactly_once() {
        let r = rect(10, 20, 110, 60);
        let spans = rounded_spans(r, 8);
        assert_eq!(spans.len(), 40, "one strip per row");
        assert_eq!(spans[0].top, 20);
        assert_eq!(spans[39].top, 59);
        // The rows are contiguous and inside the rectangle.
        for (i, s) in spans.iter().enumerate() {
            assert_eq!(s.top, 20 + i as i32);
            assert_eq!(s.bottom, s.top + 1);
            assert!(s.left >= r.left && s.right <= r.right);
        }
        // The first and last rows are the narrow ones, the middle is the full
        // width.
        assert!(spans[0].left > r.left);
        assert!(spans[39].left > r.left);
        assert_eq!(spans[20].left, r.left);
        assert_eq!(spans[20].right, r.right);
    }

    #[test]
    fn a_rounded_fill_is_symmetric() {
        let r = rect(0, 0, 100, 40);
        let spans = rounded_spans(r, 6);
        for i in 0..6 {
            let top = &spans[i];
            let bottom = &spans[39 - i];
            assert_eq!(top.left, bottom.left);
            assert_eq!(top.right, bottom.right);
        }
    }

    #[test]
    fn a_radius_larger_than_the_rectangle_is_clamped_not_wrapped() {
        let r = rect(0, 0, 10, 4);
        for s in rounded_spans(r, 40) {
            assert!(s.left >= 0 && s.right <= 10 && s.bottom <= 4);
        }
        // A zero radius is one plain fill.
        assert_eq!(rounded_spans(rect(0, 0, 5, 5), 0).len(), 1);
        // And an empty rectangle makes no rectangles at all.
        assert!(rounded_spans(rect(5, 5, 5, 9), 4).is_empty());
    }

    #[test]
    fn an_icon_is_tinted_and_blended_onto_the_surface() {
        let Some(s) = Surface::new(32, 32, std::ptr::null_mut()) else {
            // A machine with no GDI is not this test's business.
            return;
        };
        s.fill(rect(0, 0, 32, 32), Rgb::new(0xf0, 0xf0, 0xf0));
        s.icon("logo", 16, 8, 8, Rgb::new(0x0f, 0x6c, 0xbd));
        // Somewhere in the icon's box a pixel must have changed away from the
        // background, and it must be the tinted colour rather than white.
        let mut changed = 0;
        let mut blue = 0;
        for y in 8..24 {
            for x in 8..24 {
                let (b, g, r, _) = s.pixel(x, y);
                if (r, g, b) != (0xf0, 0xf0, 0xf0) {
                    changed += 1;
                    if b > 0x80 && r < 0x90 {
                        blue += 1;
                    }
                }
            }
        }
        assert!(changed > 20, "an icon leaves more than {changed} pixels");
        assert!(blue > 10, "and they are the accent, not white");
        s.finish();
    }

    #[test]
    fn every_icon_name_is_known_to_the_cache() {
        assert!(super::static_name("open") == "open");
        assert_eq!(super::static_name("not-an-icon"), crate::icons::ALL[0]);
    }
}
