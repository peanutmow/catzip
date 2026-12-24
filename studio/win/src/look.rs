// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! The look: one palette per mode, the accent, and the geometry the window's own
//! chrome is built from.
//!
//! Everything the program paints reads its colours from here, so light and dark
//! can never drift apart: there is one `Palette::of(dark, accent)` and the rest of
//! the UI asks for a named colour, never for a system index. The two palettes are
//! WinRAR's own: a light grey with a blue-tinted selection, and a dark grey with a
//! lighter grey for what is under the pointer.
//!
//! This module is deliberately free of Win32 calls - it takes the accent as a
//! number and returns numbers - so the maths can be tested without a window.

/// A colour, 8 bits a channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rgb {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl Rgb {
    pub const fn new(r: u8, g: u8, b: u8) -> Rgb {
        Rgb { r, g, b }
    }

    /// `0x00BBGGRR`, which is what a `COLORREF` and the DWM's accent value use.
    pub const fn from_colorref(value: u32) -> Rgb {
        Rgb {
            r: (value & 0xff) as u8,
            g: ((value >> 8) & 0xff) as u8,
            b: ((value >> 16) & 0xff) as u8,
        }
    }

    pub const fn to_colorref(self) -> u32 {
        (self.r as u32) | ((self.g as u32) << 8) | ((self.b as u32) << 16)
    }

    /// `0xRRGGBB`, the order the accent is stored in under `DWM\AccentColor`.
    pub const fn from_rgb_hex(value: u32) -> Rgb {
        Rgb {
            r: ((value >> 16) & 0xff) as u8,
            g: ((value >> 8) & 0xff) as u8,
            b: (value & 0xff) as u8,
        }
    }

    /// Straight-line mix, `t` in 0..=255, with `t = 0` this colour.
    pub fn mix(self, other: Rgb, t: u8) -> Rgb {
        let t = t as u32;
        let inv = 255 - t;
        let f = |a: u8, b: u8| (((a as u32) * inv + (b as u32) * t + 127) / 255) as u8;
        Rgb {
            r: f(self.r, other.r),
            g: f(self.g, other.g),
            b: f(self.b, other.b),
        }
    }

    /// The colour that reads on top of this one: dark text on a light fill.
    pub fn on(self) -> Rgb {
        let luma = (self.r as u32 * 299 + self.g as u32 * 587 + self.b as u32 * 114) / 1000;
        if luma > 140 {
            Rgb::new(0x1b, 0x1b, 0x1f)
        } else {
            Rgb::new(0xff, 0xff, 0xff)
        }
    }
}

/// The accent the person set in Windows, as the DWM reports it. `None` - no value
/// stored, or a colour so light it would vanish on a light palette - falls back to
/// the blue this program ships with.
pub fn accent_from(value: Option<u32>) -> Rgb {
    const FALLBACK: Rgb = Rgb::new(0x0f, 0x6c, 0xbd);
    match value {
        Some(raw) if raw != 0 => {
            let c = Rgb::from_rgb_hex(raw);
            // A near-white or near-black accent is unusable as a fill: keep the
            // fallback rather than draw something invisible.
            let luma = (c.r as u32 * 299 + c.g as u32 * 587 + c.b as u32 * 114) / 1000;
            if (30..=225).contains(&luma) {
                c
            } else {
                FALLBACK
            }
        }
        _ => FALLBACK,
    }
}

/// One mode's colours.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    pub dark: bool,
    /// Behind the chrome: title bar, toolbar, status bar.
    pub bg: Rgb,
    /// The list's and fields' own fill.
    pub surface: Rgb,
    /// A control that sits on `bg` but needs its own fill (a button, the path bar).
    pub raised: Rgb,
    pub text: Rgb,
    /// Secondary text: the toolbar's labels, a column header, a hint.
    pub dim: Rgb,
    pub border: Rgb,
    /// Under the pointer.
    pub hover: Rgb,
    /// Held down.
    pub active: Rgb,
    pub selection: Rgb,
    pub selection_text: Rgb,
    pub accent: Rgb,
    pub on_accent: Rgb,
}

impl Palette {
    pub fn light(accent: Rgb) -> Palette {
        Palette {
            dark: false,
            bg: Rgb::new(0xf0, 0xf0, 0xf0),
            surface: Rgb::new(0xff, 0xff, 0xff),
            raised: Rgb::new(0xf7, 0xf7, 0xf7),
            text: Rgb::new(0x1b, 0x1b, 0x1f),
            dim: Rgb::new(0x6a, 0x6a, 0x72),
            border: Rgb::new(0xd4, 0xd4, 0xd8),
            hover: Rgb::new(0xe4, 0xe6, 0xea),
            active: Rgb::new(0xd6, 0xd9, 0xdf),
            selection: Rgb::new(0xcc, 0xe4, 0xf7),
            selection_text: Rgb::new(0x10, 0x1b, 0x24),
            accent,
            on_accent: accent.on(),
        }
    }

    pub fn dark(accent: Rgb) -> Palette {
        // A dark palette needs a lighter accent: the light mode's blue on #2b2b2b
        // is a smudge, so it is mixed towards white before it is used as a fill.
        let accent = accent.mix(Rgb::new(0xff, 0xff, 0xff), 70);
        Palette {
            dark: true,
            bg: Rgb::new(0x2b, 0x2b, 0x2b),
            surface: Rgb::new(0x22, 0x22, 0x22),
            raised: Rgb::new(0x33, 0x33, 0x33),
            text: Rgb::new(0xed, 0xed, 0xf0),
            dim: Rgb::new(0xa2, 0xa2, 0xaa),
            border: Rgb::new(0x3c, 0x3c, 0x3c),
            hover: Rgb::new(0x38, 0x38, 0x38),
            active: Rgb::new(0x42, 0x42, 0x42),
            selection: Rgb::new(0x2c, 0x4a, 0x66),
            selection_text: Rgb::new(0xf4, 0xf8, 0xff),
            accent,
            on_accent: accent.on(),
        }
    }

    pub fn of(dark: bool, accent: Rgb) -> Palette {
        if dark {
            Palette::dark(accent)
        } else {
            Palette::light(accent)
        }
    }

    /// The fill of a toolbar button: nothing, hover, or held.
    pub fn button_fill(&self, hover_t: u8, pressed: bool) -> Option<Rgb> {
        if pressed {
            Some(self.active)
        } else if hover_t > 0 {
            Some(self.bg.mix(self.hover, hover_t))
        } else {
            None
        }
    }
}

/// The window's own corners, in pixels at 96 dpi: rounded frame, square contents.
pub const FRAME_RADIUS: i32 = 8;
/// A toolbar button's hover fill, and a dialog button's, are rounded; fields and
/// list rows are not.
pub const BUTTON_RADIUS: i32 = 4;
/// How long a hover fill takes to arrive, in milliseconds.
pub const FADE_MS: i32 = 120;
/// One animation step, in milliseconds: 16 ms is a frame of a 60 Hz display.
pub const FADE_STEP_MS: i32 = 16;

/// The hover fraction after `elapsed` milliseconds of a `FADE_MS` fade: 0 is the
/// idle state, 255 the fully hovered one.
pub fn fade(elapsed: i32) -> u8 {
    if elapsed <= 0 {
        return 0;
    }
    if elapsed >= FADE_MS {
        return 255;
    }
    ((elapsed as i64 * 255) / FADE_MS as i64) as u8
}

/// Standard heights, in pixels at 96 dpi.
pub const TITLE_HEIGHT: i32 = 36;
pub const TOOLBAR_HEIGHT: i32 = 72;
pub const PATH_HEIGHT: i32 = 36;
pub const ROW_HEIGHT: i32 = 32;
pub const HEADER_HEIGHT: i32 = 32;
pub const STATUS_HEIGHT: i32 = 26;
pub const PRIMARY_BUTTON_WIDTH: i32 = 96;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_two_palettes_are_actually_different() {
        let a = accent_from(Some(0x00d77800));
        let light = Palette::of(false, a);
        let dark = Palette::of(true, a);
        assert!(!light.dark && dark.dark);
        assert!(light.bg.r > 0xc0, "the light chrome is light");
        assert!(dark.bg.r < 0x40, "the dark chrome is dark");
        assert!(
            light.text.r < 0x40 && dark.text.r > 0xc0,
            "and so is the text"
        );
        // Every fill in a mode must differ from the other mode's, or a control
        // would be invisible in one of them.
        for (l, d) in [
            (light.bg, dark.bg),
            (light.surface, dark.surface),
            (light.raised, dark.raised),
            (light.hover, dark.hover),
        ] {
            assert_ne!(l, d);
        }
    }

    #[test]
    fn text_on_a_fill_is_readable_in_both_modes() {
        let a = accent_from(None);
        for palette in [Palette::light(a), Palette::dark(a)] {
            for fill in [
                palette.bg,
                palette.surface,
                palette.selection,
                palette.accent,
            ] {
                let on = fill.on();
                let luma = |c: Rgb| (c.r as i32 + c.g as i32 + c.b as i32) / 3;
                assert!(
                    (luma(fill) - luma(on)).abs() > 60,
                    "text {:?} on fill {:?} is a smudge",
                    on,
                    fill
                );
            }
        }
    }

    #[test]
    fn an_accent_comes_from_the_dwm_value_or_falls_back() {
        // The DWM stores RRGGBB here: 0x00d77800 is a green accent.
        let green = accent_from(Some(0x00d7_7800));
        assert_eq!(green, Rgb::new(0xd7, 0x78, 0x00));
        // White, black and "nothing stored" all fall back to the shipped blue,
        // because none of them can carry white text or show on a light window.
        assert_eq!(accent_from(Some(0x00ff_ffff)), Rgb::new(0x0f, 0x6c, 0xbd));
        assert_eq!(accent_from(Some(0)), Rgb::new(0x0f, 0x6c, 0xbd));
        assert_eq!(accent_from(None), Rgb::new(0x0f, 0x6c, 0xbd));
    }

    #[test]
    fn a_colourref_round_trips() {
        let c = Rgb::new(0x12, 0x34, 0x56);
        assert_eq!(Rgb::from_colorref(c.to_colorref()), c);
        assert_eq!(c.to_colorref(), 0x0056_3412);
    }

    #[test]
    fn the_fade_rises_to_full_and_stays_there() {
        assert_eq!(fade(-5), 0);
        assert_eq!(fade(0), 0);
        assert!(fade(FADE_MS / 2) > 100 && fade(FADE_MS / 2) < 155);
        assert_eq!(fade(FADE_MS), 255);
        assert_eq!(fade(FADE_MS * 4), 255);
        // Monotonic, so a repaint can never flicker backwards.
        let mut last = 0;
        for ms in (0..=FADE_MS).step_by(8) {
            let v = fade(ms);
            assert!(v >= last);
            last = v;
        }
    }

    #[test]
    fn a_button_fill_only_exists_when_the_pointer_is_on_it() {
        let palette = Palette::light(accent_from(None));
        assert_eq!(palette.button_fill(0, false), None);
        assert_eq!(palette.button_fill(0, true), Some(palette.active));
        let half = palette
            .button_fill(128, false)
            .expect("a hovered button has a fill");
        assert_ne!(half, palette.bg);
        assert_eq!(palette.button_fill(255, false), Some(palette.hover));
    }
}
