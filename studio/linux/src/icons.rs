// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! 16x16 single-colour icons, as bit masks.
//!
//! The look rules allow one kind of image: sixteen by sixteen, one colour, no
//! icon font, no PNG, no gradient, no emoji. A `u16` per row is that image - set
//! bits are painted in the widget's own foreground colour, clear bits stay
//! transparent - so the toolbar follows the theme without a line of code about
//! colours, and the same masks describe the Windows build's icons.

use gdk_pixbuf::{Colorspace, Pixbuf};
use gtk::prelude::*;

/// One row of a 16x16 mask, from the top, most significant bit leftmost.
pub type Icon = [u16; 16];

const SIDE: usize = 16;

pub const OPEN: Icon = [
    0b0000_0000_0000_0000,
    0b0000_0011_1110_0000,
    0b0000_0100_0001_0000,
    0b0000_1000_0000_1000,
    0b0001_0000_0000_0100,
    0b0010_0000_0000_0010,
    0b0100_0000_0000_0001,
    0b1000_0000_0000_0000,
    0b1000_0000_0000_0000,
    0b1000_0000_0000_0000,
    0b1000_0000_0000_0000,
    0b0100_0000_0000_0000,
    0b0010_0000_0000_0000,
    0b0001_1111_1111_1110,
    0b0000_0000_0000_0000,
    0b0000_0000_0000_0000,
];

pub const ADD: Icon = [
    0b0000_0000_0000_0000,
    0b0001_1111_1111_1000,
    0b0001_0000_0000_1000,
    0b0001_0000_0000_1000,
    0b0001_0001_1000_1000,
    0b0001_0001_1000_1000,
    0b0001_0001_1000_1000,
    0b0001_1111_1111_1000,
    0b0001_1111_1111_1000,
    0b0001_0001_1000_1000,
    0b0001_0001_1000_1000,
    0b0001_0001_1000_1000,
    0b0001_0000_0000_1000,
    0b0001_0000_0000_1000,
    0b0001_1111_1111_1000,
    0b0000_0000_0000_0000,
];

pub const EXTRACT_TO: Icon = [
    0b0000_0000_0000_0000,
    0b0000_0001_1000_0000,
    0b0000_0011_1100_0000,
    0b0000_0111_1110_0000,
    0b0000_1111_1111_0000,
    0b0000_0001_1000_0000,
    0b0000_0001_1000_0000,
    0b0000_0001_1000_0000,
    0b0000_0001_1000_0000,
    0b0000_0001_1000_0000,
    0b0000_0000_0000_0000,
    0b1000_0000_0000_0001,
    0b1000_0000_0000_0001,
    0b1000_0000_0000_0001,
    0b1111_1111_1111_1111,
    0b0000_0000_0000_0000,
];

pub const EXTRACT_HERE: Icon = [
    0b0000_0000_0000_0000,
    0b0000_0001_1000_0000,
    0b0000_0001_1000_0000,
    0b0000_0001_1000_0000,
    0b0000_0001_1000_0000,
    0b0000_0001_1000_0000,
    0b0000_1111_1111_0000,
    0b0000_0111_1110_0000,
    0b0000_0011_1100_0000,
    0b0000_0001_1000_0000,
    0b0000_0000_0000_0000,
    0b1000_0000_0000_0001,
    0b1000_0000_0000_0001,
    0b1000_0000_0000_0001,
    0b1111_1111_1111_1111,
    0b0000_0000_0000_0000,
];

pub const VIEW: Icon = [
    0b0000_0000_0000_0000,
    0b0000_1111_1110_0000,
    0b0000_1000_0010_0000,
    0b0000_1000_0010_0000,
    0b0000_1011_1110_0000,
    0b0000_1000_0000_0000,
    0b0000_1011_1110_0000,
    0b0000_1000_0000_0000,
    0b0000_1011_1100_0000,
    0b0000_1000_0000_0000,
    0b0000_1000_0000_0000,
    0b0000_1000_0000_0000,
    0b0000_1111_1110_0000,
    0b0000_0000_0000_0000,
    0b0000_0000_0000_0000,
    0b0000_0000_0000_0000,
];

pub const TEST: Icon = [
    0b0000_0000_0000_0000,
    0b0000_0000_0000_0000,
    0b0000_0000_0000_0010,
    0b0000_0000_0000_0110,
    0b0000_0000_0000_1100,
    0b0000_0000_0001_1000,
    0b0000_0000_0011_0000,
    0b0000_0000_0110_0000,
    0b1000_0000_1100_0000,
    0b1100_0001_1000_0000,
    0b0110_0011_0000_0000,
    0b0011_0110_0000_0000,
    0b0001_1100_0000_0000,
    0b0000_1000_0000_0000,
    0b0000_0000_0000_0000,
    0b0000_0000_0000_0000,
];

pub const VERIFY: Icon = [
    0b0000_0000_0000_0000,
    0b0000_1111_1111_0000,
    0b0001_0000_0000_1000,
    0b0010_0000_0000_0100,
    0b0010_0000_1000_0100,
    0b0010_0001_1100_0100,
    0b0010_0011_1000_0100,
    0b0010_0111_0001_0100,
    0b0010_0010_0011_0100,
    0b0010_0000_0110_0100,
    0b0001_0000_0000_1000,
    0b0000_1000_0001_0000,
    0b0000_0100_0010_0000,
    0b0000_0010_0100_0000,
    0b0000_0001_1000_0000,
    0b0000_0000_0000_0000,
];

pub const INFO: Icon = [
    0b0000_0000_0000_0000,
    0b0000_0001_1000_0000,
    0b0000_0001_1000_0000,
    0b0000_0001_1000_0000,
    0b0000_0000_0000_0000,
    0b0000_1111_1111_0000,
    0b0000_0001_1000_0000,
    0b0000_0001_1000_0000,
    0b0000_0001_1000_0000,
    0b0000_0001_1000_0000,
    0b0000_0001_1000_0000,
    0b0000_0000_0000_0000,
    0b0000_0000_0000_0000,
    0b0000_1111_1111_0000,
    0b0000_0000_0000_0000,
    0b0000_0000_0000_0000,
];

pub const REPAIR: Icon = [
    0b0000_0000_0000_0000,
    0b0000_0011_0000_0000,
    0b0000_0111_1000_0000,
    0b0000_0110_1100_0000,
    0b0000_0110_0110_0000,
    0b0000_0011_0011_0000,
    0b0000_0001_1001_1000,
    0b0000_0000_1100_1100,
    0b0000_0001_1110_0110,
    0b0000_0011_0011_0110,
    0b0000_0110_0001_1110,
    0b0000_1100_0000_0000,
    0b0001_1000_0000_0000,
    0b0001_0000_0000_0000,
    0b0000_0000_0000_0000,
    0b0000_0000_0000_0000,
];

pub const FIND: Icon = [
    0b0000_0000_0000_0000,
    0b0000_0011_1110_0000,
    0b0000_0100_0001_0000,
    0b0000_1000_0000_1000,
    0b0000_1000_0000_1000,
    0b0000_1000_0000_1000,
    0b0000_1000_0000_1000,
    0b0000_0100_0001_0000,
    0b0000_0011_1110_0000,
    0b0000_0000_0110_0000,
    0b0000_0000_0011_0000,
    0b0000_0000_0001_1000,
    0b0000_0000_0000_1100,
    0b0000_0000_0000_0000,
    0b0000_0000_0000_0000,
    0b0000_0000_0000_0000,
];

fn for_cmd(cmd: usize) -> Option<Icon> {
    match cmd {
        crate::CMD_OPEN => Some(OPEN),
        crate::CMD_ADD => Some(ADD),
        crate::CMD_EXTRACT_TO => Some(EXTRACT_TO),
        crate::CMD_EXTRACT_HERE => Some(EXTRACT_HERE),
        crate::CMD_VIEW => Some(VIEW),
        crate::CMD_TEST => Some(TEST),
        crate::CMD_VERIFY => Some(VERIFY),
        crate::CMD_INFO => Some(INFO),
        crate::CMD_REPAIR => Some(REPAIR),
        crate::CMD_FIND => Some(FIND),
        _ => None,
    }
}

/// The 16x16 RGBA image for one mask: set bits in `colour`, everything else
/// fully transparent. This is the only bitmap the program makes.
fn pixbuf(icon: &Icon, red: u8, green: u8, blue: u8) -> Pixbuf {
    let pixbuf = Pixbuf::new(Colorspace::Rgb, true, 8, SIDE as i32, SIDE as i32)
        .expect("a 16x16 RGBA pixbuf");
    for y in 0..SIDE {
        for x in 0..SIDE {
            if icon[y] & (1u16 << (15 - x)) != 0 {
                pixbuf.put_pixel(
                    x as u32,
                    y as u32,
                    red,
                    green,
                    blue,
                    u8::MAX,
                );
            }
        }
    }
    pixbuf
}

/// Give every tool button its mask, painted in the theme's own foreground colour
/// as it is at the moment the window is first shown.
pub fn install(a: &mut crate::App) {
    let colour = a.toolbar.style_context().color(gtk::StateFlags::NORMAL);
    let red = (colour.red() * 255.0).round() as u8;
    let green = (colour.green() * 255.0).round() as u8;
    let blue = (colour.blue() * 255.0).round() as u8;
    for (cmd, button) in a.tool_buttons.iter() {
        let Some(mask) = for_cmd(*cmd) else { continue };
        let image = gtk::Image::from_pixbuf(Some(&pixbuf(&mask, red, green, blue)));
        button.set_icon_widget(Some(&image));
        image.show();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_icon_is_sixteen_rows_of_sixteen_bits() {
        for icon in [OPEN, ADD, EXTRACT_TO, EXTRACT_HERE, VIEW, TEST, VERIFY, INFO, REPAIR, FIND] {
            assert_eq!(icon.len(), 16);
            assert!(icon.iter().any(|&row| row != 0), "no icon is blank");
        }
    }
}
