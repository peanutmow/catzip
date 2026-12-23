// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! CRC32C (Castagnoli) for headers and footers.
//!
//! A header CRC is cheap insurance against a torn write: it catches a damaged
//! length field before the reader trusts it to allocate.

const POLY: u32 = 0x82F6_3B78;

fn table() -> &'static [u32; 256] {
    use std::sync::OnceLock;
    static T: OnceLock<[u32; 256]> = OnceLock::new();
    T.get_or_init(|| {
        let mut t = [0u32; 256];
        let mut i = 0usize;
        while i < 256 {
            let mut c = i as u32;
            let mut k = 0;
            while k < 8 {
                c = if c & 1 != 0 { (c >> 1) ^ POLY } else { c >> 1 };
                k += 1;
            }
            t[i] = c;
            i += 1;
        }
        t
    })
}

/// CRC32C of `data` (initial value 0xFFFF_FFFF, final xor 0xFFFF_FFFF).
pub fn crc32c(data: &[u8]) -> u32 {
    let t = table();
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = t[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

/// Continue a CRC32C over more bytes, given the running value.
pub fn crc32c_update(mut crc: u32, data: &[u8]) -> u32 {
    let t = table();
    crc ^= 0xFFFF_FFFF;
    for &b in data {
        crc = t[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

#[cfg(test)]
mod tests {
    use super::crc32c;

    #[test]
    fn known_vectors() {
        assert_eq!(crc32c(b""), 0x0000_0000);
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(b"a"), 0xC1D0_4330);
        assert_eq!(crc32c(b"abc"), 0x364B_3FB7);
    }
}
