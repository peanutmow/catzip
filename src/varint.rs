// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! Little-endian LEB128-style varints for codec headers.

use crate::error::{Error, Result};

pub fn write_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

pub fn varint_len(mut v: u64) -> usize {
    let mut n = 1;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

pub fn read_varint(input: &[u8], pos: &mut usize) -> Result<u64> {
    let mut result: u64 = 0;
    let mut shift = 0;
    loop {
        let byte = *input.get(*pos).ok_or(Error::Truncated)?;
        *pos += 1;
        if shift >= 64 {
            return Err(Error::Corrupt("varint overflow"));
        }
        let payload = (byte & 0x7f) as u64;
        if shift == 63 && payload > 1 {
            return Err(Error::Corrupt("varint overflow"));
        }
        result |= payload << shift;
        if byte & 0x80 == 0 {
            // Canonical form only: the last byte of a multi-byte varint must carry a
            // non-zero group, or the same value was writable one byte shorter. Accepting
            // both makes the encoding malleable - two archives with different bytes
            // decode identically - for nothing: no encoder in this tree has ever
            // written a longer form (`write_varint` cannot), so refusing narrows the
            // accepted set without refusing anything this build can produce.
            if payload == 0 && shift != 0 {
                return Err(Error::Corrupt("non-canonical varint"));
            }
            return Ok(result);
        }
        shift += 7;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        for v in [
            0u64,
            1,
            127,
            128,
            300,
            16_383,
            16_384,
            u32::MAX as u64,
            u64::MAX,
        ] {
            let mut buf = Vec::new();
            write_varint(&mut buf, v);
            assert_eq!(buf.len(), varint_len(v));
            let mut pos = 0;
            assert_eq!(read_varint(&buf, &mut pos).unwrap(), v);
            assert_eq!(pos, buf.len());
        }
    }

    #[test]
    fn truncation_is_error() {
        let mut pos = 0;
        assert_eq!(read_varint(&[0x80], &mut pos), Err(Error::Truncated));
    }

    /// Only the shortest form decodes. `0x80 0x00` is 0 and `0x80 0x81 0x00` is 128:
    /// both used to be accepted, so two archives could carry different bytes for the same
    /// map, index or length field and decode identically - 4,096 of them for a single
    /// padded prefix byte, and the framing (which is what the reader walks) is byte
    /// offsets, so the longer form reads the same. No encoder in this tree writes a
    /// longer form, so refusing costs no compatibility with anything this build wrote.
    #[test]
    fn non_canonical_encodings_are_refused() {
        // One redundant zero group on the end of a canonical encoding of v: the same
        // value, one byte longer.
        for v in [0u64, 1, 127, 128, 300, 16_384, u32::MAX as u64, u64::MAX] {
            let mut buf = Vec::new();
            write_varint(&mut buf, v);
            *buf.last_mut().unwrap() |= 0x80;
            buf.push(0x00);
            let mut pos = 0;
            // `u64::MAX` is ten bytes canonical, so padding it to eleven is caught by the
            // width check first: any `Corrupt` is a refusal, and the message only has to
            // be the canonicality one where the width is still legal.
            match read_varint(&buf, &mut pos) {
                Err(Error::Corrupt("non-canonical varint")) => {}
                Err(Error::Corrupt("varint overflow")) if v == u64::MAX => {}
                other => panic!("a padded encoding of {v} must be refused, got {other:?}"),
            }
        }
        // 0 is the one value whose encoding may end in a zero group, and then only as a
        // single byte.
        let mut pos = 0;
        assert_eq!(
            read_varint(&[0x80, 0x00], &mut pos),
            Err(Error::Corrupt("non-canonical varint"))
        );
        let mut pos = 0;
        assert_eq!(
            read_varint(&[0x80, 0x81, 0x00], &mut pos),
            Err(Error::Corrupt("non-canonical varint"))
        );
        // The canonical forms are untouched.
        let mut pos = 0;
        assert_eq!(read_varint(&[0x00], &mut pos), Ok(0));
        let mut pos = 0;
        assert_eq!(read_varint(&[0x80, 0x01], &mut pos), Ok(128));
        // And an overflow still reports overflow, not canonicality.
        let mut pos = 0;
        let mut ten = vec![0xFFu8; 9];
        ten.push(0x02);
        assert_eq!(
            read_varint(&ten, &mut pos),
            Err(Error::Corrupt("varint overflow"))
        );
    }
}
