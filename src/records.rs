// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! Column-major regrouping for CSV records (filter id 2).
//!
//! LZ coders model repeated *structure* but have to re-encode it after every long
//! value; putting each column's values next to each other is what turned the earlier format's
//! flat CSV corpus from 9.553 to 17.782 against xz. The rule that makes it safe is
//! the earlier format's: the encoder inverts its own output and compares it byte for byte, and a
//! block that does not reproduce exactly is stored untransformed.
//!
//! Wire format (self-describing, so the decoder needs no side channel):
//!
//! ```text
//! "CATR" version=1 kind=1 delimiter:u8 flags:u8
//! uvar nfields, uvar nrecords
//! lengths: nfields*nrecords varints
//! cells:   the field bytes, in (record, field) order
//! ```
//!
//! The transform only fires on a block that looks like a clean table: one
//! delimiter repeated the same number of times on every line, no quotes, no NUL,
//! no bare CR except a uniform CRLF.

use crate::error::{Error, Result};
use crate::varint::{read_varint, write_varint};

const MAGIC: &[u8; 4] = b"CATR";
const KIND_CSV: u8 = 1;
const F_FINAL_NEWLINE: u8 = 1;
const F_CRLF: u8 = 2;

/// A detected table shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CsvShape {
    pub delimiter: u8,
    pub fields: u32,
    pub records: u32,
    pub flags: u8,
}

fn split_line(line: &[u8], delim: u8) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0usize;
    for (i, &b) in line.iter().enumerate() {
        if b == delim {
            out.push(&line[start..i]);
            start = i + 1;
        }
    }
    out.push(&line[start..]);
    out
}

/// Detect a consistent CSV block. `None` means "do not transform".
///
/// The scan covers the whole block: the transform has to reproduce every byte, so
/// a shape established from a sample is not enough. The scan is one pass and exits
/// at the first line that does not fit.
pub fn detect(data: &[u8]) -> Option<CsvShape> {
    if data.len() < 4096 {
        return None;
    }
    if data.contains(&0) || data.contains(&b'"') {
        return None;
    }
    let head = &data[..data.len().min(256 * 1024)];
    let crlf = head.windows(2).any(|w| w == b"\r\n");
    let delim = *[b',', b';', b'\t', b'|']
        .iter()
        .max_by_key(|&&d| head.iter().filter(|&&b| b == d).count())?;
    if head.iter().filter(|&&b| b == delim).count() < 8 {
        return None;
    }

    let mut records = 0u32;
    let mut fields: Option<u32> = None;
    let mut start = 0usize;
    while start < data.len() {
        let nl = data[start..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|i| start + i);
        let line_end = nl.unwrap_or(data.len());
        let mut raw = &data[start..line_end];
        if crlf && raw.last() == Some(&b'\r') {
            raw = &raw[..raw.len() - 1];
        }
        if raw.is_empty() {
            return None;
        }
        if raw.contains(&b'\r') {
            return None;
        }
        let n = split_line(raw, delim).len() as u32;
        if n < 2 {
            return None;
        }
        match fields {
            Some(prev) if prev != n => return None,
            None => fields = Some(n),
            _ => {}
        }
        records += 1;
        if nl.is_none() {
            break;
        }
        start = line_end + 1;
    }
    let fields = fields?;
    if records < 8 || records > 8_000_000 {
        return None;
    }
    let mut flags = 0u8;
    if data.last() == Some(&b'\n') {
        flags |= F_FINAL_NEWLINE;
    }
    if crlf {
        flags |= F_CRLF;
    }
    Some(CsvShape {
        delimiter: delim,
        fields,
        records,
        flags,
    })
}

/// Apply the transform. Returns `None` if the block cannot be represented exactly
/// (the caller then stores it untransformed).
pub fn encode(data: &[u8], shape: &CsvShape) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() + data.len() / 8);
    out.extend_from_slice(MAGIC);
    out.push(1);
    out.push(KIND_CSV);
    out.push(shape.delimiter);
    out.push(shape.flags);
    write_varint(&mut out, shape.fields as u64);
    write_varint(&mut out, shape.records as u64);

    let nf = shape.fields as usize;
    let nr = shape.records as usize;
    let mut cells: Vec<&[u8]> = vec![&[]; nf * nr];
    let mut record = 0usize;
    let mut start = 0usize;
    while start < data.len() {
        let nl = data[start..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|i| start + i);
        let line_end = nl.unwrap_or(data.len());
        let mut raw = &data[start..line_end];
        if shape.flags & F_CRLF != 0 && raw.last() == Some(&b'\r') {
            raw = &raw[..raw.len() - 1];
        }
        if record >= nr {
            return None;
        }
        let parts = split_line(raw, shape.delimiter);
        if parts.len() != nf {
            return None;
        }
        for (f, p) in parts.into_iter().enumerate() {
            cells[record * nf + f] = p;
        }
        record += 1;
        if nl.is_none() {
            break;
        }
        start = line_end + 1;
    }
    if record != nr {
        return None;
    }
    for c in cells.iter() {
        write_varint(&mut out, c.len() as u64);
    }
    for c in cells.iter() {
        out.extend_from_slice(c);
    }
    Some(out)
}

/// Invert the transform. Fails on any inconsistency; the caller maps that to a
/// corrupt block, never to truncated output.
pub fn decode(buf: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    if buf.len() < 10 || &buf[0..4] != MAGIC {
        return Err(Error::Corrupt("record filter header"));
    }
    if buf[4] != 1 || buf[5] != KIND_CSV {
        return Err(Error::Unsupported("record filter version"));
    }
    let delimiter = buf[6];
    let flags = buf[7];
    let mut p = 8usize;
    let fields = read_varint(buf, &mut p)? as usize;
    let records = read_varint(buf, &mut p)? as usize;
    if fields == 0 || records == 0 || fields > 1 << 20 || records > 1 << 26 {
        return Err(Error::Corrupt("record filter shape"));
    }
    let total = fields
        .checked_mul(records)
        .ok_or(Error::Corrupt("record filter shape"))?;
    // 1 << 26 cells is 512 MiB of `usize` at once, from a payload that may be a few
    // dozen bytes. A record row is at least one byte of output, so a cell count far
    // above the declared output length is a crafted shape, not a dense table.
    // Every cell costs at least one byte of length varint, so the payload itself bounds
    // the count. Without that, `fields = 2^20, records = 64` (two varints) passed both
    // of the checks here at a 16 MiB `expected_len` and then reserved 512 MiB before the
    // first length varint failed.
    if total > 1 << 26 || total > expected_len.saturating_mul(4).max(4096) || total > buf.len() - p {
        return Err(Error::Corrupt("record filter cell count"));
    }
    let mut lens = vec![0usize; total];
    for l in lens.iter_mut() {
        *l = read_varint(buf, &mut p)? as usize;
        if *l > 1 << 24 {
            return Err(Error::Corrupt("record field too long"));
        }
    }
    let mut out = Vec::with_capacity(expected_len);
    for r in 0..records {
        for f in 0..fields {
            let i = r * fields + f;
            let l = lens[i];
            let cell = buf.get(p..p + l).ok_or(Error::Truncated)?;
            out.extend_from_slice(cell);
            p += l;
            if f + 1 < fields {
                out.push(delimiter);
            }
        }
        if r + 1 < records || flags & F_FINAL_NEWLINE != 0 {
            if flags & F_CRLF != 0 {
                out.push(b'\r');
            }
            out.push(b'\n');
        }
    }
    if p != buf.len() {
        return Err(Error::Corrupt("record filter trailing bytes"));
    }
    if out.len() != expected_len {
        return Err(Error::LengthMismatch {
            expected: expected_len,
            actual: out.len(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(rows: usize) -> Vec<u8> {
        let mut s = String::new();
        s.push_str("id,name,value\n");
        for i in 0..rows {
            s.push_str(&format!("{i},item{i},{}\n", i * 17 % 1000));
        }
        s.into_bytes()
    }

    #[test]
    fn csv_roundtrip() {
        let data = table(500);
        let shape = detect(&data).expect("shape");
        assert_eq!(shape.fields, 3);
        let enc = encode(&data, &shape).expect("encode");
        let dec = decode(&enc, data.len()).expect("decode");
        assert_eq!(dec, data);
    }

    #[test]
    fn csv_crlf_and_final_newline() {
        let mut data = Vec::new();
        for i in 0..400 {
            data.extend_from_slice(format!("a{i},b{i},c{i}\r\n").as_bytes());
        }
        let shape = detect(&data).expect("shape");
        assert!(shape.flags & F_CRLF != 0);
        assert!(shape.flags & F_FINAL_NEWLINE != 0);
        let enc = encode(&data, &shape).unwrap();
        assert_eq!(decode(&enc, data.len()).unwrap(), data);
    }

    #[test]
    fn quotes_are_refused() {
        let mut s = String::new();
        for i in 0..100 {
            s.push_str(&format!("{i},\"a,b\",{i}\n"));
        }
        assert!(detect(s.as_bytes()).is_none());
    }

    #[test]
    fn inconsistent_field_count_refused() {
        let mut s = String::new();
        for i in 0..100 {
            if i % 3 == 0 {
                s.push_str(&format!("{i},a,b\n"));
            } else {
                s.push_str(&format!("{i},a\n"));
            }
        }
        assert!(detect(s.as_bytes()).is_none());
    }

    #[test]
    fn decode_rejects_bad_length() {
        let data = table(400);
        let shape = detect(&data).unwrap();
        let enc = encode(&data, &shape).unwrap();
        assert!(decode(&enc, data.len() + 1).is_err());
        assert!(decode(&enc[..enc.len() - 1], data.len()).is_err());
    }
}
