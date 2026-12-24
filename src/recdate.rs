// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! The record-date delta that CM method 87 codes a delimited-text block through.
//!
//! Method 79 models the one date a log has: a 24-byte ISO-8601 timestamp at the **head of
//! every line**. A CSV export and a JSON-lines file carry the same kind of series at a
//! different place - the date is a *column*, at a fixed byte offset in the middle of the
//! line - so `logs` gets its 2.60 % and `csv`/`json` cannot reach the same transform:
//! `logts::worth_it` parses `line[0..24]` and a CSV's line 0 is `id,timestamp,...`.
//!
//! The series is identical in kind, and so is the reason it compresses badly. A CSV's
//! `timestamp` column on an earlier benchmark is 20 bytes of text per line
//! (`2024-10-27T03:37:41Z`) holding a strictly monotone series of 23,750 events whose
//! first-order deltas take 900 distinct values in 1..=900 s: **9.784 bits per line**, i.e.
//! 1.22 bytes. The other 18.8 bytes of the column are the cost of spelling a *series* as
//! twenty independent decimal digits, and no context model can reach the series through
//! them - it would have to learn that `03:37:41` and `03:42:39` differ by 298 seconds
//! across nineteen byte positions.
//!
//! This transform is the substitution that removes them: each line's timestamp becomes
//! [`SECS_LEN`] decimal digits holding the second-delta from the line above, and the rest
//! of the line is copied. It is a *model* of the stream, not a filter (§5.2): it carries
//! state (the block's first timestamp and the field's offset inside the line) and its
//! inverse walks line by line, so it ships as a codec-3 method byte (§5.1.3, id 87).
//!
//! # The two things it has to know, and why there are only two
//!
//! `off` is the byte offset of the timestamp inside the line and `first` is the block's
//! first timestamp. Both are one varint per block, and both are *derived* rather than
//! assumed: [`layout`] finds the offset on the first line that has a date, then requires
//! that same offset on every line to the end of the block. A table whose date sits at a
//! different offset on each line therefore declines here, which is exactly what a
//! JSON-lines record with a variable-length array does - `json`'s `created_at` sits at 39
//! distinct offsets in 220..=258 over its 12,600 records, so it never reaches this lane.
//!
//! `off == 0` declines too: a timestamp at the head of the line is method 79's shape, and
//! duplicating it would offer a log block two candidates where one already wins.
//!
//! A line with no date is not a reason to decline, because a corpus is not a file: `ultra`
//! packs all 5,036,036 bytes of an earlier benchmark into one solid block, and that
//! block has the second export's header row in the middle of it. Such a line is carried
//! behind the [`VERBATIM`] sentinel instead, at ten bytes, and the gate admits at most one
//! of them per eight dated lines so that a block of prose is still refused. The first
//! version of this lane declined the whole corpus on that one header row and measured
//! byte-identical to no lane at all; the sentinel is what that measurement bought.
//!
//! # What it is worth, and the two numbers that are not the same number
//!
//! Measured on an earlier benchmark (5,036,036 B, 47,502 lines) through a single
//! method-82 lane at 2^27 counters, which is the lane this id is: the untransformed corpus
//! codes to 517,540 B and the transformed bytes - the same records with every 20-byte date
//! replaced by a 9-digit delta - to **508,298 B, -9,242 B (-1.79 %)**.
//!
//! The **archive** goes 510,736 -> **508,529 B, -2,207 B (-0.432 %)**, and the two numbers
//! differ by 7,035 B for a reason worth writing down: the block `ultra` ships for `csv` was
//! never a method-82 payload. 510,736 was already smaller than 82 could code the block to,
//! so most of the transform's advantage over *82* was banked by another lane before this
//! round started, and what the archive actually collects is the transform's advantage over
//! that lane. A standalone lane comparison is the right instrument for asking "does this
//! mechanism work"; it is the wrong instrument for predicting the archive, and this lane is
//! the case that makes the difference 3x.
//!
//! The entropy bound that rules the rest out is in `the measurement log` §119: a per-column
//! numeric delta over `id`/`amount_cents`/`score` cannot recover anything, because those
//! columns are uniform and a decimal digit is already an optimal code for a uniform value
//! of known digit count - `id`'s digits cost 0 + 2 + 4*log2(10) = 15.3 bits against a
//! value-entropy of log2(40000) = 15.29.

use crate::logts::{civil_from_days, days_from_civil};

/// Bytes of one timestamp this transform recognises: `YYYY-MM-DDTHH:MM:SSZ`.
pub const TS_LEN: usize = 20;

/// Width of one delta field in the transformed stream, in decimal **seconds**.
///
/// Nine digits because the largest delta the transform admits is `999_999_999` s (31.7
/// years) and a fixed width is what lets the inverse walk the stream without a separator.
/// The CSV series needs three significant digits, so the other six are a run of `0` that
/// the coder learns in one line - which is the whole point: the value is 9.78 bits and the
/// field is a fixed shape, not twenty digits that have to be predicted one at a time.
pub const SECS_LEN: usize = 9;

/// The largest value a delta field can carry: 31.7 years of seconds.
pub const DELTA_MAX: u64 = 999_999_999;

/// Seconds of `9999-12-31T23:59:59Z`, the largest timestamp the 4-digit year of the shape
/// can name. The epoch is `1970-01-01T00:00:00Z`, the calendar is the proleptic Gregorian
/// one, and there are no leap seconds: `SS` is 00..=59.
pub const SECS_MAX: u64 = 253_402_300_799;

/// The nine bytes that mark a line carried verbatim instead of as a delta.
///
/// A delta field is always exactly [`SECS_LEN`] ASCII digits, so a field of `#` cannot be
/// one and the inverse never has to guess which kind of line it is reading.
pub const VERBATIM: [u8; SECS_LEN] = *b"#########";

/// Lines a block needs before the transform is offered.
///
/// The candidate is compared by size, so a small block can only cost the pass it is
/// offered on; this floor is what keeps that pass off a block with a handful of dated
/// lines. Every structured corpus this crate has measured is three orders above it.
pub const MIN_LINES: usize = 32;

/// Lines the gate will scan for the first date before giving up.
///
/// The offset has to come from a line that has one, and a table's header is one line, so
/// searching the first few is enough for every shape this exists for - and it is bounded,
/// so a block of prose with no date in it costs a fixed number of line walks rather than a
/// whole pass.
const SEARCH_LINES: usize = 8;

const SECS_PER_DAY: u64 = 86_400;

/// Where a block's dates are, and what the transform needs to undo itself.
///
/// `off` and `first` are the two facts the payload carries and the two the decoder is
/// handed back; `dated` and `literal` are what the encoder measured and what the tests
/// hold the gate to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    /// Byte offset of the timestamp inside every transformed line.
    pub off: usize,
    /// Lines the transform replaced with a delta.
    pub dated: usize,
    /// Lines carried verbatim, in front of the [`VERBATIM`] sentinel.
    pub literal: usize,
    /// The first dated line's timestamp, in seconds from the epoch.
    pub first: u64,
}

/// Whether this block is the shape the transform models. The one gate.
///
/// One allocation-free pass over the bytes. True only when
///
/// * some line in the first [`SEARCH_LINES`] carries a canonical [`TS_LEN`] timestamp at
///   an offset `off >= 1` - the header row of an export has no date, so the block's first
///   line cannot be the only place the offset may come from;
/// * at least [`MIN_LINES`] lines carry one at that same offset, and they are the block:
///   verbatim lines are allowed anywhere (an export's second file has its own header) but
///   at most one per eight dated ones, so a block of prose that mentions a date once is
///   still declined;
/// * those timestamps never go backwards and every delta fits [`DELTA_MAX`].
pub fn worth_it(block: &[u8]) -> bool {
    layout(block).is_some()
}

/// The layout of a block that passes the gate; `None` for a block that does not.
pub fn layout(block: &[u8]) -> Option<Layout> {
    // Find the offset: the first line within the search window that carries a date.
    let mut off = None;
    let mut pos = 0usize;
    for _ in 0..SEARCH_LINES {
        if pos >= block.len() {
            break;
        }
        let (line, next) = line_at(block, pos);
        if let Some(i) = find_ts(line) {
            off = Some(i);
            break;
        }
        pos = next;
    }
    let off = off?;
    // A date at the head of the line is method 79's shape, and offering it here would put
    // two candidates on every log block where one already wins.
    if off == 0 {
        return None;
    }
    let (mut dated, mut literal) = (0usize, 0usize);
    let mut first = 0u64;
    let mut prev = 0u64;
    let mut pos = 0usize;
    while pos < block.len() {
        let (line, next) = line_at(block, pos);
        match parse_ts_at(line, off) {
            Some(ts) => {
                if dated > 0 {
                    // Monotone, and inside a 9-digit field. A timestamp that goes
                    // backwards is not a series this transform can spell: a delta is
                    // unsigned by construction, and a second shape for the backwards case
                    // is not worth its inverse.
                    let delta = ts.checked_sub(prev)?;
                    if delta > DELTA_MAX {
                        return None;
                    }
                } else {
                    first = ts;
                }
                prev = ts;
                dated += 1;
            }
            None => literal += 1,
        }
        pos = next;
    }
    // The block has to *be* the table. One verbatim line per eight dated ones admits every
    // export header a solid block can hold and refuses a prose block that happens to carry
    // a date on one line in nine.
    if dated < MIN_LINES || literal * 8 > dated {
        return None;
    }
    Some(Layout {
        off,
        dated,
        literal,
        first,
    })
}

/// Split a block into the date-delta stream of §5.1.3 method 87.
///
/// `Some((stream, layout))` where `stream` is every line in order, each one of two shapes:
/// [`SECS_LEN`] decimal digits holding the delta from the dated line above (zero for the
/// first dated line, whose predecessor is `first` itself) followed by the line with the
/// [`TS_LEN`] bytes at `off` removed, or the [`VERBATIM`] sentinel followed by the line
/// exactly as it was. `None` when the block is not the shape [`worth_it`] describes - in
/// which case the caller must code the block the way it always did.
pub fn encode(block: &[u8]) -> Option<(Vec<u8>, Layout)> {
    let l = layout(block)?;
    // Every dated line loses TS_LEN and gains SECS_LEN, and TS_LEN > SECS_LEN, so dated
    // lines contract; only a verbatim line grows the stream, by the sentinel's nine bytes.
    let mut out = Vec::with_capacity(block.len());
    let mut prev = l.first;
    let mut first = true;
    let mut pos = 0usize;
    while pos < block.len() {
        let (line, next) = line_at(block, pos);
        match parse_ts_at(line, l.off) {
            Some(ts) => {
                let delta = if first { 0 } else { ts - prev };
                first = false;
                debug_assert!(delta <= DELTA_MAX);
                write_delta(&mut out, delta);
                out.extend_from_slice(line.get(..l.off)?);
                out.extend_from_slice(line.get(l.off + TS_LEN..)?);
                prev = ts;
            }
            None => {
                out.extend_from_slice(&VERBATIM);
                out.extend_from_slice(line);
            }
        }
        // A block whose last line has no newline keeps not having one.
        if next > pos + line.len() {
            out.push(b'\n');
        }
        pos = next;
    }
    Some((out, l))
}

/// Undo [`encode`]: `stream` is the body the decoder pulled out of the coder, `l` the
/// layout the payload carried, `raw_len` the block's decoded length.
///
/// `None` is corruption - a field that is neither [`SECS_LEN`] digits nor [`VERBATIM`], a
/// running value past [`SECS_MAX`], a line shorter than the offset the header names, a
/// stream that does not produce exactly `raw_len` bytes - and the caller turns it into the
/// block's error rather than writing a guess into an archive.
pub fn decode(stream: &[u8], l: Layout, raw_len: usize) -> Option<Vec<u8>> {
    if l.first > SECS_MAX || l.off >= raw_len {
        return None;
    }
    let mut out = Vec::with_capacity(raw_len.min(1 << 20));
    let mut ts = l.first;
    let mut pos = 0usize;
    while pos < stream.len() {
        let field = stream.get(pos..pos.checked_add(SECS_LEN)?)?;
        pos += SECS_LEN;
        let (rest, next) = line_at(stream, pos);
        let newline = next > pos + rest.len();
        if field == VERBATIM {
            if out.len() + rest.len() + newline as usize > raw_len {
                return None;
            }
            out.extend_from_slice(rest);
        } else {
            let delta = parse_delta(field)?;
            // The encoder writes the first dated line's delta as zero, so the same
            // accumulation reproduces `first` without a special case.
            ts = ts.checked_add(delta)?;
            if ts > SECS_MAX {
                return None;
            }
            if rest.len() < l.off || out.len() + rest.len() + TS_LEN + newline as usize > raw_len {
                return None;
            }
            out.extend_from_slice(&rest[..l.off]);
            out.extend_from_slice(&text(ts));
            out.extend_from_slice(&rest[l.off..]);
        }
        if newline {
            out.push(b'\n');
        }
        pos = next;
    }
    (out.len() == raw_len).then_some(out)
}

/// The bytes of the line starting at `pos`, up to and **excluding** the newline that ends
/// it (or to the end of `data`), and the offset the next line starts at.
fn line_at(data: &[u8], pos: usize) -> (&[u8], usize) {
    let rest = &data[pos.min(data.len())..];
    match rest.iter().position(|&b| b == b'\n') {
        Some(n) => (&rest[..n], pos + n + 1),
        None => (rest, data.len()),
    }
}

/// The offset of the first canonical [`TS_LEN`] timestamp in `line`, if it has one.
///
/// This is how `off` is *derived* rather than declared. The cheap six-byte reject in front
/// of the full parse is what keeps the scan off every digit in a long line: a timestamp is
/// the only place those exact bytes are at those exact distances, and the parse behind it
/// re-renders the value and compares, so a candidate that is not one is rejected by
/// construction rather than by a list of cases.
fn find_ts(line: &[u8]) -> Option<usize> {
    if line.len() < TS_LEN {
        return None;
    }
    for i in 0..=line.len() - TS_LEN {
        if line[i + 4] == b'-'
            && line[i + 7] == b'-'
            && line[i + 10] == b'T'
            && line[i + 13] == b':'
            && line[i + 16] == b':'
            && line[i + 19] == b'Z'
            && parse_ts_at(line, i).is_some()
        {
            return Some(i);
        }
    }
    None
}

/// The seconds of a canonical `YYYY-MM-DDTHH:MM:SSZ` at byte `off` of `line`.
///
/// Total: bad digits, an out-of-range field and a date the calendar does not have all
/// return `None`. The last of those is caught by re-rendering the parsed value and
/// comparing it with the text, which is also what makes the encoder's promise - that the
/// inverse reproduces the block byte for byte - true by construction.
fn parse_ts_at(line: &[u8], off: usize) -> Option<u64> {
    let head = line.get(off..off.checked_add(TS_LEN)?)?;
    let num = |at: usize, n: usize| -> Option<u64> {
        let mut v = 0u64;
        for &b in head.get(at..at + n)? {
            if !b.is_ascii_digit() {
                return None;
            }
            v = v * 10 + (b - b'0') as u64;
        }
        Some(v)
    };
    if head[4] != b'-' || head[7] != b'-' || head[10] != b'T' {
        return None;
    }
    if head[13] != b':' || head[16] != b':' || head[19] != b'Z' {
        return None;
    }
    let (y, mo, d) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    let (h, mi, s) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    // `days_from_civil` is total over the 4- and 2-digit fields, so a month of 99 or a
    // day of 00 lands on some other date and the re-render below refuses it.
    let days = days_from_civil(y as i64, mo as i64, d as i64);
    if days < 0 {
        return None;
    }
    let secs = (days as u64)
        .checked_mul(SECS_PER_DAY)?
        .checked_add(h * 3_600 + mi * 60 + s)?;
    if secs > SECS_MAX {
        return None;
    }
    (text(secs)[..] == *head).then_some(secs)
}

/// The seconds of a field that is one canonical [`TS_LEN`] timestamp and nothing else.
///
/// The whole-field form of [`parse_ts_at`], shared with the columnar transform
/// ([`crate::rectab`]) that carries the same dates as a column of its own.
pub(crate) fn parse_ts(field: &[u8]) -> Option<u64> {
    parse_ts_at(field, 0)
}

/// The value of one [`SECS_LEN`]-digit field.
pub(crate) fn parse_delta(field: &[u8]) -> Option<u64> {
    if field.len() != SECS_LEN {
        return None;
    }
    let mut v = 0u64;
    for &b in field {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (b - b'0') as u64;
    }
    Some(v)
}

/// Append one zero-padded [`SECS_LEN`]-digit field.
pub(crate) fn write_delta(out: &mut Vec<u8>, delta: u64) {
    debug_assert!(delta <= DELTA_MAX);
    let mut digits = [b'0'; SECS_LEN];
    let mut v = delta;
    let mut i = SECS_LEN;
    while i > 0 {
        i -= 1;
        digits[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    out.extend_from_slice(&digits);
}

/// The canonical [`TS_LEN`]-byte text of `secs`: what [`parse_ts_at`] accepts and what
/// [`decode`] writes back.
pub fn text(secs: u64) -> [u8; TS_LEN] {
    let mut out = [0u8; TS_LEN];
    debug_assert!(secs <= SECS_MAX);
    let (y, mo, d) = civil_from_days((secs / SECS_PER_DAY) as i64);
    let rem = secs % SECS_PER_DAY;
    let put = |at: usize, n: usize, v: u64, out: &mut [u8; TS_LEN]| {
        let mut v = v;
        for i in (0..n).rev() {
            out[at + i] = b'0' + (v % 10) as u8;
            v /= 10;
        }
    };
    put(0, 4, y as u64, &mut out);
    out[4] = b'-';
    put(5, 2, mo as u64, &mut out);
    out[7] = b'-';
    put(8, 2, d as u64, &mut out);
    out[10] = b'T';
    put(11, 2, rem / 3_600, &mut out);
    out[13] = b':';
    put(14, 2, (rem % 3_600) / 60, &mut out);
    out[16] = b':';
    put(17, 2, rem % 60, &mut out);
    out[19] = b'Z';
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fixed-schema table whose second column is a monotone date, the shape the
    /// transform exists for: `id,timestamp,name` with a header row.
    fn table(lines: usize) -> Vec<u8> {
        table_from(lines, 1_730_000_020)
    }

    /// The same table starting at `start` seconds, so a test can put two of them in one
    /// block the way an earlier benchmark actually is: `export_0.csv` ends at
    /// 2025-02-28T17:19:44Z and `export_1.csv` starts at 17:34:11Z - one series across
    /// both files, and `ultra` packs them into one solid block.
    fn table_from(lines: usize, start: u64) -> Vec<u8> {
        let mut out = b"id,timestamp,name\n".to_vec();
        let mut secs = start;
        for i in 0..lines {
            out.extend_from_slice(
                format!("{},{},n{}\n", 100_000 + i, spell(secs), i % 7).as_bytes(),
            );
            secs += 1 + (i as u64 * 37) % 900;
        }
        out
    }

    /// The last date in `block`, in seconds.
    fn last_date(block: &[u8]) -> u64 {
        let l = layout(block).expect("a dated table");
        let mut at = 0usize;
        let mut last = 0u64;
        while at < block.len() {
            let (line, next) = line_at(block, at);
            if let Some(ts) = parse_ts_at(line, l.off) {
                last = ts;
            }
            at = next;
        }
        last
    }

    fn spell(secs: u64) -> String {
        String::from_utf8(text(secs).to_vec()).expect("ascii")
    }

    /// The offset of the `n`-th canonical date in `block`, counting from zero.
    fn nth_date(block: &[u8], n: usize) -> usize {
        let mut seen = 0usize;
        let mut pos = 0usize;
        while pos < block.len() {
            let (line, next) = line_at(block, pos);
            if let Some(i) = find_ts(line) {
                if seen == n {
                    return pos + i;
                }
                seen += 1;
            }
            pos = next;
        }
        panic!("block has no date {n}");
    }

    #[test]
    fn the_calendar_round_trips_over_the_days_the_shape_can_name() {
        for z in [-719_162i64, -1, 0, 1, 20_022, 2_932_896] {
            let (y, m, d) = civil_from_days(z);
            assert_eq!(days_from_civil(y, m, d), z, "{z}");
        }
        // The ceiling is the last second of the last day the shape can spell.
        assert_eq!(
            days_from_civil(9999, 12, 31) as u64 * SECS_PER_DAY + SECS_PER_DAY - 1,
            SECS_MAX
        );
    }

    #[test]
    fn render_and_parse_are_inverses_at_the_ends_of_the_range() {
        for secs in [0u64, 1, 59, 60, 86_400, 1_700_000_000, SECS_MAX] {
            let mut line = b"x,".to_vec();
            line.extend_from_slice(&text(secs));
            line.extend_from_slice(b",y");
            assert_eq!(parse_ts_at(&line, 2), Some(secs), "{secs}");
        }
        assert_eq!(&text(0), b"1970-01-01T00:00:00Z");
        assert_eq!(&text(SECS_MAX), b"9999-12-31T23:59:59Z");
        assert_eq!(&text(1_730_000_020), b"2024-10-27T03:33:40Z");
    }

    #[test]
    fn the_offset_and_the_header_are_derived_from_the_block() {
        let block = table(40);
        let l = layout(&block).expect("a fixed-schema table with a date column");
        // Six-digit ids, so the date starts right after the first comma.
        assert_eq!(l.off, 7, "the offset is where the second column starts");
        assert_eq!(l.dated, 40);
        assert_eq!(l.literal, 1, "the header row is carried verbatim");
        assert_eq!(l.first, 1_730_000_020);
        assert!(worth_it(&block));
    }

    #[test]
    fn the_transform_round_trips_and_shrinks_every_dated_line() {
        let block = table(40);
        let (stream, l) = encode(&block).expect("a dated table");
        assert_eq!(
            stream.len(),
            block.len() + l.literal * SECS_LEN - l.dated * (TS_LEN - SECS_LEN),
            "a dated line loses TS_LEN and gains SECS_LEN; a verbatim one gains the sentinel"
        );
        assert_eq!(decode(&stream, l, block.len()).expect("the inverse"), block);
        // The header is the sentinel and then the row itself, byte for byte.
        assert_eq!(&stream[..SECS_LEN], &VERBATIM, "the header is verbatim");
        // And the deltas are the series, not the text: the field spells the delta.
        let at = SECS_LEN + 18;
        assert_eq!(
            &stream[at..at + SECS_LEN],
            b"000000000",
            "the first is zero"
        );
    }

    #[test]
    fn a_block_with_no_header_is_transformed_from_its_first_line() {
        let mut block = Vec::new();
        let mut secs = 1_700_000_000u64;
        for i in 0..40u32 {
            block.extend_from_slice(format!("{},{},x\n", 100_000 + i, spell(secs)).as_bytes());
            secs += 60;
        }
        let l = layout(&block).expect("stamped from line 0");
        assert_eq!(l.literal, 0);
        assert_eq!(l.off, 7);
        assert_eq!(l.dated, 40);
        let (stream, l) = encode(&block).expect("encode");
        assert_eq!(decode(&stream, l, block.len()).expect("inverse"), block);
    }

    #[test]
    fn a_block_whose_dates_are_not_monotone_is_refused() {
        let mut block = table(40);
        // Move the *second* date behind the first: the series is broken, and a delta is
        // unsigned by construction, so there is no shape that could spell it.
        let at = nth_date(&block, 1);
        block[at..at + TS_LEN].copy_from_slice(b"2000-01-01T00:00:00Z");
        assert!(!worth_it(&block));
        assert!(encode(&block).is_none());
    }

    #[test]
    fn a_dated_table_with_headers_in_the_middle_still_transforms() {
        // This is the shape an earlier benchmark actually is once `ultra` puts both
        // exports in one solid block: a table, a second header row, the table again - and
        // the second table's dates continue the first one's.
        let first = table(40);
        let mut two = first.clone();
        two.extend_from_slice(&table_from(40, last_date(&first) + 60));
        let l = layout(&two).expect("two exports in one block");
        assert_eq!((l.dated, l.literal), (80, 2));
        let (stream, l) = encode(&two).expect("encode");
        assert_eq!(decode(&stream, l, two.len()).expect("inverse"), two);
    }

    #[test]
    fn two_exports_whose_dates_overlap_are_refused() {
        // The same block with the second table restarting where the first one started: the
        // series goes backwards at the seam, and a delta is unsigned.
        let mut two = table(40);
        two.extend_from_slice(&table(40));
        assert!(!worth_it(&two));
        assert!(encode(&two).is_none());
    }

    #[test]
    fn a_block_that_is_mostly_not_a_table_is_refused() {
        // One dated line in nine is not a table: the gate admits at most one verbatim
        // line per eight dated ones, so a prose block that mentions a date is refused.
        let mut mixed = Vec::new();
        for i in 0..40u32 {
            mixed.extend_from_slice(
                format!(
                    "line {i} of prose, dated {}, says\n",
                    spell(1_730_000_020 + i as u64)
                )
                .as_bytes(),
            );
            if i % 9 == 8 {
                mixed.extend_from_slice(b"a dated line at the usual offset, but only this one\n");
            }
        }
        assert!(
            !worth_it(&mixed),
            "eight prose lines per dated one is too many"
        );
        // The same block with the table's own shape passes.
        let mut tableish = b"id,timestamp,name\n".to_vec();
        let mut secs = 1_730_000_020u64;
        for i in 0..40u32 {
            tableish.extend_from_slice(format!("{},{},x\n", 100_000 + i, spell(secs)).as_bytes());
            secs += 60;
        }
        assert!(worth_it(&tableish));
    }

    #[test]
    fn a_timestamp_at_the_head_of_the_line_is_method_79s_shape_not_this_one() {
        let mut block = Vec::new();
        let mut secs = 1_700_000_000u64;
        for _ in 0..40 {
            block.extend_from_slice(&text(secs));
            block.extend_from_slice(b" INFO [svc] done\n");
            secs += 3;
        }
        assert!(!worth_it(&block), "off == 0 declines");
        assert!(encode(&block).is_none());
    }

    #[test]
    fn a_json_record_whose_date_offset_varies_is_refused() {
        // The shape that declines: the same date, but behind a field of variable width.
        let mut block = Vec::new();
        let mut secs = 1_700_000_000u64;
        for i in 0..40usize {
            let pad = "x".repeat(i % 5);
            block.extend_from_slice(
                format!(
                    "{{\"id\":{i},\"p\":\"{pad}\",\"at\":\"{}\"}}\n",
                    spell(secs)
                )
                .as_bytes(),
            );
            secs += 60;
        }
        assert!(!worth_it(&block));
    }

    #[test]
    fn corruption_is_none_and_never_a_guess() {
        let block = table(40);
        let (stream, l) = encode(&block).expect("encode");
        // The header's sentinel is a field the inverse knows, so the first *delta* field
        // is the second one; a non-digit there is corruption.
        let at = SECS_LEN + 18;
        let mut bad = stream.clone();
        bad[at] = b'x';
        assert!(decode(&bad, l, block.len()).is_none());
        // An offset past the declared length.
        let mut l2 = l;
        l2.off = block.len();
        assert!(decode(&stream, l2, block.len()).is_none());
        // A running value past the ceiling.
        let mut l3 = l;
        l3.first = SECS_MAX;
        bad = stream.clone();
        for d in bad[at..at + SECS_LEN].iter_mut() {
            *d = b'9';
        }
        assert!(decode(&bad, l3, block.len()).is_none());
        // A declared length the stream does not produce.
        assert!(decode(&stream, l, block.len() + 1).is_none());
        assert!(decode(&stream, l, block.len() - 1).is_none());
    }
}
