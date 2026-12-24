// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! The dated-table columnar transform that CM method 95 codes a CSV through.
//!
//! `csv` is a table, and a byte model that reads it row by row reads a value, a comma, then
//! a value from a different column with a different alphabet and scale - eleven times per
//! row, 47,502 rows. Two shipped mechanisms already bite into that: method 71 transposes the
//! columns and lets the line model see a column at a time, and method 87 replaces the
//! `timestamp` column's 20-byte text with a 9-digit delta **in place**, keeping every row
//! where it was. Neither reaches the form this module builds: the transposition *and* the
//! date delta in the same body, so the delta field is a column of its own instead of the
//! head of every row.
//!
//! # Why that is worth a candidate
//!
//! Every number is measurement log §128's. On the 2 MiB slice of an earlier benchmark
//! the three forms code as: the block untouched, its shipped lane (method 87) **212,692 B**;
//! the block transposed, its best lane (78) 213,359 B - the transpose alone *loses* 667 B,
//! which is what method 71 measures on this corpus; the block transposed **with** the date
//! column replaced by its delta, its best lane (82) **210,090 B**, -2,602 B (-1.22 %). On the
//! whole 5,036,036 B `csv` block - one block at the geometry `ultra` keeps - the same
//! comparison is 508,298 B shipped against **503,422 B**.
//!
//! So the transform is not "column-major" - method 71 already is - and not "the date delta" -
//! method 87 already is. It is the two together, which no id offered: 71 codes the transpose
//! of a table whose dates are still twenty decimal digits, and 87 codes the date delta in a
//! body that is still row-major. The 2 MiB slice prices the difference twice: the transpose
//! without the delta loses to the raw block, the delta without the transpose (87) is the
//! block's own lane, and only the pair is smaller than both.
//!
//! # The layout
//!
//! ```text
//! [ncol: u8][nrows: u32 LE][prefix: u32 LE]
//! prefix                       the leading fragment, verbatim (a cut row, or the header)
//! for c in 0..ncol:            one column at a time
//!   for i in 0..nrows: field(c, i) '\n'
//! tail                         everything after the uniform run, verbatim
//! ```
//!
//! Field `(ts_col, i)` is nine ASCII digits holding the difference from the dated row above
//! when row `i` carries a date, and the field itself when it does not (an export's second
//! header row, which is why the transform survives a solid block holding two files). The
//! first dated row's delta is zero and the payload carries its timestamp separately, so the
//! inverse accumulates from a base rather than from a special case.
//!
//! A delta field is exactly nine ASCII digits and a date field is exactly twenty bytes, so a
//! field that is *not* a delta cannot be mistaken for one - except by a literal field that is
//! nine digits, which [`layout`] refuses to build a body over. That is the whole ambiguity
//! budget of the format.
//!
//! Reversal is by construction: a field can hold neither a comma (the uniform comma count is
//! what defines a row) nor a newline (the input is split on them), the header carries every
//! length the decoder cannot derive, and the date is re-rendered with
//! [`crate::recdate::text`], the same function the parser behind [`layout`] accepts - so the
//! parse and the render are exact inverses and a column the parser accepts is a column the
//! decoder reproduces. Unlike the two column *filters*, a method payload is not self-verified
//! at pack time (there is no second decode in the writer's block path), so the tests below
//! are the check: a round trip, every prefix of a block, and the container's parameter set.

use crate::recdate::{DELTA_MAX, SECS_LEN, SECS_MAX, TS_LEN};

/// Bytes of the body header: `ncol`, `nrows`, `prefix`.
pub const HEADER: usize = 9;

/// Rows a block needs before the transform is offered.
///
/// The same floor [`crate::filters::column_encode`] uses: below it the header and the tail
/// are most of the body and the transform cannot pay for its nine bytes.
pub const MIN_ROWS: usize = 8;

/// Where a block's table is, and what the inverse cannot derive from the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    /// Columns, 2..=64.
    pub ncol: usize,
    /// Rows the transform took; the rows after them travel verbatim in the tail.
    pub nrows: usize,
    /// Bytes of the leading fragment carried in front of the columns.
    pub prefix: usize,
    /// The column whose fields are dates.
    pub ts_col: usize,
    /// The first dated row's timestamp, in seconds from the epoch.
    pub first: u64,
    /// Rows whose date field is a delta.
    pub dated: usize,
    /// Rows in the run whose date field is carried verbatim.
    pub literal: usize,
}

/// How many bytes of `line` (which excludes its newline) make up `ncol` fields.
fn field_at(line: &[u8], c: usize) -> Option<&[u8]> {
    line.split(|&b| b == b',').nth(c)
}

/// The seconds of a canonical [`TS_LEN`]-byte timestamp occupying the whole field.
fn field_ts(field: &[u8]) -> Option<u64> {
    if field.len() != TS_LEN {
        return None;
    }
    crate::recdate::parse_ts(field)
}

/// The value of one [`SECS_LEN`]-digit field.
fn field_delta(field: &[u8]) -> Option<u64> {
    crate::recdate::parse_delta(field)
}

/// The layout of a block that is a dated comma table, or `None`.
///
/// One pass over the block. True only when
///
/// * the block has two complete lines and the first *complete* one has 2..=64 fields;
/// * at least [`MIN_ROWS`] rows follow with that same field count (a row that does not ends
///   the run, exactly as [`crate::filters::column_encode`] ends it);
/// * one column's fields are canonical [`TS_LEN`] timestamps on at least seven rows in eight,
///   never go backwards, and every delta fits a [`SECS_LEN`] field;
/// * no *other* field of that column is nine ASCII digits, which is the one shape the inverse
///   could not tell from a delta.
pub fn layout(block: &[u8]) -> Option<Layout> {
    if block.len() < 512 {
        return None;
    }
    let first_nl = block.iter().position(|&b| b == b'\n')? + 1;
    let second_nl = block[first_nl..].iter().position(|&b| b == b'\n')? + first_nl + 1;
    let ncol = block[first_nl..second_nl - 1]
        .iter()
        .filter(|&&b| b == b',')
        .count()
        + 1;
    if !(2..=64).contains(&ncol) {
        return None;
    }
    // The rows the transform takes: the uniform run that starts after the leading fragment.
    let mut rows: Vec<&[u8]> = Vec::with_capacity(1024);
    let mut at = first_nl;
    while at < block.len() {
        let Some(end) = block[at..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|p| at + p + 1)
        else {
            break;
        };
        let line = &block[at..end - 1];
        if line.iter().filter(|&&b| b == b',').count() + 1 != ncol {
            break;
        }
        rows.push(line);
        at = end;
    }
    if rows.len() < MIN_ROWS {
        return None;
    }
    // The date column: the one whose fields are dates, and which the inverse can read back.
    //
    // One split per row and one accumulator per column, rather than a pass over every row for
    // every column: `row.split(',').nth(c)` is a scan from the head of the row, so the nested
    // loop was O(ncol^2) per row - free at eleven columns and 47,502 rows, and eleven billion
    // byte comparisons on a wide table at `ultra`'s 64 MiB geometry.
    let fresh = ColStat {
        order_ok: true,
        ..ColStat::default()
    };
    let mut stats: Vec<ColStat> = vec![fresh; ncol];
    let mut fields: Vec<&[u8]> = Vec::with_capacity(ncol);
    for row in &rows {
        fields.clear();
        fields.extend(row.split(|&b| b == b','));
        for (c, st) in stats.iter_mut().enumerate() {
            let Some(&f) = fields.get(c) else {
                st.order_ok = false;
                continue;
            };
            if !st.order_ok {
                continue;
            }
            match field_ts(f) {
                Some(ts) => {
                    if let Some(prev) = st.prev {
                        if ts < prev || ts - prev > DELTA_MAX {
                            st.order_ok = false;
                            continue;
                        }
                    } else {
                        st.first = ts;
                    }
                    st.prev = Some(ts);
                    st.dated += 1;
                }
                None => {
                    // A literal nine-digit field is the one thing the inverse could not tell
                    // from a delta field, so a column holding one is not a date column.
                    if f.len() == SECS_LEN && f.iter().all(|b| b.is_ascii_digit()) {
                        st.order_ok = false;
                        continue;
                    }
                    st.literal += 1;
                }
            }
        }
    }
    let mut best: Option<(usize, ColStat)> = None;
    for (c, st) in stats.iter().enumerate() {
        if !st.order_ok || st.dated < MIN_ROWS || st.literal * 8 > st.dated {
            continue;
        }
        if best.map(|(_, b)| st.dated > b.dated).unwrap_or(true) {
            best = Some((c, *st));
        }
    }
    let (ts_col, st) = best?;
    Some(Layout {
        ncol,
        nrows: rows.len(),
        prefix: first_nl,
        ts_col,
        first: st.first,
        dated: st.dated,
        literal: rows.len() - st.dated,
    })
}

/// What one column's fields say about the date series, accumulated in one pass over the rows.
#[derive(Debug, Clone, Copy, Default)]
struct ColStat {
    /// Fields that parse as canonical timestamps.
    dated: usize,
    /// Fields that do not, and are not nine-digit literals.
    literal: usize,
    /// False once the series goes backwards, a delta overflows the field, or a nine-digit
    /// literal appears - i.e. once the column cannot be the date column.
    order_ok: bool,
    /// The timestamp of the last dated field.
    prev: Option<u64>,
    /// The timestamp of the first dated field.
    first: u64,
}

/// Whether this block is the shape the transform models. The one gate.
///
/// One pass over the block. [`layout`] is the whole of it: the answer is whether there is a
/// dated column to transpose, and every condition that makes the inverse exact is one of the
/// conditions [`layout`] checks. The result is dropped because a candidate may not act on the
/// answer - it prices the transform by coding it and comparing - so a gate that returned the
/// layout would be a second, unused copy of it.
pub fn worth_it(block: &[u8]) -> bool {
    layout(block).is_some()
}

/// The body [`decode`] inverts, or `None` when the block is not the table [`layout`] says.
pub fn encode(block: &[u8]) -> Option<(Vec<u8>, Layout)> {
    let l = layout(block)?;
    let first_nl = l.prefix;
    let mut out = Vec::with_capacity(block.len());
    out.push(l.ncol as u8);
    out.extend_from_slice(&(l.nrows as u32).to_le_bytes());
    out.extend_from_slice(&(l.prefix as u32).to_le_bytes());
    out.extend_from_slice(&block[..first_nl]);
    let mut at = first_nl;
    let mut ends = Vec::with_capacity(l.nrows);
    for _ in 0..l.nrows {
        let end = at + block[at..].iter().position(|&b| b == b'\n')? + 1;
        ends.push((at, end - 1));
        at = end;
    }
    let mut ts = l.first;
    for c in 0..l.ncol {
        for &(s, e) in &ends {
            let line = &block[s..e];
            let f = field_at(line, c)?;
            if c == l.ts_col {
                match field_ts(f) {
                    Some(v) => {
                        let delta = v - ts;
                        crate::recdate::write_delta(&mut out, delta);
                        ts = v;
                    }
                    None => out.extend_from_slice(f),
                }
            } else {
                out.extend_from_slice(f);
            }
            out.push(b'\n');
        }
    }
    out.extend_from_slice(&block[at..]);
    Some((out, l))
}

/// Undo [`encode`]: `body` is what the coder produced, `ts_col` and `first` are the two
/// facts the payload carries, and `raw_len` is the block's decoded length.
///
/// Everything else - the column count, the row count, the leading fragment, the tail -
/// comes from the body's own header, so the payload is the only place the two cannot be
/// derived from and nothing is stated twice.
///
/// `None` is corruption: a header that names more columns than the body can hold, a body
/// that ends inside a field, a delta field that is not nine digits, a running timestamp past
/// [`SECS_MAX`], or a reconstruction that is not exactly `raw_len` bytes. The caller turns it
/// into the block's error rather than writing a guess into an archive.
#[allow(clippy::needless_range_loop)]
pub fn decode(body: &[u8], ts_col: usize, first: u64, raw_len: usize) -> Option<Vec<u8>> {
    if body.len() < HEADER {
        return None;
    }
    let ncol = body[0] as usize;
    let nrows = u32::from_le_bytes(body[1..5].try_into().ok()?) as usize;
    let prefix = u32::from_le_bytes(body[5..9].try_into().ok()?) as usize;
    // The body has to be able to hold the columns it claims: every field is at least one
    // byte of terminator, so `ncol * nrows` bytes is the floor.
    if !(2..=64).contains(&ncol) || ts_col >= ncol || ncol.checked_mul(nrows)? > body.len() - HEADER
    {
        return None;
    }
    let mut pos = HEADER;
    let head = body.get(pos..pos.checked_add(prefix)?)?;
    pos += prefix;
    // Where each column starts. The columns are contiguous, so one sweep over the terminators
    // finds every boundary and the reconstruction below needs one cursor per column and not
    // one slice per field - a 64 MiB body of one-byte fields would otherwise allocate a
    // `Vec` of sixty-four million `&[u8]`, which is a hostile input's idea of a good time.
    let mut starts = vec![usize::MAX; ncol];
    let mut at = pos;
    for c in 0..ncol {
        starts[c] = at;
        for _ in 0..nrows {
            at += body[at..].iter().position(|&b| b == b'\n')? + 1;
            if at > body.len() {
                return None;
            }
        }
    }
    let mut cur = starts;
    let tail_start = at;
    let tail = &body[tail_start..];
    let mut out = Vec::with_capacity(raw_len.min(1 << 20) + 1024);
    out.extend_from_slice(head);
    let mut ts = first;
    if ts > SECS_MAX {
        return None;
    }
    let mut row = Vec::with_capacity(256);
    for _ in 0..nrows {
        row.clear();
        for c in 0..ncol {
            let p = cur[c];
            let end = p + body[p..].iter().position(|&b| b == b'\n')?;
            cur[c] = end + 1;
            let f = &body[p..end];
            if c > 0 {
                row.push(b',');
            }
            // A delta field is nine ASCII digits and a date is twenty bytes, so the two
            // cannot be confused; a literal field of nine *bytes* that is not all digits (an
            // export's second header, `timestamp`) is carried as it stands, which is why the
            // test is on the digits and not on the length alone. `layout` is what refuses a
            // literal field of nine digits, because *that* one the inverse could not tell
            // apart from a delta.
            let delta =
                if c == ts_col && f.len() == SECS_LEN && f.iter().all(|b| b.is_ascii_digit()) {
                    Some(field_delta(f)?)
                } else {
                    None
                };
            match delta {
                Some(d) => {
                    ts = ts.checked_add(d)?;
                    if ts > SECS_MAX {
                        return None;
                    }
                    row.extend_from_slice(&crate::recdate::text(ts));
                }
                None => row.extend_from_slice(f),
            }
        }
        row.push(b'\n');
        if out.len() + row.len() + tail.len() > raw_len {
            return None;
        }
        out.extend_from_slice(&row);
    }
    out.extend_from_slice(tail);
    (out.len() == raw_len).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A dated table of the shape an earlier benchmark has: a header, then one row per
    /// line with the date in column 1, monotone, and a literal second header in the middle.
    fn table(rows: usize) -> Vec<u8> {
        let mut out = b"id,timestamp,name\n".to_vec();
        let mut secs = 1_730_000_020u64;
        for i in 0..rows {
            if i == rows / 2 {
                out.extend_from_slice(b"id,timestamp,name\n");
            }
            out.extend_from_slice(
                format!(
                    "{},{},{}\n",
                    100_000 + i,
                    String::from_utf8(crate::recdate::text(secs).to_vec()).expect("ascii"),
                    ["alpha", "beta", "gamma"][i % 3]
                )
                .as_bytes(),
            );
            secs += 3 + (i as u64 * 7) % 900;
        }
        out
    }

    #[test]
    fn a_dated_table_round_trips_and_the_body_is_shorter() {
        let data = table(400);
        let l = layout(&data).expect("a dated table");
        assert_eq!(l.ncol, 3);
        assert_eq!(l.ts_col, 1);
        assert_eq!(l.literal, 1, "the second header is the one literal row");
        assert_eq!(l.dated, 400);
        let (body, l2) = encode(&data).expect("encode");
        assert_eq!(l, l2);
        assert!(body.len() < data.len(), "{} < {}", body.len(), data.len());
        let back = decode(&body, l.ts_col, l.first, data.len()).expect("decode");
        assert_eq!(back, data);
    }

    #[test]
    fn every_prefix_decodes_or_declines_cleanly() {
        let data = table(120);
        let full = encode(&data).expect("encode");
        for n in 0..data.len() {
            let head = &data[..n];
            match encode(head) {
                Some((body, l)) => {
                    let back = decode(&body, l.ts_col, l.first, head.len()).unwrap_or_else(|| {
                        panic!("prefix {n}: the body the encoder wrote must invert")
                    });
                    assert_eq!(back, head, "prefix {n}");
                }
                None => assert!(layout(head).is_none(), "prefix {n}"),
            }
        }
        // And the whole thing, for the shape the sweep uses.
        assert_eq!(
            decode(&full.0, full.1.ts_col, full.1.first, data.len()).expect("decode"),
            data
        );
    }

    #[test]
    fn a_table_without_a_date_declines() {
        let mut out = b"id,name,value\n".to_vec();
        for i in 0..200 {
            out.extend_from_slice(format!("{i},alpha,{}\n", i * 7).as_bytes());
        }
        assert!(layout(&out).is_none());
    }

    #[test]
    fn a_non_monotone_date_column_declines() {
        let mut out = b"id,timestamp,name\n".to_vec();
        let mut secs = 1_730_000_020u64;
        for i in 0..200 {
            out.extend_from_slice(
                format!(
                    "{},{},alpha\n",
                    100_000 + i,
                    String::from_utf8(crate::recdate::text(secs).to_vec()).expect("ascii")
                )
                .as_bytes(),
            );
            secs = if i == 100 { secs - 500 } else { secs + 60 };
        }
        assert!(layout(&out).is_none());
    }

    #[test]
    fn a_nine_digit_literal_in_the_date_column_declines() {
        let mut out = b"id,timestamp,name\n".to_vec();
        let mut secs = 1_730_000_020u64;
        for i in 0..200 {
            let date = if i == 7 {
                String::from("123456789")
            } else {
                String::from_utf8(crate::recdate::text(secs).to_vec()).expect("ascii")
            };
            out.extend_from_slice(format!("{},{date},alpha\n", 100_000 + i).as_bytes());
            secs += 60;
        }
        assert!(
            layout(&out).is_none(),
            "the inverse could not tell it from a delta"
        );
    }

    /// Bytes of `data` after the run of `l`: what the body carries verbatim.
    fn tail_len(data: &[u8], l: Layout) -> usize {
        let mut at = l.prefix;
        for _ in 0..l.nrows {
            at += data[at..]
                .iter()
                .position(|&b| b == b'\n')
                .expect("a newline")
                + 1;
        }
        data.len() - at
    }

    #[test]
    fn a_ragged_row_ends_the_run_and_the_tail_travels_verbatim() {
        let mut data = table(200);
        let ragged = data.len();
        data.extend_from_slice(b"9,9\n");
        data.extend_from_slice(&table(4));
        let (body, l) = encode(&data).expect("encode");
        // The run stopped at the two-field row, and everything from it on is the tail.
        assert_eq!(l.nrows, 201, "the header row plus 200 data rows");
        let tail = tail_len(&data, l);
        assert_eq!(&body[body.len() - tail..], &data[ragged..]);
        let back = decode(&body, l.ts_col, l.first, data.len()).expect("decode");
        assert_eq!(back, data);
    }

    #[test]
    fn quoted_fields_decline_when_a_comma_is_inside_them() {
        // A quoted field that contains a comma changes the row's field count, so the run
        // stops at the first one and the rest travels verbatim - the transform never guesses
        // how a CSV dialect quotes.
        let mut out = b"id,timestamp,note\n".to_vec();
        let mut secs = 1_730_000_020u64;
        for i in 0..200 {
            let note = if i == 20 { "a,\"x,y\"" } else { "plain" };
            out.extend_from_slice(
                format!(
                    "{},{},{note}\n",
                    100_000 + i,
                    String::from_utf8(crate::recdate::text(secs).to_vec()).expect("ascii")
                )
                .as_bytes(),
            );
            secs += 60;
        }
        let (body, l) = encode(&out).expect("the run in front of the quoted row is a table");
        assert_eq!(l.nrows, 20, "the header and the first twenty rows");
        assert_eq!(
            decode(&body, l.ts_col, l.first, out.len()).expect("decode"),
            out
        );
        // A *quoted* date is not a canonical date field - it is two bytes longer and carries
        // the quotes - so a table that quotes its dates declines as well. The rule is the same
        // one that makes the inverse exact, and the decline costs the caller nothing: the
        // block keeps whatever payload it had.
        let mut quoted = b"id,timestamp,\"note\"\n".to_vec();
        let mut secs = 1_730_000_020u64;
        for i in 0..200 {
            quoted.extend_from_slice(
                format!(
                    "{},\"{}\",plain\n",
                    100_000 + i,
                    String::from_utf8(crate::recdate::text(secs).to_vec()).expect("ascii")
                )
                .as_bytes(),
            );
            secs += 60;
        }
        assert!(
            layout(&quoted).is_none(),
            "a quoted date field is not a date field"
        );
    }

    #[test]
    fn crlf_and_a_block_cut_mid_row_decline_or_round_trip() {
        // CRLF: the `\r` is the last byte of the row, so the row still has the same field
        // count and the date field is still a whole field - the transform takes it.
        let mut crlf = Vec::new();
        for line in "id,timestamp,name\n"
            .to_string()
            .into_bytes()
            .split(|&b| b == b'\n')
        {
            if !line.is_empty() {
                crlf.extend_from_slice(line);
                crlf.extend_from_slice(b"\r\n");
            }
        }
        let mut secs = 1_730_000_020u64;
        for i in 0..200 {
            crlf.extend_from_slice(
                format!(
                    "{},{},alpha\r\n",
                    100_000 + i,
                    String::from_utf8(crate::recdate::text(secs).to_vec()).expect("ascii")
                )
                .as_bytes(),
            );
            secs += 60;
        }
        let (body, l) = encode(&crlf).expect("a CRLF table is still a table");
        assert_eq!(
            decode(&body, l.ts_col, l.first, crlf.len()).expect("decode"),
            crlf
        );
        // A block that starts mid-row: the fragment is the prefix and travels verbatim.
        let data = table(200);
        let cut = &data[13..];
        let (body, l) = encode(cut).expect("encode from a cut");
        assert_eq!(
            decode(&body, l.ts_col, l.first, cut.len()).expect("decode"),
            cut
        );
    }

    #[test]
    fn unicode_fields_round_trip() {
        let mut out = "id,timestamp,name\n".to_string().into_bytes();
        let mut secs = 1_730_000_020u64;
        for i in 0..200 {
            out.extend_from_slice(
                format!(
                    "{},{},héllo—wörld\n",
                    100_000 + i,
                    String::from_utf8(crate::recdate::text(secs).to_vec()).expect("ascii")
                )
                .as_bytes(),
            );
            secs += 60;
        }
        let (body, l) = encode(&out).expect("encode");
        assert_eq!(
            decode(&body, l.ts_col, l.first, out.len()).expect("decode"),
            out
        );
    }

    #[test]
    fn a_corrupt_body_is_none_and_never_a_short_guess() {
        let data = table(64);
        let (body, l) = encode(&data).expect("encode");
        // A truncated body, a header that claims more rows than it holds, and a body whose
        // header disagrees with the layout all have to be refused rather than decoded.
        assert!(decode(&body[..body.len() - 1], l.ts_col, l.first, data.len()).is_none());
        let mut bad = body.clone();
        bad[1] = 0xff;
        assert!(decode(&bad, l.ts_col, l.first, data.len()).is_none());
        assert!(decode(&body, l.ts_col, l.first, data.len() - 1).is_none());
        assert!(decode(&body, 3, l.first, data.len()).is_none());
    }
}
