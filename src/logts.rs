// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! The line-timestamp delta that CM method 79 codes a log block through.
//!
//! Every line of a log file begins with the same 24-byte ISO-8601 shape -
//! `YYYY-MM-DDTHH:MM:SS.mmmZ` - and the values are monotone, so the text carries a
//! fraction of a bit per byte that no context model can reach: a timestamp is 24
//! characters of which 20 are digits, and the digits are not random, they are a
//! *series*. Substituting a fixed-width decimal delta for the text removes 12 bytes of
//! every line and turns the rest into a small number that repeats.
//!
//! This is **not** a filter (§5.2). A filter is a reversible byte transform an existing
//! codec runs over a block; this is a model of the stream - it carries state (the first
//! absolute timestamp) and an inverse that has to walk line by line - so it ships as a
//! codec-3 method byte (§5.1.3, id 79), which is the additive axis: a reader that
//! predates the id refuses that block instead of mis-decoding it.
//!
//! The transform is total and conservative. [`worth_it`] answers yes only when *every*
//! line of the block begins with a canonical timestamp whose delta from the line above
//! fits the 12-digit field, so a block that merely starts with a date declines on its
//! second line, and a block whose first line is a continuation of a line cut by the
//! block boundary declines on its first. Both halves are `Option`: `None` is "not this
//! shape" on the way in and corruption on the way out, never a guess.
//!
//! Measured at `ultra` on an earlier benchmark (5,083,864 B, 51,200 lines, one
//! block): the block's payload is 306,801 B without the transform, 298,803 B with it
//! under method 78's model on both sides - the win is the transform's and not the
//! model's - and **298,813 B** as the delivered method 79, whose header costs the
//! remaining 10. Archive bytes 307,096 -> 299,108. `the measurement log` §114 has the
//! per-corpus table, the gate audit and the two negative results.

/// Bytes of one timestamp this transform recognises: `YYYY-MM-DDTHH:MM:SS.mmmZ`.
pub const TS_LEN: usize = 24;

/// Width of one delta field in the transformed stream. Twelve digits, because the
/// largest delta the transform admits is `999_999_999_999` ms (31.7 years) and a fixed
/// width is what lets the inverse walk the stream without a separator.
pub const DELTA_WIDTH: usize = 12;

/// The largest value a delta field can carry.
pub const DELTA_MAX: u64 = 999_999_999_999;

/// Milliseconds of `9999-12-31T23:59:59.999Z`, the largest timestamp the 4-digit year
/// of the shape can name. The epoch is `1970-01-01T00:00:00.000Z`, the calendar is the
/// proleptic Gregorian one, and there are no leap seconds: `SS` is 00..=59.
pub const MS_MAX: u64 = 253_402_300_799_999;

/// Lines a block needs before the transform is worth offering.
///
/// The candidate is compared by size, so a small block can only cost the pass it is
/// offered on; this floor is what keeps that pass off a block that has a handful of
/// stamped lines and no series in them. Every log file this crate has measured is three
/// orders of magnitude above it.
pub const MIN_LINES: usize = 32;

const MS_PER_SEC: u64 = 1_000;
const MS_PER_MIN: u64 = 60 * MS_PER_SEC;
const MS_PER_HOUR: u64 = 60 * MS_PER_MIN;
const MS_PER_DAY: u64 = 24 * MS_PER_HOUR;

/// Whether this block is the shape the transform models.
///
/// The one gate. It is a single pass over the bytes, it allocates nothing, and it is
/// true only when every line of the block starts with a canonical `TS_LEN`-byte
/// timestamp, the timestamps never go backwards, and every delta fits `DELTA_MAX`.
pub fn worth_it(block: &[u8]) -> bool {
    first_ts(block).is_some()
}

/// The first timestamp of a block that passes the gate; `None` for a block that does not.
pub fn first_ts(block: &[u8]) -> Option<u64> {
    shape(block).map(|s| s.first)
}

/// What a block that passes the gate is, as far as the two timestamp lanes need to know.
///
/// One gate, one pass, and both lanes read the same answer: [`encode`] (method 79) needs
/// only `first`, [`encode_lanes`] (method 90) also needs the widest delta, because that
/// is what sizes its planes, and the line count, because the planes are that many bytes
/// long. A second walk over the same bytes would be a second chance for the two lanes to
/// disagree about where a line ends.
pub struct Shape {
    /// The block's first timestamp, in milliseconds from the epoch.
    pub first: u64,
    /// The largest delta between consecutive lines (0 for a block of one line).
    pub widest: u64,
    /// Lines in the block.
    pub lines: usize,
}

/// The shape of a block that passes the gate; `None` for a block that does not.
pub fn shape(block: &[u8]) -> Option<Shape> {
    let mut pos = 0usize;
    let mut lines = 0usize;
    let mut first = 0u64;
    let mut prev = 0u64;
    let mut widest = 0u64;
    while pos < block.len() {
        let (line, next) = line_at(block, pos);
        let ts = parse_ts(line)?;
        if lines == 0 {
            first = ts;
        } else {
            // Monotone, and inside a 12-digit field. A timestamp that goes backwards is
            // not a series this transform can spell, and it is not worth a second shape
            // to admit it: no log this crate has measured moves backwards.
            let delta = ts.checked_sub(prev)?;
            if delta > DELTA_MAX {
                return None;
            }
            widest = widest.max(delta);
        }
        prev = ts;
        lines += 1;
        pos = next;
    }
    (lines >= MIN_LINES).then_some(Shape {
        first,
        widest,
        lines,
    })
}

/// Decimal digits a delta of this size needs: the width of one plane of method 90.
///
/// Sizing the field to the block instead of the format is the whole of method 90: a
/// twelve-digit field spends nine digits on the leading zeros of a series whose deltas are
/// under a thousand, and a delta lane that is nine planes of `0` is nine planes of nothing.
/// Total for every value [`DELTA_MAX`] admits, and 1 for a block whose deltas are all zero.
pub fn width_for(widest: u64) -> usize {
    let mut w = 1usize;
    let mut v = widest;
    while v >= 10 {
        v /= 10;
        w += 1;
    }
    w.min(DELTA_WIDTH)
}

/// Split a block into the timestamp delta stream of §5.1.3 method 79.
///
/// `Some((stream, first_ms))` where `stream` is every line with its timestamp replaced
/// by [`DELTA_WIDTH`] decimal digits, the delta from the previous line's timestamp (zero
/// for the first line, whose predecessor is `first_ms` itself). `None` when the block is
/// not the shape [`worth_it`] describes - in which case the caller must code the block
/// the way it always did.
pub fn encode(block: &[u8]) -> Option<(Vec<u8>, u64)> {
    let first = first_ts(block)?;
    // Every kept byte is copied and every timestamp loses DELTA_WIDTH of its TS_LEN, so
    // this is at most the block: the walk below cannot grow it.
    let mut out = Vec::with_capacity(block.len());
    let mut prev = first;
    let mut pos = 0usize;
    while pos < block.len() {
        let (line, next) = line_at(block, pos);
        let ts = parse_ts(line)?;
        let delta = if pos == 0 { 0 } else { ts - prev };
        debug_assert!(delta <= DELTA_MAX);
        write_delta(&mut out, delta);
        out.extend_from_slice(&line[TS_LEN..]);
        // A block whose last line has no newline keeps not having one.
        if next > pos + line.len() {
            out.push(b'\n');
        }
        prev = ts;
        pos = next;
    }
    Some((out, first))
}

/// Undo [`encode`]: `stream` is the delta body the decoder pulled out of the coder,
/// `first_ms` the block's first timestamp, `raw_len` the block's decoded length.
///
/// `None` is corruption - a field that is not twelve digits, a running value past
/// [`MS_MAX`], a stream that does not produce exactly `raw_len` bytes - and the caller
/// turns it into the block's error rather than writing a guess into an archive.
pub fn decode(stream: &[u8], first_ms: u64, raw_len: usize) -> Option<Vec<u8>> {
    if first_ms > MS_MAX {
        return None;
    }
    let mut out = Vec::with_capacity(raw_len.min(1 << 20));
    let mut ts = first_ms;
    let mut pos = 0usize;
    while pos < stream.len() {
        let field = stream.get(pos..pos.saturating_add(DELTA_WIDTH))?;
        let delta = parse_delta(field)?;
        ts = ts.checked_add(delta)?;
        if ts > MS_MAX {
            return None;
        }
        let (line, next) = line_at(stream, pos + DELTA_WIDTH);
        let newline = next > pos + DELTA_WIDTH + line.len();
        // Refuse to build a byte past the declared length: nothing about a stream may
        // turn a 4 MiB block into an allocation of a different size.
        if out.len() + TS_LEN + line.len() + newline as usize > raw_len {
            return None;
        }
        render_ts(ts, &mut out);
        out.extend_from_slice(line);
        if newline {
            out.push(b'\n');
        }
        pos = next;
    }
    (out.len() == raw_len).then_some(out)
}

/// The transformed block of method 90, and the four facts its body does not carry.
///
/// The delta lane, as opposed to method 79's delta *field*. 79 spends twelve digits of
/// every line on a value whose magnitude is bounded by the widest legal gap and not by the
/// data, and it spends them **inline**, where the digits of consecutive deltas are a whole
/// line apart and no context of the model can see two of them at once. Here the two are
/// separated:
///
/// * the **body lane** is every line with its timestamp removed, terminator and all, in
///   order - so it is exactly the block minus its 24-byte head-of-line timestamps, and the
///   line model still sees one line after another;
/// * then `width` **planes**, one per decimal digit of the delta, most significant first:
///   plane `k` holds digit `k` of every delta, so two neighbouring bytes of a plane are two
///   neighbouring lines' same-significance digit, and a plane is `lines` bytes long.
///
/// `width` is [`width_for`] of the block's widest delta, so a block whose deltas are all
/// under a thousand pays three planes and not twelve, and a block with one 31-year gap in
/// it pays for the gap and not for the series. A plane of constant `0` costs the coder
/// almost nothing; a plane of a real digit costs its own entropy and nothing else. What the
/// two changes are worth on `logs` is measured rather than assumed, and it is smaller than
/// the round-16 estimate it came from: the field's *information* is 65,347 B inline against
/// 63,278 B as a lane (10.212 against 9.887 bits a line, for a series whose own entropy is
/// 9.803), and bearing twelve bytes at the head of every line - information or not - is
/// another 1,409 B that the body lane does not pay at all.
///
/// Measured on an earlier benchmark (5,083,864 B, 51,200 lines, one block) at
/// method 79's model: 298,803 B for the shipped payload, **295,325 B** for this lane.
pub struct Lanes {
    /// The transformed body: the body lane, then `width` planes.
    pub stream: Vec<u8>,
    /// The block's first timestamp, in milliseconds from the epoch.
    pub first_ms: u64,
    /// Decimal digits per delta, i.e. bytes per plane, 1..=[`DELTA_WIDTH`].
    pub width: usize,
    /// Lines in the block, i.e. deltas in the lane, i.e. bytes in one plane.
    pub lines: usize,
    /// The widest delta in the block. Encoder-side information: it is what sized
    /// [`Lanes::width`], and the decoder recovers the deltas from the planes instead of
    /// trusting a figure in the payload it could not check.
    pub widest: u64,
}

/// Split a block into the two lanes of method 90.
///
/// `None` when the block is not the shape [`worth_it`] describes, exactly as [`encode`]:
/// one gate, so a block either lane can take is a block the other can too.
pub fn encode_lanes(block: &[u8]) -> Option<Lanes> {
    let s = shape(block)?;
    let width = width_for(s.widest);
    // The body lane loses TS_LEN per line and the planes add `width` per line, so the
    // stream is shorter than the block whenever `width < TS_LEN` - always, and the
    // decoder relies on it to bound the body lane.
    let mut stream = Vec::with_capacity(block.len());
    let mut deltas: Vec<u64> = Vec::with_capacity(s.lines);
    let mut prev = s.first;
    let mut pos = 0usize;
    while pos < block.len() {
        let (line, next) = line_at(block, pos);
        let ts = parse_ts(line)?;
        let delta = if pos == 0 { 0 } else { ts - prev };
        debug_assert!(delta <= DELTA_MAX);
        deltas.push(delta);
        stream.extend_from_slice(&line[TS_LEN..]);
        // A block whose last line has no newline keeps not having one.
        if next > pos + line.len() {
            stream.push(b'\n');
        }
        prev = ts;
        pos = next;
    }
    debug_assert_eq!(deltas.len(), s.lines);
    // The planes, most significant digit first. Written as ASCII digits so the coder sees
    // one symbol alphabet per plane and so the stream of a plane is legible in a dump.
    let mut scale = 10u64.pow(width as u32 - 1);
    for _ in 0..width {
        for &d in &deltas {
            stream.push(b'0' + ((d / scale) % 10) as u8);
        }
        scale /= 10;
    }
    Some(Lanes {
        stream,
        first_ms: s.first,
        width,
        lines: s.lines,
        widest: s.widest,
    })
}

/// Undo [`encode_lanes`]: `stream` is the transformed body the decoder pulled out of the
/// coder, and the three other arguments are what the payload declared.
///
/// `None` is corruption - a declared width outside `1..=`[`DELTA_WIDTH`], a line count that
/// does not fit the block, a stream of the wrong length, a plane byte that is not a decimal
/// digit, a running value past [`MS_MAX`], a body lane that does not split into exactly
/// `lines` lines - and the caller turns it into the block's error rather than writing a
/// guess into an archive. Totality is the same obligation [`decode`] has: every byte of the
/// output is a function of the block's declared length and the stream, and a stream that
/// cannot produce exactly that many bytes is refused, not truncated.
pub fn decode_lanes(
    stream: &[u8],
    first_ms: u64,
    width: usize,
    lines: usize,
    raw_len: usize,
) -> Option<Vec<u8>> {
    if first_ms > MS_MAX || width == 0 || width > DELTA_WIDTH || lines == 0 {
        return None;
    }
    // The body lane is what the block lost: one timestamp per line. Its length is not
    // carried anywhere, it is `raw_len` minus those timestamps - which is also the bound
    // that keeps a declared `lines` from reading past the block.
    let body_len = raw_len.checked_sub(lines.checked_mul(TS_LEN)?)?;
    if body_len == 0 || stream.len() != body_len.checked_add(width.checked_mul(lines)?)? {
        return None;
    }
    let (body, planes) = stream.split_at(body_len);
    let mut out = Vec::with_capacity(raw_len.min(1 << 20));
    let mut ts = first_ms;
    let mut pos = 0usize;
    let scale = 10u64.pow(width as u32 - 1);
    for i in 0..lines {
        let mut delta = 0u64;
        let mut mul = scale;
        for k in 0..width {
            let b = planes[k * lines + i];
            if !b.is_ascii_digit() {
                return None;
            }
            delta = delta.checked_add((b - b'0') as u64 * mul)?;
            mul /= 10;
        }
        if i == 0 && delta != 0 {
            // The first line's predecessor is the block's first timestamp, so its field is
            // zero by construction; a nonzero one is a stream this lane did not write.
            return None;
        }
        ts = ts.checked_add(delta)?;
        if ts > MS_MAX {
            return None;
        }
        // A line of its own needs at least its terminator, and no line may overrun the
        // declared length: nothing about a stream may turn a 4 MiB block into an
        // allocation of a different size or into a walk that does not terminate.
        if pos == body_len && i + 1 < lines {
            return None;
        }
        let (line, next) = line_at(body, pos);
        // `line_at` never runs past the end of `body` and never returns `next == pos`
        // except at the very end, which is the one case the guard above allows; so the
        // walk consumes a body byte per line or stops.
        let newline = next > pos + line.len();
        if out.len() + TS_LEN + line.len() + newline as usize > raw_len {
            return None;
        }
        render_ts(ts, &mut out);
        out.extend_from_slice(line);
        if newline {
            out.push(b'\n');
        }
        pos = next;
    }
    // Every body byte is one line's, and the walk has to end where the lane does.
    (pos == body_len && out.len() == raw_len).then_some(out)
}

/// The bytes of the line starting at `pos`, up to and **excluding** the newline that
/// ends it (or to the end of `data`), and the offset the next line starts at.
fn line_at(data: &[u8], pos: usize) -> (&[u8], usize) {
    let rest = &data[pos..];
    match rest.iter().position(|&b| b == b'\n') {
        Some(n) => (&rest[..n], pos + n + 1),
        None => (rest, data.len()),
    }
}

/// The milliseconds of a canonical `YYYY-MM-DDTHH:MM:SS.mmmZ` at the head of `line`.
///
/// Total: bad digits, an out-of-range field and a date the calendar does not have all
/// return `None`. The last of those is caught by re-rendering the parsed value and
/// comparing it with the text, which is also what makes the encoder's promise - that
/// the inverse reproduces the block byte for byte - true by construction rather than by
/// a list of cases.
fn parse_ts(line: &[u8]) -> Option<u64> {
    let head = line.get(..TS_LEN)?;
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
    if head[13] != b':' || head[16] != b':' || head[19] != b'.' || head[23] != b'Z' {
        return None;
    }
    let (y, mo, d) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    let (h, mi, s, milli) = (num(11, 2)?, num(14, 2)?, num(17, 2)?, num(20, 3)?);
    // `days_from_civil` is total over the 4- and 2-digit fields, so a month of 99 or a
    // day of 00 lands on some other date and the re-render below refuses it.
    let days = days_from_civil(y as i64, mo as i64, d as i64);
    if days < 0 {
        return None;
    }
    let ms = (days as u64)
        .checked_mul(MS_PER_DAY)?
        .checked_add(h * MS_PER_HOUR + mi * MS_PER_MIN + s * MS_PER_SEC + milli)?;
    if ms > MS_MAX {
        return None;
    }
    (text(ms) == head).then_some(ms)
}

/// The value of one `DELTA_WIDTH`-digit field.
fn parse_delta(field: &[u8]) -> Option<u64> {
    if field.len() != DELTA_WIDTH {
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

/// Append one zero-padded [`DELTA_WIDTH`]-digit field.
fn write_delta(out: &mut Vec<u8>, delta: u64) {
    debug_assert!(delta <= DELTA_MAX);
    let mut digits = [b'0'; DELTA_WIDTH];
    let mut v = delta;
    let mut i = DELTA_WIDTH;
    while i > 0 {
        i -= 1;
        digits[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    out.extend_from_slice(&digits);
}

/// The canonical `TS_LEN`-byte text of `ms`: what [`parse_ts`] accepts and what
/// [`decode`] writes back.
pub fn text(ms: u64) -> [u8; TS_LEN] {
    let mut out = [0u8; TS_LEN];
    render_ts_into(ms, &mut out);
    out
}

/// Append the canonical `TS_LEN`-byte text of `ms` to `out`.
fn render_ts(ms: u64, out: &mut Vec<u8>) {
    out.extend_from_slice(&text(ms));
}

/// The canonical `TS_LEN`-byte text of `ms`, written into a fixed buffer.
fn render_ts_into(ms: u64, out: &mut [u8; TS_LEN]) {
    debug_assert!(ms <= MS_MAX);
    let days = (ms / MS_PER_DAY) as i64;
    let mut rem = ms % MS_PER_DAY;
    let (y, mo, d) = civil_from_days(days);
    let h = rem / MS_PER_HOUR;
    rem %= MS_PER_HOUR;
    let mi = rem / MS_PER_MIN;
    rem %= MS_PER_MIN;
    let s = rem / MS_PER_SEC;
    rem %= MS_PER_SEC;
    let put = |at: usize, n: usize, v: u64, out: &mut [u8; TS_LEN]| {
        let mut v = v;
        for i in (0..n).rev() {
            out[at + i] = b'0' + (v % 10) as u8;
            v /= 10;
        }
    };
    put(0, 4, y as u64, out);
    out[4] = b'-';
    put(5, 2, mo as u64, out);
    out[7] = b'-';
    put(8, 2, d as u64, out);
    out[10] = b'T';
    put(11, 2, h, out);
    out[13] = b':';
    put(14, 2, mi, out);
    out[16] = b':';
    put(17, 2, s, out);
    out[19] = b'.';
    put(20, 3, rem, out);
    out[23] = b'Z';
}

/// Days from 1970-01-01 to `y-m-d`, proleptic Gregorian (Howard Hinnant's algorithm).
///
/// Shared with [`crate::recdate`], whose `YYYY-MM-DDTHH:MM:SSZ` shape is the same
/// calendar one field shorter: two copies of this would be two chances to disagree about
/// which day a block's first line is on, and the inverse of a transform cannot disagree.
pub(crate) fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The inverse of [`days_from_civil`], shared with [`crate::recdate`].
pub(crate) fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `lines` stamped lines, monotone with a repeated-ish delta.
    fn log(lines: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut ms = 1_730_000_000_206u64;
        for i in 0..lines {
            out.extend_from_slice(&stamp(ms));
            out.extend_from_slice(format!(" INFO [svc] request completed n={i}\n").as_bytes());
            ms += 7 + (i as u64 * 13) % 5_000;
        }
        out
    }

    fn stamp(ms: u64) -> [u8; TS_LEN] {
        let mut text = [0u8; TS_LEN];
        render_ts_into(ms, &mut text);
        text
    }

    #[test]
    fn the_calendar_round_trips_over_every_day_it_can_name() {
        for z in [-719_162i64, -1, 0, 1, 20_022, 2_932_896] {
            let (y, m, d) = civil_from_days(z);
            assert_eq!(days_from_civil(y, m, d), z, "{z}");
        }
        // Every day of a century, one at a time: the two functions have to be inverses
        // for all of it, not for the six points above.
        let mut z = days_from_civil(1926, 1, 1);
        while z < days_from_civil(2026, 1, 1) {
            let (y, m, d) = civil_from_days(z);
            assert_eq!(days_from_civil(y, m, d), z);
            z += 1;
        }
        // And the ceiling is the last millisecond of the last day the shape can spell.
        assert_eq!(
            days_from_civil(9999, 12, 31) as u64 * MS_PER_DAY + MS_PER_DAY - 1,
            MS_MAX
        );
    }

    #[test]
    fn render_and_parse_are_inverses_at_the_ends_of_the_range() {
        for ms in [0u64, 1, 999, 1_000, 86_400_000, 1_700_000_000_000, MS_MAX] {
            let mut line = stamp(ms).to_vec();
            line.push(b'\n');
            assert_eq!(parse_ts(&line), Some(ms), "{ms}");
        }
        // The epoch and the ceiling, spelled out.
        assert_eq!(&stamp(0), b"1970-01-01T00:00:00.000Z");
        assert_eq!(&stamp(MS_MAX), b"9999-12-31T23:59:59.999Z");
        assert_eq!(&stamp(1_730_000_000_206), b"2024-10-27T03:33:20.206Z");
    }

    #[test]
    fn the_transform_round_trips_and_shrinks_every_line_by_the_field_width() {
        let block = log(40);
        assert!(worth_it(&block));
        let (stream, first) = encode(&block).expect("a stamped log");
        assert_eq!(first, 1_730_000_000_206);
        assert_eq!(stream.len(), block.len() - 40 * (TS_LEN - DELTA_WIDTH));
        assert_eq!(
            decode(&stream, first, block.len()).expect("the inverse"),
            block
        );
    }

    #[test]
    fn a_block_that_merely_starts_with_a_date_is_refused() {
        // One prose line in the middle of a stamped log is enough to refuse the block.
        let mut mixed = log(40);
        let at = mixed.iter().position(|&b| b == b'\n').unwrap() + 1;
        mixed.splice(
            at..at,
            b"INFO the date is 2024-10-27 and that is all\n"
                .iter()
                .copied(),
        );
        assert!(!worth_it(&mixed));

        // A block whose first line is a continuation of a line cut by the boundary.
        let mut partial = b"tail of a line cut by the block boundary\n".to_vec();
        partial.extend_from_slice(&log(40));
        assert!(!worth_it(&partial));
        assert!(encode(&partial).is_none());

        // A date in a header line, then ordinary dates: not a series.
        let mut header = b"generated 2024-10-27T03:33:20.206Z\n".to_vec();
        header.extend_from_slice(&log(40));
        assert!(!worth_it(&header));

        // A short file with a few stamped lines and nothing to gain.
        let mut small = b"2024-10-27T03:33:20.206Z boot\n".to_vec();
        small.extend_from_slice(b"2024-10-27T03:33:20.900Z stopped\n");
        assert!(!worth_it(&small));
    }

    #[test]
    fn the_gate_refuses_what_it_cannot_spell() {
        // Too few lines to be worth a pass.
        assert!(!worth_it(&log(MIN_LINES - 1)));
        assert!(worth_it(&log(MIN_LINES)));

        // A timestamp that goes backwards.
        let mut back = log(40);
        let second = back.iter().position(|&b| b == b'\n').unwrap() + 1;
        back[second..second + TS_LEN].copy_from_slice(b"2024-10-27T03:33:19.000Z");
        assert!(!worth_it(&back));

        // The same instant, spelled differently.
        let mut short = log(40);
        short[TS_LEN - 2..TS_LEN].copy_from_slice(b"+1");
        assert!(!worth_it(&short));

        // A delta past the 12-digit field.
        let mut far = log(40);
        let at = far.iter().position(|&b| b == b'\n').unwrap() + 1;
        far[at..at + TS_LEN].copy_from_slice(b"9999-12-31T23:59:59.999Z");
        assert!(!worth_it(&far));

        // A date the calendar does not have, and a field out of range.
        for bad in [
            &b"2024-02-30T03:33:20.206Z"[..],
            &b"2024-13-27T03:33:20.206Z"[..],
            &b"2024-10-27T24:33:20.206Z"[..],
            &b"2024-10-27T03:60:20.206Z"[..],
            &b"2024-10-27T03:33:60.206Z"[..],
            &b"2024-10-27t03:33:20.206Z"[..],
            &b"2024-10-27T03:33:20.206 "[..],
        ] {
            let mut block = log(40);
            block[..TS_LEN].copy_from_slice(bad);
            assert!(!worth_it(&block), "{}", String::from_utf8_lossy(bad));
        }

        // No lines at all.
        assert!(!worth_it(b""));
        assert!(!worth_it(b"no newline here"));
    }

    #[test]
    fn a_final_line_without_a_newline_survives_the_round_trip() {
        let mut block = log(40);
        block.pop();
        assert!(worth_it(&block));
        let (stream, first) = encode(&block).unwrap();
        assert_eq!(decode(&stream, first, block.len()).unwrap(), block);
    }

    #[test]
    fn the_inverse_refuses_a_stream_it_did_not_write() {
        let block = log(40);
        let (stream, first) = encode(&block).unwrap();

        // A field that is not a decimal digit.
        let mut bad = stream.clone();
        bad[3] = b'x';
        assert!(decode(&bad, first, block.len()).is_none());

        // A stream that stops early.
        assert!(decode(&stream[..stream.len() - 1], first, block.len()).is_none());

        // The right stream against the wrong declared length, both ways.
        assert!(decode(&stream, first, block.len() - 1).is_none());
        assert!(decode(&stream, first, block.len() + 1).is_none());

        // A first value past the calendar the shape can name.
        assert!(decode(&stream, MS_MAX + 1, block.len()).is_none());

        // A delta that walks off the end of the calendar.
        let mut over = stream.clone();
        over[..DELTA_WIDTH].copy_from_slice(b"999999999999");
        assert!(decode(&over, MS_MAX - 1, block.len()).is_none());

        // Every prefix of a valid stream is either a shorter block or a refusal, and
        // never a panic or a length that disagrees with what was asked for.
        for cut in (0..stream.len()).step_by(997) {
            if let Some(out) = decode(&stream[..cut], first, block.len()) {
                assert_eq!(out.len(), block.len());
            }
        }

        // An empty stream cannot produce a block.
        assert!(decode(&[], first, TS_LEN).is_none());
    }

    #[test]
    fn the_same_timestamp_twice_is_a_zero_delta() {
        let mut block = log(40);
        let first_end = block.iter().position(|&b| b == b'\n').unwrap();
        let head = block[..TS_LEN].to_vec();
        block[first_end + 1..first_end + 1 + TS_LEN].copy_from_slice(&head);
        assert!(worth_it(&block));
        let (stream, first_ms) = encode(&block).unwrap();
        // Line two's field sits after line one's field and line one's remaining bytes.
        let at = DELTA_WIDTH + (first_end - TS_LEN) + 1;
        assert_eq!(&stream[at..at + DELTA_WIDTH], b"000000000000");
        assert_eq!(decode(&stream, first_ms, block.len()).unwrap(), block);
    }

    #[test]
    fn every_line_is_a_field_and_nothing_else_moves() {
        // The stream has to be the block with the timestamps cut out - no reformatting,
        // no reordering, no newline added or dropped.
        let block = log(40);
        let (stream, _) = encode(&block).unwrap();
        let mut block_rest = Vec::new();
        for line in block.split_inclusive(|&b| b == b'\n') {
            block_rest.extend_from_slice(&line[TS_LEN..]);
        }
        let mut stream_rest = Vec::new();
        let mut at = 0usize;
        while at < stream.len() {
            at += DELTA_WIDTH;
            let take = stream[at..]
                .iter()
                .position(|&b| b == b'\n')
                .map_or(stream.len() - at, |i| i + 1);
            stream_rest.extend_from_slice(&stream[at..at + take]);
            at += take;
        }
        assert_eq!(at, stream.len());
        assert_eq!(stream_rest, block_rest);
    }

    /// The same fixture, with every delta multiplied by `gap`: the shape a series with a
    /// wider gap has, without a second generator.
    fn log_gapped(lines: usize, gap: u64) -> Vec<u8> {
        let mut out = Vec::new();
        let mut ms = 1_730_000_000_206u64;
        for i in 0..lines {
            out.extend_from_slice(&stamp(ms));
            out.extend_from_slice(format!(" INFO [svc] request completed n={i}\n").as_bytes());
            ms += (7 + (i as u64 * 13) % 5_000) * gap;
        }
        out
    }

    #[test]
    fn the_delta_lane_round_trips_and_is_the_block_minus_its_timestamps() {
        let block = log(40);
        let l = encode_lanes(&block).expect("a stamped log");
        assert_eq!(l.first_ms, 1_730_000_000_206);
        assert_eq!(l.lines, 40);
        // The width is the widest delta's digits, not the format's.
        assert_eq!(l.widest, 501);
        assert_eq!(l.width, width_for(l.widest));
        assert_eq!(l.width, 3);
        assert_eq!(l.stream.len(), block.len() - 40 * TS_LEN + 40 * l.width);
        assert_eq!(
            decode_lanes(&l.stream, l.first_ms, l.width, l.lines, block.len()),
            Some(block.clone())
        );

        // The body lane comes first and is exactly the block with every timestamp cut
        // out - no reformatting, no reordering, no newline added or dropped.
        let body: Vec<u8> = block
            .split_inclusive(|&b| b == b'\n')
            .flat_map(|line| line[TS_LEN..].iter().copied())
            .collect();
        assert_eq!(&l.stream[..body.len()], &body[..]);
    }

    #[test]
    fn the_planes_are_one_digit_per_line_most_significant_first() {
        let block = log(40);
        let l = encode_lanes(&block).unwrap();
        let body_len = l.stream.len() - l.width * l.lines;
        let mut prev = l.first_ms;
        let mut want = Vec::new();
        for (i, line) in block.split_inclusive(|&b| b == b'\n').enumerate() {
            let ts = parse_ts(line).unwrap();
            want.push(if i == 0 { 0 } else { ts - prev });
            prev = ts;
        }
        for k in 0..l.width {
            for (i, &d) in want.iter().enumerate() {
                let digit = (d / 10u64.pow(l.width as u32 - 1 - k as u32)) % 10;
                assert_eq!(
                    l.stream[body_len + k * l.lines + i],
                    b'0' + digit as u8,
                    "plane {k} line {i}"
                );
            }
        }
        // The planes are a lane of their own, not an interleaving: the bodies end and the
        // planes begin, and plane k of line i sits at body_len + k * lines + i.
        assert_eq!(l.stream.len(), body_len + l.width * l.lines);
    }

    #[test]
    fn the_width_follows_the_widest_delta_and_never_the_format() {
        // The plane count is the data's, not DELTA_WIDTH's: 1 for a series that does not
        // move, and the digits of the one widest gap for a series that does.
        assert_eq!(width_for(0), 1);
        assert_eq!(width_for(9), 1);
        assert_eq!(width_for(10), 2);
        assert_eq!(width_for(999), 3);
        assert_eq!(width_for(1_000), 4);
        assert_eq!(width_for(5_739_212), 7);
        assert_eq!(width_for(DELTA_MAX), DELTA_WIDTH);

        // A block whose deltas all fit three digits pays three planes and not twelve, and
        // a block with a thousand-fold gap pays for the gap.
        let narrow = encode_lanes(&log(40)).unwrap();
        assert_eq!(narrow.width, 3);
        let wide = log_gapped(40, 1_000);
        let l = encode_lanes(&wide).unwrap();
        assert_eq!(l.widest, 501_000);
        assert_eq!(l.width, 6);
        assert!(l.width > narrow.width);
        assert_eq!(
            decode_lanes(&l.stream, l.first_ms, l.width, l.lines, wide.len()),
            Some(wide)
        );
    }

    #[test]
    fn both_lanes_take_exactly_the_blocks_the_one_gate_takes() {
        // One gate, two transforms: a block the gate refuses must be refused by both, or
        // the ladder could offer a lane a payload the other cannot write.
        let mut mixed = log(40);
        let at = mixed.iter().position(|&b| b == b'\n').unwrap() + 1;
        mixed.splice(at..at, b"no date here\n".iter().copied());
        let mut back = log(40);
        back[TS_LEN..TS_LEN + 19].copy_from_slice(b"2024-10-26T03:33:20");
        let cases = vec![
            log(40),
            log_gapped(40, 1_000),
            b"".to_vec(),
            log(8),
            mixed,
            back,
        ];
        for c in cases {
            assert_eq!(
                worth_it(&c),
                encode_lanes(&c).is_some(),
                "{} bytes",
                c.len()
            );
            if let Some(l) = encode_lanes(&c) {
                assert_eq!(
                    decode_lanes(&l.stream, l.first_ms, l.width, l.lines, c.len()),
                    Some(c),
                    "the lane has to invert the block the gate accepted"
                );
            }
        }
    }

    #[test]
    fn a_final_line_without_a_newline_survives_the_lane_round_trip() {
        let mut block = log(40);
        block.pop();
        let l = encode_lanes(&block).unwrap();
        assert_eq!(
            decode_lanes(&l.stream, l.first_ms, l.width, l.lines, block.len()),
            Some(block)
        );
    }

    #[test]
    fn the_lane_inverse_refuses_a_stream_it_did_not_write() {
        let block = log(40);
        let l = encode_lanes(&block).unwrap();
        let (s, first, w, n) = (&l.stream, l.first_ms, l.width, l.lines);
        let ok =
            |x: &[u8], f: u64, ww: usize, nn: usize, raw: usize| decode_lanes(x, f, ww, nn, raw);
        assert_eq!(ok(s, first, w, n, block.len()), Some(block.clone()));
        let body_len = s.len() - w * n;

        // A declared width outside the field, and a line count of zero.
        assert!(ok(s, first, 0, n, block.len()).is_none());
        assert!(ok(s, first, DELTA_WIDTH + 1, n, block.len()).is_none());
        assert!(ok(s, first, w, 0, block.len()).is_none());

        // A plane byte that is not a decimal digit.
        let mut bad = s.clone();
        let last = bad.len() - 1;
        bad[last] = b'x';
        assert!(ok(&bad, first, w, n, block.len()).is_none());

        // A first field that is not zero: the encoder's first line always writes one.
        let mut nonzero = s.clone();
        nonzero[body_len] = b'1';
        assert!(ok(&nonzero, first, w, n, block.len()).is_none());

        // The right stream against the wrong declared length, and the wrong line count.
        assert!(ok(s, first, w, n, block.len() - 1).is_none());
        assert!(ok(s, first, w, n, block.len() + 1).is_none());
        assert!(ok(s, first, w, n + 1, block.len()).is_none());
        assert!(ok(s, first, w, n - 1, block.len()).is_none());

        // A line count that cannot fit the block at all.
        assert!(ok(s, first, w, block.len(), block.len()).is_none());

        // A running value past the calendar the shape can name.
        assert!(ok(s, MS_MAX + 1, w, n, block.len()).is_none());
        let mut over = s.clone();
        for k in 0..w {
            over[body_len + k * n] = b'9';
        }
        assert!(ok(&over, MS_MAX - 1, w, n, block.len()).is_none());

        // A body lane that does not split into the declared number of lines: an extra line
        // break inside it, with the stream still the declared length, has to be refused
        // rather than walked off the end.
        let mut extra = s.clone();
        let at = extra[..body_len].iter().position(|&b| b == b' ').unwrap();
        extra[at] = b'\n';
        assert!(ok(&extra, first, w, n, block.len()).is_none());

        // Every prefix of a valid stream is either a refusal or a block of the declared
        // length, and never a panic.
        for cut in (0..s.len()).step_by(397) {
            if let Some(out) = ok(&s[..cut], first, w, n, block.len()) {
                assert_eq!(out.len(), block.len());
            }
        }
    }
}
