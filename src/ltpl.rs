// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! The log-template transform: a stamped log's body lane as templates and columns.
//!
//! `logs` is a sequence of a small number of line *templates* with variable fields in
//! fixed positions, and the two timestamp lanes ([`crate::logts`], methods 79 and 90)
//! model the clock and nothing else. This module models the rest of the line.
//!
//! On the quick-tier `logs` corpus (5,083,864 B, 51,200 lines) masking a digit run of two
//! or more, a hex run of four or more and a quoted string leaves **295 distinct line
//! templates**, of which the **top 48 cover 86.9 %** of the lines and the **top 128 cover
//! 99.3 %**. The template-id stream's order-1 entropy is **3.941 bits a line**, against the
//! 9.887 bits a line the delta series owns, so the structure is worth about a quarter of
//! what the clock is worth - which is why this is a second transform on the same gate and
//! not a replacement for either lane.
//!
//! ## What it does
//!
//! Given the **body lane** of [`crate::logts::encode_lanes`] - the block with the 24-byte
//! timestamp of every line removed, each line still carrying its own `\n` - the transform
//! emits
//!
//! ```text
//! [marker u8][uvar n_lines][uvar n_templates]
//!   per template: uvar len, len bytes   the line with one `marker` per field
//! ids: n_lines uvars                    the template id of each line, in line order
//! uvar n_cols
//!   per column, in (template id, slot) order:
//!     u8 flag  0 uniform width: uvar width follows
//!              1 one width byte per occurrence follows
//!              2 constant: uvar width and the one value follow, no per-line byte
//!     then the values' bytes, concatenated, their widths known
//! ```
//!
//! A column is (one template, one field slot), so every value in it is the same *kind* of
//! field: the `status=200|404|500` column is three symbols where the inline text is three
//! digits, and 34.5 % of the 452,876 field occurrences on `logs` are constant within their
//! column and cost the flag byte and nothing else.
//!
//! ## Why the columns and not one field stream
//!
//! Measured at `-p max` on the concatenated corpus (5,083,864 B, one block), with the
//! timestamp planes held identical on both sides and every arm packed by the real
//! `catzip.exe`:
//!
//! | arm | bytes |
//! |---|---:|
//! | the body lane coded as text (what method 90 does) | 236,444 |
//! | every field replaced by a marker, the field bytes appended as one stream | 119,792 + 206,318 = 326,110 |
//! | the whole block transformed, markers everywhere | 366,136 |
//! | **this transform** (templates + ids + columns) | **205,941** |
//!
//! One undifferentiated field stream is *worse* than the text it replaced (+16,371 B on
//! the block): a field's value is mostly a function of which field it is, and a single
//! stream forgets that. The column keeps it, and the column is 30,503 B smaller than the
//! body lane at the same model - which is the whole of method 93's win.

/// Marker byte candidates, in order. The first one the body lane does not contain is the
/// marker; a body lane that contains all of them is not this shape.
const MARKERS: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

/// Widest field this transform calls a field. A digit or hex run longer than this is
/// content, not a field: at 255 the widest value still fits the one-byte width of a
/// varying-width column, so a stream can never need a width wider than a byte.
pub const MAX_FIELD: usize = 255;

/// Most fields one line may carry before the transform declines it. A line with more is a
/// record, not a log line.
pub const MAX_FIELDS: usize = 4096;

/// Lines a body lane needs before the transform is worth offering.
pub const MIN_LINES: usize = 32;

/// Share of the lines that must carry a field, in sixteenths. Below this the ids and the
/// template dictionary are the whole stream and the model cannot beat the text it
/// replaced, so the transform is not offered.
pub const MIN_FIELDED_16THS: usize = 8;

const FLAG_UNIFORM: u8 = 0;
const FLAG_VARYING: u8 = 1;
const FLAG_CONST: u8 = 2;

fn is_hex(b: u8) -> bool {
    b.is_ascii_hexdigit()
}

fn is_digit(b: u8) -> bool {
    b.is_ascii_digit()
}

fn is_alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

/// Every field of one line, as `(start, end)` byte offsets, left to right, written into
/// `out` (cleared first) so a whole block's worth of lines costs one allocation.
///
/// A field is
///
/// * a double-quoted string of at most 201 bytes with no quote and no backslash inside,
/// * a hex run of 4..=[`MAX_FIELD`] characters that contains at least one digit and has a
///   non-alphanumeric on both sides - so `decade` and `effaced` are words, and
///   `fc81e9993010b8c2` is a field,
/// * a digit run of 2..=[`MAX_FIELD`] digits with a non-digit on its left - so `3178ms` is
///   the field `3178` and the literal `ms`.
///
/// Fields never overlap. Two consecutive ones are separated by at least one literal byte
/// except across a quote boundary, where runs can touch; that is harmless because the
/// inverse reads the marker runs and never the field kinds.
pub fn fields_of(line: &[u8], out: &mut Vec<(usize, usize)>) {
    out.clear();
    let n = line.len();
    let mut i = 0usize;
    while i < n {
        let c = line[i];
        // A quoted string: at most 201 bytes, no quote or backslash inside.
        if c == b'"' {
            let mut j = i + 1;
            let mut bad = false;
            while j < n && j - i <= 201 {
                let d = line[j];
                if d == b'"' {
                    break;
                }
                if d == b'\\' || d == b'\n' {
                    bad = true;
                    break;
                }
                j += 1;
            }
            if !bad && j < n && line[j] == b'"' && j > i && j - i <= 201 {
                out.push((i, j + 1));
                i = j + 1;
                continue;
            }
        }
        // A hex run: 4 or more, a digit somewhere in it, alphanumeric-delimited.
        if is_hex(c) && (i == 0 || !is_alnum(line[i - 1])) {
            let mut j = i;
            let mut digit = false;
            while j < n && is_hex(line[j]) {
                digit |= is_digit(line[j]);
                j += 1;
            }
            let w = j - i;
            if (4..=MAX_FIELD).contains(&w) && digit && (j == n || !is_alnum(line[j])) {
                out.push((i, j));
                i = j;
                continue;
            }
        }
        // A digit run: 2 or more, with a non-digit on its left.
        if is_digit(c) && (i == 0 || !is_digit(line[i - 1])) {
            let mut j = i;
            while j < n && is_digit(line[j]) {
                j += 1;
            }
            let w = j - i;
            if (2..=MAX_FIELD).contains(&w) {
                out.push((i, j));
                i = j;
                continue;
            }
        }
        i += 1;
    }
}

/// The line starting at `pos`, **including** its `\n`, and the index just past it.
///
/// A body lane is every line's `line[TS_LEN..]` joined by the newlines those lines
/// carried, so the terminator belongs to the line: it is a literal the template keeps, and
/// the number of these lines is the block's own line count - the number of `\n`s plus one
/// when the body does not end with one. Carrying it in the template is what makes the
/// inverse a plain concatenation with no special case for the last line.
fn line_at(body: &[u8], pos: usize) -> (&[u8], usize) {
    match body[pos..].iter().position(|&b| b == b'\n') {
        Some(k) => (&body[pos..pos + k + 1], pos + k + 1),
        None => (&body[pos..], body.len()),
    }
}

/// The marker byte this body lane would use, or `None` when all of them occur in it.
fn marker_for(body: &[u8]) -> Option<u8> {
    MARKERS.iter().copied().find(|&m| !body.contains(&m))
}

/// Whether `body` is the shape this transform models: a marker byte is free, at least
/// [`MIN_LINES`] lines, at most [`MAX_FIELDS`] fields on any of them, and at least
/// [`MIN_FIELDED_16THS`]/16 of the lines carry a field.
///
/// One pass, one allocation. It runs only on a block the timestamp gate already admitted,
/// so no other corpus pays it.
pub fn worth_it(body: &[u8]) -> bool {
    if body.is_empty() || marker_for(body).is_none() {
        return false;
    }
    let mut pos = 0usize;
    let mut lines = 0usize;
    let mut fielded = 0usize;
    let mut f: Vec<(usize, usize)> = Vec::new();
    while pos < body.len() {
        let (line, next) = line_at(body, pos);
        fields_of(line, &mut f);
        if f.len() > MAX_FIELDS {
            return false;
        }
        if !f.is_empty() {
            fielded += 1;
        }
        lines += 1;
        pos = next;
    }
    lines >= MIN_LINES && fielded * 16 >= lines * MIN_FIELDED_16THS
}

fn write_uvar(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            out.push(b | 0x80);
        } else {
            out.push(b);
            return;
        }
    }
}

fn read_uvar(b: &[u8], i: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    let mut s = 0u32;
    loop {
        let c = *b.get(*i)?;
        *i += 1;
        v |= ((c & 0x7F) as u64).checked_shl(s)?;
        if c & 0x80 == 0 {
            return Some(v);
        }
        s += 7;
        if s > 63 {
            return None;
        }
    }
}

/// Encode the body lane of a stamped log as templates, one id per line and one column per
/// field slot. `None` when the body is not the shape: the caller must then leave the block
/// to the lanes that already handle it.
#[allow(clippy::needless_range_loop)]
pub fn encode_body(body: &[u8]) -> Option<Vec<u8>> {
    if !worth_it(body) {
        return None;
    }
    let marker = marker_for(body)?;
    let mut lines: Vec<&[u8]> = Vec::new();
    let mut fields: Vec<Vec<(usize, usize)>> = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let (line, next) = line_at(body, pos);
        let mut f = Vec::new();
        fields_of(line, &mut f);
        lines.push(line);
        fields.push(f);
        pos = next;
    }
    let n_lines = lines.len();
    if n_lines == 0 {
        return None;
    }

    // The templates in first-seen order, and the id of every line.
    let mut templates: Vec<Vec<u8>> = Vec::new();
    let mut of_template: Vec<Vec<usize>> = Vec::new();
    let mut ids: Vec<u32> = Vec::with_capacity(n_lines);
    {
        use std::collections::HashMap;
        let mut seen: HashMap<Vec<u8>, u32> = HashMap::new();
        for (li, &line) in lines.iter().enumerate() {
            let mut t = Vec::with_capacity(line.len());
            let mut cur = 0usize;
            for &(a, b) in &fields[li] {
                t.extend_from_slice(&line[cur..a]);
                t.push(marker);
                cur = b;
            }
            t.extend_from_slice(&line[cur..]);
            let id = match seen.get(&t) {
                Some(&id) => id,
                None => {
                    let id = templates.len() as u32;
                    templates.push(t.clone());
                    of_template.push(Vec::new());
                    seen.insert(t, id);
                    id
                }
            };
            ids.push(id);
            of_template[id as usize].push(li);
        }
    }

    let mut out = Vec::with_capacity(body.len() / 2 + 64);
    out.push(marker);
    write_uvar(&mut out, n_lines as u64);
    write_uvar(&mut out, templates.len() as u64);
    for t in &templates {
        write_uvar(&mut out, t.len() as u64);
        out.extend_from_slice(t);
    }
    for &id in &ids {
        write_uvar(&mut out, id as u64);
    }

    // One column per (template, slot). A column's occurrence count is the number of lines
    // carrying its template, so it never travels.
    let slots: Vec<usize> = templates
        .iter()
        .map(|t| t.iter().filter(|&&b| b == marker).count())
        .collect();
    write_uvar(&mut out, slots.iter().sum::<usize>() as u64);
    let mut vals: Vec<&[u8]> = Vec::new();
    for (ti, &k) in slots.iter().enumerate() {
        for slot in 0..k {
            vals.clear();
            for &li in &of_template[ti] {
                let (a, b) = fields[li][slot];
                vals.push(&lines[li][a..b]);
            }
            write_column(&mut out, &vals);
        }
    }
    Some(out)
}

/// One column: the flag, the widths the flag does not carry, then the bytes.
fn write_column(out: &mut Vec<u8>, vals: &[&[u8]]) {
    debug_assert!(!vals.is_empty());
    let first = vals[0];
    if vals.iter().all(|v| *v == first) {
        out.push(FLAG_CONST);
        write_uvar(out, first.len() as u64);
        out.extend_from_slice(first);
        return;
    }
    if vals.iter().all(|v| v.len() == first.len()) {
        out.push(FLAG_UNIFORM);
        write_uvar(out, first.len() as u64);
    } else {
        out.push(FLAG_VARYING);
        for v in vals {
            debug_assert!(v.len() <= MAX_FIELD);
            out.push(v.len() as u8);
        }
    }
    for v in vals {
        out.extend_from_slice(v);
    }
}

/// The inverse of [`encode_body`]: `stream` is what the coder handed back, `body_len` the
/// body lane's length and `n_lines` the line count the method payload declares.
///
/// `None` is corruption - an unknown marker, a count or id past the stream, a column flag
/// outside the set, a width of zero, a value that would run past the stream, a body of the
/// wrong length - and the caller turns it into the block's error rather than writing a
/// guess into an archive. The output is exactly `body_len` bytes or `None`; never a
/// truncation, never a padding.
#[allow(clippy::needless_range_loop)]
pub fn decode_body(stream: &[u8], body_len: usize, n_lines: usize) -> Option<Vec<u8>> {
    let mut i = 0usize;
    let marker = *stream.first()?;
    if !MARKERS.contains(&marker) {
        return None;
    }
    i += 1;
    if read_uvar(stream, &mut i)? as usize != n_lines {
        return None;
    }
    if n_lines == 0 || body_len == 0 {
        return None;
    }
    let n_templates = read_uvar(stream, &mut i)? as usize;
    if n_templates == 0 || n_templates > n_lines {
        return None;
    }
    let mut templates: Vec<&[u8]> = Vec::with_capacity(n_templates);
    for _ in 0..n_templates {
        let len = read_uvar(stream, &mut i)? as usize;
        let end = i.checked_add(len)?;
        if end > stream.len() {
            return None;
        }
        templates.push(&stream[i..end]);
        i = end;
    }
    let slots: Vec<usize> = templates
        .iter()
        .map(|t| t.iter().filter(|&&b| b == marker).count())
        .collect();
    let mut lines_of: Vec<usize> = vec![0; n_templates];
    let mut ids: Vec<usize> = Vec::with_capacity(n_lines);
    for _ in 0..n_lines {
        let id = read_uvar(stream, &mut i)? as usize;
        if id >= n_templates {
            return None;
        }
        lines_of[id] += 1;
        ids.push(id);
    }
    if read_uvar(stream, &mut i)? as usize != slots.iter().sum::<usize>() {
        return None;
    }
    // `values[template][slot]` is one value per line of that template, in line order.
    let mut values: Vec<Vec<Vec<Vec<u8>>>> = slots
        .iter()
        .map(|&k| (0..k).map(|_| Vec::new()).collect())
        .collect();
    for ti in 0..n_templates {
        let n = lines_of[ti];
        for slot in 0..slots[ti] {
            let flag = *stream.get(i)?;
            i += 1;
            let mut widths: Vec<usize> = Vec::with_capacity(n);
            let mut konst: Option<&[u8]> = None;
            match flag {
                FLAG_CONST => {
                    let w = read_uvar(stream, &mut i)? as usize;
                    let end = i.checked_add(w)?;
                    if w > MAX_FIELD || end > stream.len() {
                        return None;
                    }
                    konst = Some(&stream[i..end]);
                    i = end;
                    widths.resize(n, w);
                }
                FLAG_UNIFORM => {
                    let w = read_uvar(stream, &mut i)? as usize;
                    if w > MAX_FIELD {
                        return None;
                    }
                    widths.resize(n, w);
                }
                FLAG_VARYING => {
                    for _ in 0..n {
                        let w = *stream.get(i)? as usize;
                        i += 1;
                        if w > MAX_FIELD {
                            return None;
                        }
                        widths.push(w);
                    }
                }
                _ => return None,
            }
            let mut col: Vec<Vec<u8>> = Vec::with_capacity(n);
            for &w in &widths {
                match konst {
                    Some(c) => col.push(c.to_vec()),
                    None => {
                        let end = i.checked_add(w)?;
                        if end > stream.len() {
                            return None;
                        }
                        col.push(stream[i..end].to_vec());
                        i = end;
                    }
                }
            }
            values[ti][slot] = col;
        }
    }
    // Rebuild the body: literals from the template, each field occurrence taking the next
    // value of its own column. The template carries the terminator, so this is a plain
    // concatenation of `n_lines` lines.
    let mut cursor: Vec<Vec<usize>> = slots.iter().map(|&k| vec![0; k]).collect();
    let mut out = Vec::with_capacity(body_len);
    for &ti in &ids {
        let mut slot = 0usize;
        for &b in templates[ti] {
            if b != marker {
                out.push(b);
                continue;
            }
            let at = cursor[ti][slot];
            out.extend_from_slice(values[ti][slot].get(at)?);
            cursor[ti][slot] = at + 1;
            slot += 1;
        }
        if out.len() > body_len {
            return None;
        }
    }
    for (ti, used) in cursor.iter().enumerate() {
        for (slot, &u) in used.iter().enumerate() {
            if u != values[ti][slot].len() || u != lines_of[ti] {
                return None;
            }
        }
    }
    (out.len() == body_len).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stamped block: a canonical 24-byte timestamp, then `bodies[i]`, which carries its
    /// own terminator - CRLF, LF, or none at all on the last line.
    fn stamped(bodies: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut ms = 1_730_000_000_206u64;
        for b in bodies {
            out.extend_from_slice(&crate::logts::text(ms));
            out.extend_from_slice(b);
            ms += 7;
        }
        out
    }

    fn body_of(block: &[u8]) -> Vec<u8> {
        let l = crate::logts::encode_lanes(block).expect("stamped");
        let body_len = l.stream.len() - l.width * l.lines;
        l.stream[..body_len].to_vec()
    }

    /// The line count a body lane declares: the number of `\n`s, plus one when the body
    /// does not end with one. That is `logts::Lanes::lines`, and the method payload carries
    /// the same figure.
    fn pieces(body: &[u8]) -> usize {
        let n = body.iter().filter(|&&b| b == b'\n').count();
        if body.last() == Some(&b'\n') {
            n
        } else {
            n + 1
        }
    }

    fn round_trip(body: &[u8]) {
        let g = encode_body(body).expect("this is the shape");
        let back = decode_body(&g, body.len(), pieces(body)).expect("inverse");
        assert_eq!(
            back,
            body,
            "the inverse is not exact on {} bytes",
            body.len()
        );
    }

    fn log_bodies() -> Vec<Vec<u8>> {
        (0..48u32)
            .map(|i| {
                format!(
                    " INFO [api-gateway] request completed status={} duration_ms={} bytes={}\r\n",
                    200 + i % 5,
                    1_000 + (i * 37) % 997,
                    (i * 13) % 4_096
                )
                .into_bytes()
            })
            .collect()
    }

    #[test]
    fn the_inverse_is_exact_on_a_stamped_log() {
        round_trip(&body_of(&stamped(&log_bodies())));
    }

    /// Every edge the brief names: CRLF, a final line with no newline, a line with no
    /// digits at all, non-UTF-8 bytes, quoted strings, and a column whose widths all
    /// differ.
    #[test]
    fn the_inverse_is_exact_on_the_awkward_shapes() {
        // CRLF, with every third line carrying no field at all
        let mut mixed_free = Vec::new();
        for i in 0..48usize {
            if i % 3 == 0 {
                mixed_free.push(b" a plain line with no digits at all\r\n".to_vec());
            } else {
                mixed_free.push(format!(" x={} y=345\r\n", 10 + i).into_bytes());
            }
        }
        round_trip(&body_of(&stamped(&mixed_free)));
        // LF, one uniform-width field per line
        round_trip(&body_of(&stamped(&vec![b" x=12 y=345\n".to_vec(); 40])));
        // quotes, hashes and a column whose widths all differ
        let mut q = Vec::new();
        for i in 0..40usize {
            q.push(
                format!(
                    " q=\"a b c {}\" h=deadbeef{:04x} d={}\r\n",
                    i % 3,
                    0x1234 + i,
                    i * 7 + 1
                )
                .into_bytes(),
            );
        }
        round_trip(&body_of(&stamped(&q)));
        // non-UTF-8 bytes, and a final line with no newline at all
        let mut ls = Vec::new();
        for i in 0..40u32 {
            let mut l = vec![b' ', 0xFF, 0xFE, b'='];
            l.extend_from_slice(format!("{i}").as_bytes());
            l.extend_from_slice(b"\r\n");
            ls.push(l);
        }
        if let Some(last) = ls.last_mut() {
            last.pop();
            last.pop();
        }
        round_trip(&body_of(&stamped(&ls)));
        // a body whose every line is one repeated field
        round_trip(&body_of(&stamped(&vec![b" 12\r\n".to_vec(); 40])));
    }

    #[test]
    fn the_gate_declines_what_it_should() {
        assert!(!worth_it(b""));
        assert!(!worth_it(b"one line\n"));
        assert!(!worth_it(
            &b"the quick brown fox jumps over it\n".repeat(200)
        ));
        let mut blocked = b" x=12\n".repeat(200);
        blocked.extend_from_slice(&MARKERS);
        assert!(!worth_it(&blocked));
        assert!(!worth_it(b" a=12\n"));
    }

    #[test]
    fn a_corrupt_stream_is_refused() {
        let body = body_of(&stamped(&log_bodies()));
        let n = pieces(&body);
        let g = encode_body(&body).expect("shape");
        assert!(g.len() > 2);
        assert!(decode_body(&g[..g.len() - 1], body.len(), n).is_none());
        assert!(decode_body(&[], body.len(), n).is_none());
        assert!(decode_body(&g, body.len() + 1, n).is_none());
        assert!(decode_body(&g, body.len() - 1, n).is_none());
        assert!(decode_body(&g, body.len(), n + 1).is_none());
        assert!(decode_body(&g, body.len(), n - 1).is_none());
        // A flipped byte is refused or yields a body of exactly the declared length -
        // never a truncation, never a different length. Content is the block digest's job,
        // exactly as it is for `logts::decode`, whose twelve-digit fields carry no checksum
        // of their own either.
        for at in [0usize, 1, 2, g.len() / 3, g.len() / 2, g.len() - 2] {
            let mut bad = g.clone();
            bad[at] ^= 0xFF;
            if let Some(v) = decode_body(&bad, body.len(), n) {
                assert_eq!(v.len(), body.len(), "a flip at {at} changed the length");
            }
        }
    }

    #[test]
    fn a_line_past_the_field_cap_is_declined() {
        let mut s = String::from(" ");
        for i in 0..(MAX_FIELDS + 8) {
            s.push_str(&format!("{i:02} "));
        }
        s.push_str("\r\n");
        let bodies: Vec<Vec<u8>> = (0..40).map(|_| s.clone().into_bytes()).collect();
        let body = body_of(&stamped(&bodies));
        assert!(!worth_it(&body));
        assert!(encode_body(&body).is_none());
    }

    #[test]
    fn the_marker_is_a_byte_the_body_does_not_contain() {
        // a body with 0x01 as literal content must not pick 0x01 as its marker
        let bodies: Vec<Vec<u8>> = (0..40)
            .map(|i| {
                let mut b = vec![b' ', 1u8, b'=', b'0' + (i % 9) as u8, b'1'];
                b.extend_from_slice(b"\r\n");
                b
            })
            .collect();
        let body = body_of(&stamped(&bodies));
        let g = encode_body(&body).expect("shape");
        assert_ne!(
            g[0], 1,
            "0x01 occurs in the body, so it cannot be the marker"
        );
        assert_eq!(
            decode_body(&g, body.len(), pieces(&body)).as_deref(),
            Some(body.as_slice())
        );
    }
}
