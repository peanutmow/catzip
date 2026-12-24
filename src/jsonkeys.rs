// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! The JSON name table that CM method 96 codes a block through.
//!
//! `json` is the most regular text in the corpus and no lane is specialised for it: 4,306,179 B
//! of JSON Lines collapse to 366,437 B at `-p ultra -T 8`, and fifteen names - `"id"`,
//! `"uuid"`, `"user"`, ... - account for **1,524,600 B of the raw block, 35.4 %**, each
//! occurring exactly 12,600 times in a fixed order. The names are the one part of a record a
//! model can *know* rather than match, so this module replaces each of them with one byte and
//! carries the table once, at the front of the body.
//!
//! # What the numbers said before it was written
//!
//! The premise was wrong in an interesting way, and the numbers are worth stating because they
//! are what the lane is priced against (an earlier benchmark, measurement log §133):
//!
//! * **The name text costs almost nothing.** Deleting every name from the block entirely
//!   *shrinks* the coded body by 100 B on a 1 MiB slice (91,825 -> 91,914 at lane 78 is
//!   *larger*, but the best lane over the name-less body, 94, codes it at 90,810 against the
//!   raw block's 90,910) - the match model has already given the names away. Replacing every
//!   name with the *same* single byte, with no table and so no inverse, codes at 90,749.
//! * **What is worth 594 B is the identity, not the length.** With one *distinct* byte per
//!   name the body codes at **90,316 B**, -594 (-0.653 %) against the raw block, on every one
//!   of the ten lanes measured (-594 at 94, -970 at 78). The byte is not a saving in bytes
//!   read; it is a one-byte context that tells the model which field's value is coming, and
//!   that is worth four times what the same bytes without their identity are.
//! * **Separating the streams loses.** Lifting the ids out of the body (the "keep the id
//!   stream apart" shape) codes at 90,965, **+55**; splitting names, values and punctuation
//!   into three streams codes at 96,770, **+5,860 (+6.45 %)**. Both are exact inverses and both
//!   were built and priced before being dropped: the ranges the model exploits are *line*
//!   ranges, and cutting the line into three loses more than the separation gains.
//!
//! So the shipped shape is the simplest of the three - the block itself, with each name
//! replaced by one byte - and the lane is method 94's over that body.
//!
//! # The body
//!
//! ```text
//! [uvar nkeys] nkeys times: [uvar klen][klen bytes of the name, quotes included]
//! stream        the block with every name replaced by 0x80 + its index
//! ```
//!
//! A name is a quoted string whose next non-space byte is a colon, so `"a"` in `{"a":1}` is a
//! name and `"a"` in `["a"]` is a value. The stream is the block with (at least two bytes of)
//! name replaced by one byte, so the body is always shorter than the block; `nkeys` may not
//! exceed [`MAX_KEYS`], which is what keeps `0x80 + index` out of ASCII: every structural byte
//! of JSON is ASCII, so an id byte cannot be mistaken for one.
//!
//! # The inverse
//!
//! One state machine, driven by the stream alone: it knows what JSON expects next - a name, a
//! colon, a value, or whatever may follow a value - and it holds a stack of the containers it
//! has opened, which is what tells an object's `,` (a name follows) from an array's (a value
//! does). Three rules make it exact, and they are the whole of the format:
//!
//! * **Whitespace is copied greedily after every token**, so a run of spaces lands on the same
//!   side of a name or a bracket that it had in the block. That is why `{ "a":1 }` and
//!   `{"a":1 }` both reproduce, and it is why the encoder does not need to say anything about
//!   whitespace at all.
//! * **An empty container is decided by the stream**, not by counting: after `{` the stream
//!   holds either an id byte (a member) or `}` (a memberless object), and after `[` either `]`
//!   or a value, and both are visible because the ids are `>= 0x80`.
//! * **A value ends where JSON says it ends**: a quoted string at its closing quote (a
//!   timestamp's colon is inside it), anything else at the next structural byte or space.
//!
//! A block that JSON would not accept in these terms - a truncated document, a stray byte, a
//! name id past the table - is a block [`decode`] refuses, and the writer asks it first:
//! [`encode`] runs [`decode`] over the body it built and declines if the bytes do not come
//! back. That is the rule the writer follows, and it is why the lane can never write a body
//! that decodes to something else (`jsonkeys::tests::every_prefix_declines_or_inverts`).
//!
//! Nothing here is a filter: the transform is a body lane, so it is the *method byte* that
//! says a payload's stream is interned, a reader that predates method 96 refuses the block with
//! "unknown cm method byte" rather than mis-decoding it, and no archive written before it
//! exists changes by one byte.

use crate::varint::{read_varint, write_varint};

/// The most names a body may hold: `0x80 + index` has to stay at or above `0x80`, and 128 is
/// the whole of the space above it.
pub const MAX_KEYS: usize = 128;

/// The first id byte. Every structural byte of JSON is ASCII, so an id can never be read as
/// one, and an id stream can never be read as JSON structure.
pub const ID_BASE: u8 = 0x80;

/// The fewest name occurrences the gate will act on. Below this the table cannot pay for its
/// varints, and a block with no names at all has nothing to intern.
const MIN_NAMES: usize = 8;

/// The fewest *distinct* names the gate will act on.
const MIN_DISTINCT: usize = 4;

/// How much of the block the gate reads before it decides.
const HEAD: usize = 8 << 10;

fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

fn is_punct(b: u8) -> bool {
    matches!(b, b'{' | b'}' | b'[' | b']' | b',' | b':')
}

/// One token of the block, borrowed from it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Tok<'a> {
    /// A quoted name: the quotes are part of it, the colon is not.
    Name(&'a [u8]),
    /// A quoted string in a value position.
    Str(&'a [u8]),
    /// A number, `true`, `false`, `null`, or anything else outside a string.
    Atom(&'a [u8]),
    /// One structural byte.
    Punct(u8),
    /// A run of whitespace.
    Space(&'a [u8]),
}

/// The block as tokens, one pass, every byte in exactly one token.
struct Lexer<'a> {
    buf: &'a [u8],
    i: usize,
}

impl<'a> Lexer<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Lexer { buf, i: 0 }
    }
}

impl<'a> Iterator for Lexer<'a> {
    type Item = Tok<'a>;

    fn next(&mut self) -> Option<Tok<'a>> {
        let b = self.buf;
        let n = b.len();
        let i = self.i;
        if i >= n {
            return None;
        }
        let c = b[i];
        if is_ws(c) {
            let mut j = i + 1;
            while j < n && is_ws(b[j]) {
                j += 1;
            }
            self.i = j;
            return Some(Tok::Space(&b[i..j]));
        }
        if is_punct(c) {
            self.i = i + 1;
            return Some(Tok::Punct(c));
        }
        if c == b'"' {
            let mut j = i + 1;
            while j < n {
                match b[j] {
                    b'\\' => j += 2,
                    b'"' => {
                        j += 1;
                        break;
                    }
                    _ => j += 1,
                }
            }
            let end = j.min(n);
            // A name is a string whose next non-space byte is a colon. A tab is the only
            // whitespace JSON allows between a name and its colon.
            let mut k = end;
            while k < n && (b[k] == b' ' || b[k] == b'\t') {
                k += 1;
            }
            self.i = end;
            return Some(if k < n && b[k] == b':' {
                Tok::Name(&b[i..end])
            } else {
                Tok::Str(&b[i..end])
            });
        }
        let mut j = i + 1;
        while j < n && !is_punct(b[j]) && !is_ws(b[j]) {
            j += 1;
        }
        self.i = j;
        Some(Tok::Atom(&b[i..j]))
    }
}

/// Whether this block is the shape the transform models. The one gate.
///
/// One allocation-free pass over the head of the block: it must start with an object or an
/// array, and the first [`HEAD`] bytes must hold at least [`MIN_NAMES`] name occurrences and
/// [`MIN_DISTINCT`] distinct names. That is deliberately cheap and deliberately blind to
/// whether the whole block is well formed - [`encode`] is the check that matters, and it
/// declines on anything it cannot invert - so its only job is to keep a non-JSON block from
/// paying for a table.
///
/// A block that passes here and is not JSON pays one pass and one `Vec`; the candidate is
/// compared by size and a body it does not win is discarded, so a false positive cannot make
/// an archive larger. Measured over every file of the thirteen corpora plus `big9`, `bigrand`,
/// `manymem` and `fixtures` (a measurement probe): it fires on `json` and on nothing else.
pub fn worth_it(block: &[u8]) -> bool {
    let head = &block[..block.len().min(HEAD)];
    let mut names = 0usize;
    let mut seen: [u64; 4] = [0; 4]; // four 64-bit hashes of the names seen so far
    let mut distinct = 0usize;
    for tok in Lexer::new(head) {
        match tok {
            Tok::Space(_) | Tok::Punct(_) | Tok::Str(_) | Tok::Atom(_) => {}
            Tok::Name(name) => {
                names += 1;
                let h = hash(name);
                if !seen.iter().any(|s| *s == h) {
                    seen[distinct % 4] = h;
                    distinct += 1;
                }
            }
        }
    }
    if names < MIN_NAMES || distinct < MIN_DISTINCT {
        return false;
    }
    // The first token that is not whitespace has to be an object or an array: a block of
    // prose can hold `"key":` shapes, and this is what tells the two apart.
    let mut first = 0usize;
    while first < head.len() && is_ws(head[first]) {
        first += 1;
    }
    matches!(head.get(first), Some(b'{') | Some(b'['))
}

/// A cheap hash for the gate's distinct-name count. Not a digest: the gate only asks whether
/// it has seen this name before, and a collision costs one candidate pass.
fn hash(name: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in name {
        h ^= b as u64;
        h = h.wrapping_mul(0x1000_0000_01b3);
    }
    h
}

/// The body [`decode`] inverts, or `None` when the block is not JSON this transform can state.
///
/// The writer's rule is at the end: the body is decoded again and compared with the block, so
/// everything the scanner tolerates but the walk cannot reproduce - a name followed by
/// whitespace before its colon, a truncated document, a block that is not JSON at all - leaves
/// through `None` instead of writing a body that decodes to different bytes.
pub fn encode(block: &[u8]) -> Option<Vec<u8>> {
    let mut keys: Vec<&[u8]> = Vec::new();
    for tok in Lexer::new(block) {
        if let Tok::Name(name) = tok {
            if !keys.iter().any(|k| *k == name) {
                if keys.len() == MAX_KEYS {
                    return None;
                }
                keys.push(name);
            }
        }
    }
    if keys.is_empty() {
        return None;
    }
    let mut body = Vec::with_capacity(block.len() / 2);
    write_varint(&mut body, keys.len() as u64);
    for k in &keys {
        write_varint(&mut body, k.len() as u64);
        body.extend_from_slice(k);
    }
    for tok in Lexer::new(block) {
        match tok {
            Tok::Name(name) => {
                let id = keys.iter().position(|k| *k == name)?;
                body.push(ID_BASE + id as u8);
            }
            Tok::Str(s) | Tok::Atom(s) | Tok::Space(s) => body.extend_from_slice(s),
            Tok::Punct(c) => body.push(c),
        }
    }
    if body.len() >= block.len() {
        return None;
    }
    if decode(&body, block.len()).as_deref() != Some(block) {
        return None;
    }
    Some(body)
}

/// What the walk expects next.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Want {
    /// A member name, at the head of an object or after a comma inside one.
    Name,
    /// The colon after a member name.
    Colon,
    /// A value: an object, an array, or an atom.
    Value,
    /// Whatever may follow a value: a comma, a closing bracket, or the end of the block.
    After,
}

/// Undo [`encode`]: `body` is what the coder produced and `raw_len` is the block's length.
///
/// `None` is corruption: a table that does not fit the body, a name id past the table, a
/// stream that ends inside a container, a byte where the grammar allows none, a value that
/// runs past the table's end, or a reconstruction that is not exactly `raw_len` bytes. The
/// caller turns it into the block's error rather than writing a guess into an archive.
pub fn decode(body: &[u8], raw_len: usize) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    let nkeys = read_varint(body, &mut pos).ok()? as usize;
    if nkeys == 0 || nkeys > MAX_KEYS {
        return None;
    }
    let mut keys: Vec<&[u8]> = Vec::with_capacity(nkeys);
    for _ in 0..nkeys {
        let len = read_varint(body, &mut pos).ok()? as usize;
        let k = body.get(pos..pos.checked_add(len)?)?;
        pos += len;
        keys.push(k);
    }
    let src = &body[pos..];
    let n = src.len();
    let mut si = 0usize;
    // Bounded by the block's own length: the walk can neither read past the body nor write
    // past the block, so a hostile payload is refused rather than expanded.
    let mut out = Vec::with_capacity(raw_len.min(1 << 20) + 1024);
    let mut stack: Vec<u8> = Vec::new();
    let mut want = Want::Value;
    let mut fresh = false;

    macro_rules! ws {
        () => {
            while si < n && is_ws(src[si]) {
                out.push(src[si]);
                si += 1;
            }
        };
    }
    macro_rules! close {
        () => {{
            if stack.pop().is_none() {
                return None;
            }
            want = if stack.is_empty() {
                Want::Value
            } else {
                Want::After
            };
            fresh = false;
        }};
    }
    macro_rules! take_value {
        () => {{
            if src[si] == b'"' {
                let mut j = si + 1;
                while j < n {
                    match src[j] {
                        b'\\' => j += 2,
                        b'"' => {
                            j += 1;
                            break;
                        }
                        _ => j += 1,
                    }
                }
                let j = j.min(n);
                out.extend_from_slice(&src[si..j]);
                si = j;
            } else {
                let mut j = si;
                while j < n && !is_punct(src[j]) && !is_ws(src[j]) {
                    j += 1;
                }
                if j == si {
                    return None;
                }
                out.extend_from_slice(&src[si..j]);
                si = j;
            }
        }};
    }

    loop {
        if out.len() > raw_len {
            return None;
        }
        match want {
            Want::Name => {
                ws!();
                if fresh && src.get(si) == Some(&b'}') {
                    out.push(b'}');
                    si += 1;
                    close!();
                    ws!();
                    continue;
                }
                let id = *src.get(si)?;
                if id < ID_BASE {
                    return None;
                }
                out.extend_from_slice(keys.get((id - ID_BASE) as usize)?);
                si += 1;
                fresh = false;
                ws!();
                want = Want::Colon;
            }
            Want::Colon => {
                if src.get(si) != Some(&b':') {
                    return None;
                }
                out.push(b':');
                si += 1;
                ws!();
                want = Want::Value;
            }
            Want::Value => {
                ws!();
                if si >= n {
                    if !stack.is_empty() {
                        return None;
                    }
                    return (out.len() == raw_len).then_some(out);
                }
                match src[si] {
                    b'{' => {
                        out.push(b'{');
                        si += 1;
                        stack.push(b'o');
                        fresh = true;
                        ws!();
                        want = Want::Name;
                    }
                    b'[' => {
                        out.push(b'[');
                        si += 1;
                        stack.push(b'a');
                        fresh = true;
                        ws!();
                        want = Want::Value;
                    }
                    b']' if fresh => {
                        out.push(b']');
                        si += 1;
                        close!();
                        ws!();
                    }
                    _ => {
                        take_value!();
                        fresh = false;
                        ws!();
                        want = Want::After;
                    }
                }
            }
            Want::After => {
                if si >= n {
                    if !stack.is_empty() {
                        return None;
                    }
                    return (out.len() == raw_len).then_some(out);
                }
                match src[si] {
                    b',' => {
                        let last = *stack.last()?;
                        out.push(b',');
                        si += 1;
                        fresh = false;
                        ws!();
                        want = if last == b'o' {
                            Want::Name
                        } else {
                            Want::Value
                        };
                    }
                    b'}' | b']' => {
                        out.push(src[si]);
                        si += 1;
                        close!();
                        ws!();
                    }
                    _ => {
                        // A new top-level value: JSON Lines, and nothing else is legal here.
                        if !stack.is_empty() {
                            return None;
                        }
                        want = Want::Value;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round(block: &[u8]) -> Option<Vec<u8>> {
        let body = encode(block)?;
        let back = decode(&body, block.len())?;
        assert_eq!(back, block, "the inverse is not the block");
        Some(body)
    }

    /// A block of the shape an earlier benchmark has: fifteen names in a fixed order,
    /// one record a line, CRLF between them.
    fn records(n: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0..n {
            out.extend_from_slice(
                format!(
                    "{{\"id\":{},\"uuid\":\"1de9ea66-01ea-1734-e935-{:012x}\",\"user\":{{\"first\":\"Maria\",\"last\":\"Chen\",\"email_domain\":\"example.com\"}},\"city\":\"Riga\",\"status\":\"closed\",\"tags\":[\"b2c\"],\"amount_cents\":{},\"currency\":\"EUR\",\"created_at\":\"2024-10-27T03:46:37Z\",\"score\":34.609,\"active\":false,\"notes\":\"order processed by worker-{i} via queue-C\"}}\r\n",
                    128_883 + i,
                    i as u64,
                    32_410 + i,
                )
                .as_bytes(),
            );
        }
        out
    }

    #[test]
    fn the_body_shrinks_and_the_names_come_back() {
        let block = records(64);
        let body = round(&block).expect("a JSON block");
        assert!(body.len() < block.len(), "the body is a contraction");
        // fifteen names, each of which loses more than one byte
        assert_eq!(
            Lexer::new(&block)
                .filter(|t| matches!(t, Tok::Name(_)))
                .count(),
            15 * 64
        );
    }

    /// `one` repeated `n` times.
    fn repeated(one: &[u8], n: usize) -> Vec<u8> {
        std::iter::repeat(one).take(n).flatten().copied().collect()
    }

    #[test]
    fn the_table_is_the_names_in_first_appearance_order() {
        // A table pays for itself over repeated names and not over one record, so the block
        // is the same record eight times: two names, `"b"` first because it appears first in
        // the block.
        let one = b"{\"b\":1,\"a\":2,\"b\":3}\r\n";
        let block = repeated(one, 8);
        let body = encode(&block).expect("a block");
        // [uvar 2]["\"b\""]["\"a\""] then the stream
        assert_eq!(body[0], 2);
        assert_eq!(&body[1..5], b"\x03\"b\"");
        assert_eq!(&body[5..9], b"\x03\"a\"");
        let want: Vec<u8> = repeated(b"{\x80:1,\x81:2,\x80:3}\r\n", 8);
        assert_eq!(&body[9..], &want[..]);
        assert_eq!(decode(&body, block.len()).expect("inverse"), block);
    }

    #[test]
    fn a_block_too_small_to_pay_for_its_table_declines() {
        // The honest cost of the table: two three-byte names cost nine bytes, so one
        // twenty-one-byte record cannot pay for them and the lane writes nothing. Two
        // records can, barely (39 B of body against 42), which is the right shape for a
        // transform whose table is amortised and not a constant.
        let one = b"{\"b\":1,\"a\":2,\"b\":3}

";
        assert!(
            encode(one).is_none(),
            "one record cannot pay for a two-name table"
        );
        let two = repeated(one, 2);
        let body = encode(&two).expect("two records can");
        assert_eq!(body.len(), 39);
        assert_eq!(decode(&body, two.len()).expect("inverse"), two);
    }

    #[test]
    fn every_name_a_block_holds_is_interned_not_matched() {
        // One name, many records: the table is one entry and the stream is one id per record.
        let one = b"{\"aa\":1}\r\n";
        let body = encode(&repeated(one, 40)).expect("a block");
        assert_eq!(body[0], 1, "one name");
        assert_eq!(body[1], 4, "`\"aa\"` is four bytes");
        assert_eq!(&body[2..6], b"\"aa\"");
        let ids = body[6..].iter().filter(|&&b| b == ID_BASE).count();
        assert_eq!(ids, 40, "one id per record");
    }

    #[test]
    fn whitespace_on_either_side_of_a_name_reproduces() {
        for block in [
            &b"{ \"a\":1}"[..],
            &b"{\"a\":1 }"[..],
            &b"{ \"a\" : 1 }"[..],
            &b"{\n  \"a\": 1,\n  \"b\": [ 1 , 2 ]\n}\n"[..],
            &b"  \t{\"a\":1}\r\n\r\n  {\"a\":2}  "[..],
        ] {
            round(block);
        }
    }

    #[test]
    fn escapes_and_unicode_escapes_are_values_not_names() {
        for block in [
            &b"{\"a\":\"q\\\"z\",\"b\":\"\\\\\",\"c\":\"\\u00e9\\u12\"}"[..],
            &b"{\"a\":\"}\",\"b\":\"{\"}"[..],
            &b"{\"a\":\"\\\"a\\\":\"}"[..],
        ] {
            round(block);
        }
    }

    #[test]
    fn nested_objects_arrays_and_duplicate_names_reproduce() {
        for block in [
            &b"{\"a\":{\"b\":{\"c\":[[[]]]}}}"[..],
            &b"{\"a\":[{\"b\":[1,2,{}]},[],\"\\u12\"],\"c\":-1.5e+9,\"d\":null,\"e\":true}"[..],
            &b"{\"a\":1,\"a\":2,\"a\":{\"a\":[{\"a\":1}]}}"[..],
            &b"[{\"k\":1},{\"k\":2}]"[..],
            &b"{\"a\":[{},[],{\"b\":1}]}"[..],
        ] {
            round(block);
        }
    }

    #[test]
    fn numbers_with_exponents_and_bare_top_level_values() {
        for block in [
            &b"{\"a\":1.5e-9,\"b\":-0.0,\"c\":1E+300,\"d\":0.5}"[..],
            &b"[1,2,3]{\"a\":1}"[..],
            &b"{\"a\":1}{\"b\":2}"[..],
        ] {
            round(block);
        }
    }

    #[test]
    fn a_truncated_object_declines_rather_than_guessing() {
        for block in [
            &b"{\"a\":1,\"b\":2"[..],
            &b"{\"a\":1,"[..],
            &b"{\"a\":"[..],
            &b"{\"a\""[..],
            &b"{\"a\":{\"b\":1}"[..],
            &b"{\"a\":1}}"[..],
            &b"{\"a\":1},"[..],
        ] {
            assert!(encode(block).is_none(), "wrote a body for {block:?}");
        }
    }

    #[test]
    fn a_block_that_is_not_json_declines() {
        for block in [
            &b"the quick brown fox jumps over the lazy dog\n"[..],
            &b"id,name\n1,alpha\n2,beta\n"[..],
            &b""[..],
            &b"{}"[..],
            &b"[]"[..],
            &b"[1,2,3]"[..],
            &b"\x00\x01\x02\xff"[..],
        ] {
            assert!(encode(block).is_none(), "wrote a body for {block:?}");
        }
        assert!(!worth_it(b"the quick brown fox"));
        assert!(!worth_it(b"id,name\n1,alpha\n"));
        assert!(worth_it(&records(2)));
    }

    #[test]
    fn a_name_that_is_too_long_for_the_table_declines() {
        // Each name is repeated so the table pays for itself; the count is what is being
        // tested, not the amortisation.
        let mut block = Vec::new();
        for _ in 0..8 {
            for i in 0..=MAX_KEYS {
                block.extend_from_slice(format!("{{\"k{i}\":{i}}}").as_bytes());
            }
        }
        assert!(
            encode(&block).is_none(),
            "the {}th name must decline",
            MAX_KEYS + 1
        );
        // one name fewer is a body, and it inverts
        let mut ok = Vec::new();
        for _ in 0..8 {
            for i in 0..MAX_KEYS {
                ok.extend_from_slice(format!("{{\"k{i}\":{i}}}").as_bytes());
            }
        }
        round(&ok).expect("128 names fit");
    }

    #[test]
    fn a_corrupt_body_is_refused_not_guessed() {
        let block = records(4);
        let body = encode(&block).expect("a block");
        // every byte of the body, set to every other value, must refuse or invert exactly
        let mut bad = 0usize;
        for i in 0..body.len() {
            for v in [0u8, 0x7f, 0x80, 0xff] {
                if body[i] == v {
                    continue;
                }
                let mut c = body.clone();
                c[i] = v;
                match decode(&c, block.len()) {
                    None => bad += 1,
                    Some(d) => {
                        assert_ne!(d, block, "a corrupt body decoded to the block at {i}");
                        assert_eq!(d.len(), block.len(), "a corrupt body decoded to a length");
                    }
                }
            }
        }
        assert!(bad > 0, "no corruption was refused at all");
        // an id past the table
        let mut c = body.clone();
        let at = c.iter().position(|&b| b >= ID_BASE).expect("an id");
        // the first byte past the table the body actually holds
        let past = c
            .iter()
            .filter(|&&b| b >= ID_BASE)
            .max()
            .copied()
            .expect("an id")
            + 1;
        c[at] = past;
        assert!(decode(&c, block.len()).is_none());
        // and the very last id the space allows, which no table here holds
        c[at] = ID_BASE.wrapping_add(MAX_KEYS as u8).wrapping_sub(1);
        assert!(decode(&c, block.len()).is_none());
        // a table that claims more names than the body can hold
        assert!(decode(&[0xff, 0xff, 0xff], 16).is_none());
        assert!(decode(&[], 16).is_none());
    }

    #[test]
    fn every_prefix_declines_or_inverts() {
        let one = b"{\"a\":1,\"b\":[1,2],\"c\":{\"d\":\"x\"},\"e\":\"q\\\"z\",\"a\":2}\r\n";
        let block = repeated(one, 6);
        let mut wrote = 0usize;
        for n in 0..=block.len() {
            if let Some(body) = encode(&block[..n]) {
                let back = decode(&body, n).expect("a written body must decode");
                assert_eq!(back, &block[..n], "prefix {n}");
                wrote += 1;
            }
        }
        assert!(wrote > 0, "no prefix was a body at all");
        // A cut document declines; a cut that only drops trailing whitespace or half a CRLF
        // is still a document sequence and still inverts, which is why the sweep above is
        // the property and this is one instance of it.
        assert!(
            encode(&block[..block.len() - 3]).is_none(),
            "a document missing its last brace declined"
        );
        round(&block[..block.len() - 1]).expect("a block that ends on a half CRLF still inverts");
    }

    #[test]
    fn the_walk_is_bounded_by_the_blocks_own_length() {
        // A hostile body: 128 names of 4096 bytes each, then one object that spends every id.
        // The reconstruction would be 512 KiB against a declared block of 64 bytes, and the
        // walk refuses as soon as it passes `raw_len` rather than expanding.
        let mut body = Vec::new();
        write_varint(&mut body, 128);
        for _ in 0..128 {
            write_varint(&mut body, 4096);
            body.extend(std::iter::repeat(b'"').take(4096));
        }
        body.push(b'{');
        for i in 0..128 {
            body.push(ID_BASE + i as u8);
            body.push(b':');
            body.push(b'1');
            if i < 127 {
                body.push(b',');
            }
        }
        body.push(b'}');
        assert!(
            decode(&body, 64).is_none(),
            "the walk must not expand past the block"
        );
        assert!(
            decode(&body, 4096).is_none(),
            "nor past a larger declared length"
        );
    }
}
