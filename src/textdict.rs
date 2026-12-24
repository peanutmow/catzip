// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! The text dictionary transform: a reversible pre-pass that replaces frequent words with
//! short codes and can fold the case, the digits and the space runs, so the coder in front
//! of it sees a smaller alphabet over a more repetitive stream.
//!
//! This is the classic XWRT/DRT shape - frequent words become codes, the dictionary is
//! carried inside the block so the stream is self-inverting - with the difference that
//! `cat` already had a naive version of it for the LZ lanes ([`crate::filters::words_encode`],
//! at most 255 words and a 4 KiB table). What this module adds is a dictionary large enough
//! to cover the word mass of a text block (`dict_max` is a knob, not a constant), codes that
//! pay for themselves by a measured test rather than by rank alone, and three folding
//! passes that can be priced on their own.
//!
//! # Format
//!
//! ```text
//! [flags u8]
//! if SPACE: [esc u8]
//! if DIGIT: [esc u8][varint numbers_len]
//! if CASE:  [varint nbits]
//! if DICT:  [esc u8][varint n1][n1 x (code u8, varint len, len bytes)]
//!                     [varint n2][n2 x (varint len, len bytes)]
//!                     [varint n3][n3 x (varint len, len bytes)]
//! body
//! tails (in this order): if DIGIT the digit stream, if CASE the case bitmap
//! ```
//!
//! The passes are applied to the *payload* in the order SPACE, DIGIT, CASE, DICT - the folds
//! first, so the dictionary counts the folded words and `The` and `the` share an entry - and
//! inverted in the opposite order. Every pass picks its own escape byte, the rarest one no
//! earlier pass has taken, so a pass never has to interpret a marker another pass wrote. A
//! byte a pass cannot leave literal (its own escape, or a value it spent on a one-byte code)
//! is written `esc 0` / `esc 0x7f b` instead, which is the only expansion in the transform.
//!
//! # Why the codes are chosen the way they are
//!
//! A one-byte code has to be *some* byte value, and that value occurs literally in the block
//! too. Coding a word therefore costs the literal occurrences of its code byte, and a code
//! is accepted only when `count(word) * (len - 1) > literal occurrences of that byte` - so a
//! block that cannot pay for a code does not get one. That is what keeps the transform from
//! losing to plain bytes on data it was not built for, and it is why the encoder may hand
//! this to any block: the vote downstream still decides, and the block it declines costs one
//! transform pass.
//!
//! # Reversibility
//!
//! [`decode`] restores the input exactly or returns `None`; every length is checked, no index
//! is taken without a bound, and a table entry that runs past the end of the stream is refused
//! rather than read. The block filter calls it and compares the result with the block, so a
//! transform that could not reproduce its input never reaches an archive (`the format definition` §5.2,
//! "never partially applied").

use crate::varint::{read_varint, write_varint};
use std::collections::HashMap;

/// The dictionary pass: frequent words become codes.
pub const FLAG_DICT: u8 = 1 << 0;
/// The case pass: a capitalised word is stored lower-cased plus one bit.
pub const FLAG_CASE: u8 = 1 << 1;
/// The digit pass: digit runs are moved into a stream of their own.
pub const FLAG_DIGIT: u8 = 1 << 2;
/// The space pass: runs of spaces or tabs become two bytes.
pub const FLAG_SPACE: u8 = 1 << 3;
/// Every bit this transform defines. A flags byte with a bit outside this is damage.
pub const FLAG_KNOWN: u8 = FLAG_DICT | FLAG_CASE | FLAG_DIGIT | FLAG_SPACE;

/// Longest token worth a dictionary slot: longer runs are usually one-off identifiers.
pub const WORD_MAX: usize = 48;
/// Shortest token worth a dictionary slot. A two-byte word costs as much to code as it saves
/// and takes a slot, which is the measurement `filters::WORD_MIN` already records.
pub const WORD_MIN: usize = 2;

/// The two-byte code space after the escape byte: `esc 1..=0x7e`.
const CODE2_MAX: usize = 0x7e;
/// The three-byte code space: `esc 0x80..=0xff hi lo`.
const CODE3_MAX: usize = 1 << 15;
/// `esc 0x7f b` is the literal byte `b`, which is how a byte value that was spent on a
/// one-byte code (or the escape itself) can still be written.
const LITERAL_MARK: u8 = 0x7f;

/// How many words the dictionary may hold, and which folds run with it.
///
/// `dict_max` is the knob: a dictionary costs its own bytes inside the block (every entry is
/// `varint len` + the word, plus a byte for a one-byte code), so a bigger one buys coverage
/// and pays for it up front. `dict_max: 0` turns the pass off, which is how the folds are
/// priced without a dictionary on top of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub dict_max: usize,
    pub case: bool,
    pub digit: bool,
    pub space: bool,
}

impl Config {
    /// The dictionary alone, at a given size.
    pub const fn dict(dict_max: usize) -> Config {
        Config {
            dict_max,
            case: false,
            digit: false,
            space: false,
        }
    }

    pub const fn flags(&self) -> u8 {
        let mut f = 0u8;
        if self.dict_max > 0 {
            f |= FLAG_DICT;
        }
        if self.case {
            f |= FLAG_CASE;
        }
        if self.digit {
            f |= FLAG_DIGIT;
        }
        if self.space {
            f |= FLAG_SPACE;
        }
        f
    }
}

/// The configuration filter 11 ships: what the slice pool and the container measurement
/// picked, and the only one the encoder ever applies.
///
/// The numbers behind each field are in the earlier notes (section 2.131) and in the round's own
/// table; the short version is that the three folds and the dictionary were priced one at a
/// time on the same pool and only the ones that came out negative are on.
pub const SHIPPED: Config = Config {
    dict_max: 128,
    case: false,
    digit: true,
    space: true,
};

/// A byte value that is rare in `data` and not in `taken`.
///
/// Rarity is what makes an escape cheap: `esc` costs one byte per literal occurrence, so the
/// least frequent value in the block is the cheapest one to spend.
fn rarest(data: &[u8], taken: &[u8]) -> u8 {
    let mut count = [0u32; 256];
    for &b in data {
        count[b as usize] += 1;
    }
    let mut best = (u32::MAX, 0u8);
    for v in 0..=255u16 {
        let v = v as u8;
        if taken.contains(&v) {
            continue;
        }
        let c = count[v as usize];
        if c < best.0 {
            best = (c, v);
        }
    }
    best.1
}

#[inline]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Bytes of the maximal `is_word_byte` run that starts at `pos`.
fn run_len(data: &[u8], pos: usize) -> usize {
    let mut e = pos;
    while e < data.len() && is_word_byte(data[e]) {
        e += 1;
    }
    e - pos
}

// ---------------------------------------------------------------------------
// SPACE
// ---------------------------------------------------------------------------

const SPACE_MIN: usize = 3;
const SPACE_MAX: usize = 41;

fn space_encode(data: &[u8], esc: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0usize;
    while i < data.len() {
        let b = data[i];
        if (b == b' ' || b == b'\t') && i + SPACE_MIN <= data.len() {
            let mut e = i;
            while e < data.len() && data[e] == b {
                e += 1;
            }
            let n = e - i;
            if (SPACE_MIN..=SPACE_MAX).contains(&n) {
                let kind = u8::from(b == b'\t');
                out.push(esc);
                out.push(((n - SPACE_MIN) as u8) * 2 + kind);
                i = e;
                continue;
            }
        }
        if b == esc {
            out.push(esc);
            out.push(0xff);
        } else {
            out.push(b);
        }
        i += 1;
    }
    out
}

fn space_decode(data: &[u8], esc: u8) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0usize;
    while i < data.len() {
        let b = data[i];
        i += 1;
        if b != esc {
            out.push(b);
            continue;
        }
        let x = *data.get(i)?;
        i += 1;
        if x == 0xff {
            out.push(esc);
            continue;
        }
        let n = SPACE_MIN + (x / 2) as usize;
        if n > SPACE_MAX {
            return None;
        }
        let byte = if x % 2 == 0 { b' ' } else { b'\t' };
        for _ in 0..n {
            out.push(byte);
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// DIGIT
// ---------------------------------------------------------------------------

const DIGIT_MIN: usize = 2;
const DIGIT_MAX_RUN: usize = 255;

/// Move digit runs of `DIGIT_MIN` bytes or more into a stream of their own.
///
/// A run costs two bytes where it stood (`esc`, length) and its digits move to the tail in
/// order, so the text half keeps its word contexts free of numbers and the tail is a
/// homogeneous digit stream. Reversible because the markers give the lengths back in the same
/// order the digits were taken.
fn digit_encode(data: &[u8], esc: u8) -> (Vec<u8>, Vec<u8>) {
    let mut out = Vec::with_capacity(data.len());
    let mut nums = Vec::new();
    let mut i = 0usize;
    while i < data.len() {
        let b = data[i];
        if b.is_ascii_digit() {
            let mut e = i;
            while e < data.len() && data[e].is_ascii_digit() {
                e += 1;
            }
            let n = e - i;
            if (DIGIT_MIN..=DIGIT_MAX_RUN).contains(&n) {
                out.push(esc);
                out.push(n as u8);
                nums.extend_from_slice(&data[i..e]);
                i = e;
                continue;
            }
            // A run too long for one marker is left literal, byte by byte.
            for &d in &data[i..e] {
                if d == esc {
                    out.push(esc);
                    out.push(0);
                } else {
                    out.push(d);
                }
            }
            i = e;
            continue;
        }
        if b == esc {
            out.push(esc);
            out.push(0);
        } else {
            out.push(b);
        }
        i += 1;
    }
    (out, nums)
}

fn digit_decode(data: &[u8], esc: u8, nums: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() + nums.len());
    let mut i = 0usize;
    let mut np = 0usize;
    while i < data.len() {
        let b = data[i];
        i += 1;
        if b != esc {
            out.push(b);
            continue;
        }
        let x = *data.get(i)?;
        i += 1;
        if x == 0 {
            out.push(esc);
            continue;
        }
        let n = x as usize;
        if n < DIGIT_MIN {
            return None;
        }
        let take = nums.get(np..np.checked_add(n)?)?;
        if !take.iter().all(|c| c.is_ascii_digit()) {
            return None;
        }
        out.extend_from_slice(take);
        np += n;
    }
    if np != nums.len() {
        return None;
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// CASE
// ---------------------------------------------------------------------------

/// Fold the case of every word whose capital is its first letter, into one bit per word.
///
/// `The` becomes `the` with bit 1 set and `the` becomes `the` with bit 0, so the coder sees
/// one token instead of two. A word with a capital anywhere else (`DNA`, `McCoy`) is left
/// verbatim and its bit stays 0 - the decoder then has nothing to undo, and the encoded word
/// is distinguishable from a folded one by that very capital, so no marker is needed.
fn case_encode(data: &[u8]) -> (Vec<u8>, Vec<u8>, usize) {
    let mut out = Vec::with_capacity(data.len());
    let mut bits: Vec<u8> = Vec::new();
    let mut nbits = 0usize;
    let mut i = 0usize;
    while i < data.len() {
        if !is_word_byte(data[i]) {
            out.push(data[i]);
            i += 1;
            continue;
        }
        let n = run_len(data, i);
        let run = &data[i..i + n];
        let fold = run[0].is_ascii_uppercase() && !run[1..].iter().any(|c| c.is_ascii_uppercase());
        if nbits % 8 == 0 {
            bits.push(0);
        }
        if fold {
            bits[nbits / 8] |= 1 << (nbits % 8);
            out.push(run[0].to_ascii_lowercase());
            out.extend_from_slice(&run[1..]);
        } else {
            out.extend_from_slice(run);
        }
        nbits += 1;
        i += n;
    }
    (out, bits, nbits)
}

fn case_decode(data: &[u8], bits: &[u8], nbits: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0usize;
    let mut k = 0usize;
    while i < data.len() {
        if !is_word_byte(data[i]) {
            out.push(data[i]);
            i += 1;
            continue;
        }
        let n = run_len(data, i);
        let bit = (*bits.get(k / 8)? >> (k % 8)) & 1;
        k += 1;
        if bit == 1 {
            let first = data[i];
            // Only a folded word can carry the bit, and a folded word was lower-case by
            // construction; anything else is a corrupt bitmap.
            if !first.is_ascii_lowercase() {
                return None;
            }
            out.push(first.to_ascii_uppercase());
            out.extend_from_slice(&data[i + 1..i + n]);
        } else {
            out.extend_from_slice(&data[i..i + n]);
        }
        i += n;
    }
    if k != nbits {
        return None;
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// DICT
// ---------------------------------------------------------------------------

/// How one word is spelled in the body.
#[derive(Clone, Copy, Debug)]
enum Code {
    /// A byte value that stands for the word on its own.
    One(u8),
    /// `esc, 1 + j`.
    Two(usize),
    /// `esc, 0x80 | (k >> 8), k & 0xff`.
    Three(usize),
}

struct Entry {
    word: Vec<u8>,
    code: Code,
}

/// Choose the words that get a code, and the codes, by measured saving.
///
/// Two orders are paired: words by `count * (len - 1)` (what a one-byte code would save) and
/// byte values by how often they occur (what a one-byte code costs). A pair is accepted while
/// it is worth more than the literals it displaces, and the head of either list is the best
/// remaining candidate, so the first pair that does not pay ends the class.
///
/// The remaining words fall through to two- and three-byte codes, which cost no byte value at
/// all - they live after the escape marker - so their test is exactly `count * (len - k) > 0`.
fn choose(data: &[u8], cfg: &Config) -> (Vec<Entry>, u8) {
    let mut counts: HashMap<&[u8], u32> = HashMap::new();
    let mut i = 0usize;
    while i < data.len() {
        if !is_word_byte(data[i]) {
            i += 1;
            continue;
        }
        let n = run_len(data, i);
        if (WORD_MIN..=WORD_MAX).contains(&n) {
            *counts.entry(&data[i..i + n]).or_insert(0) += 1;
        }
        i += n;
    }
    let mut ranked: Vec<(&[u8], u32)> = counts.into_iter().collect();
    // Deterministic order: saving first, then the word's own bytes, so two encoders of the
    // same block agree down to the last entry.
    ranked.sort_unstable_by(|a, b| {
        (b.1 as u64 * (b.0.len() as u64).saturating_sub(1))
            .cmp(&(a.1 as u64 * (a.0.len() as u64).saturating_sub(1)))
            .then_with(|| a.0.cmp(b.0))
    });

    let mut byte_count = [0u32; 256];
    for &b in data {
        byte_count[b as usize] += 1;
    }
    let esc = rarest(data, &[]);
    let mut order: Vec<u16> = (0..=255u16).collect();
    order.sort_unstable_by_key(|&v| (byte_count[v as usize], v));

    let mut entries: Vec<Entry> = Vec::new();
    let mut wi = 0usize;
    let mut bi = 0usize;
    // One-byte codes: only while the word's saving beats the literals the byte displaces.
    while wi < ranked.len() && bi < order.len() && entries.len() < cfg.dict_max {
        let (word, count) = ranked[wi];
        if word.len() <= 1 {
            wi += 1;
            continue;
        }
        let v = order[bi] as u8;
        if v == esc {
            bi += 1;
            continue;
        }
        // What the code saves *less* what it costs: the literals the byte value had to be
        // escaped from, and the entry itself (`varint len` + the word).
        let gain = count as u64 * (word.len() as u64 - 1);
        let cost = byte_count[v as usize] as u64 + word.len() as u64 + 1;
        if gain <= cost {
            break;
        }
        entries.push(Entry {
            word: word.to_vec(),
            code: Code::One(v),
        });
        wi += 1;
        bi += 1;
    }
    // Two-byte codes: `count * (len - 2)` has to be positive.
    let mut j = 0usize;
    while wi < ranked.len() && entries.len() < cfg.dict_max && j < CODE2_MAX {
        let (word, count) = ranked[wi];
        wi += 1;
        // The entry still costs `len + 1` bytes in the header, and a word that does not
        // repay that is a dictionary entry that makes the block bigger, not smaller.
        if word.len() <= 2 || (count as u64) * (word.len() as u64 - 2) <= word.len() as u64 + 1 {
            continue;
        }
        entries.push(Entry {
            word: word.to_vec(),
            code: Code::Two(j),
        });
        j += 1;
    }
    // Three-byte codes: the same test one byte wider, which pays from four bytes up.
    let mut k = 0usize;
    while wi < ranked.len() && entries.len() < cfg.dict_max && k < CODE3_MAX {
        let (word, count) = ranked[wi];
        wi += 1;
        if word.len() <= 3 || (count as u64) * (word.len() as u64 - 3) <= word.len() as u64 + 1 {
            continue;
        }
        entries.push(Entry {
            word: word.to_vec(),
            code: Code::Three(k),
        });
        k += 1;
    }
    (entries, esc)
}

/// The dictionary header: the escape byte, then the three code classes in order.
///
/// A one-byte entry carries its code value, because that value is a property of the block
/// (its rarest byte) and a decoder has no way to re-derive it. Two- and three-byte entries
/// carry nothing but the word: their code is their position in their class.
fn dict_header(entries: &[Entry], esc: u8) -> Vec<u8> {
    let mut h = vec![esc];
    let one: Vec<&Entry> = entries
        .iter()
        .filter(|e| matches!(e.code, Code::One(_)))
        .collect();
    let two: Vec<&Entry> = entries
        .iter()
        .filter(|e| matches!(e.code, Code::Two(_)))
        .collect();
    let three: Vec<&Entry> = entries
        .iter()
        .filter(|e| matches!(e.code, Code::Three(_)))
        .collect();
    write_varint(&mut h, one.len() as u64);
    for e in one {
        let Code::One(b) = e.code else { continue };
        h.push(b);
        write_varint(&mut h, e.word.len() as u64);
        h.extend_from_slice(&e.word);
    }
    write_varint(&mut h, two.len() as u64);
    for e in two {
        write_varint(&mut h, e.word.len() as u64);
        h.extend_from_slice(&e.word);
    }
    write_varint(&mut h, three.len() as u64);
    for e in three {
        write_varint(&mut h, e.word.len() as u64);
        h.extend_from_slice(&e.word);
    }
    h
}

fn dict_encode(data: &[u8], cfg: &Config) -> (Vec<u8>, Vec<u8>) {
    let (entries, esc) = choose(data, cfg);
    let header = dict_header(&entries, esc);
    let mut one = [0u8; 256];
    let mut map: HashMap<&[u8], usize> = HashMap::with_capacity(entries.len());
    // One-byte codes are numbered by their position in the one-byte class, which is what
    // the walk below and `dict_decode` both assume. The entries are pushed in class order
    // by `choose`, but the counter is kept separate so that stays true if it ever is not.
    let mut one_i = 0u8;
    for (idx, e) in entries.iter().enumerate() {
        if let Code::One(b) = e.code {
            one_i += 1;
            one[b as usize] = one_i;
        }
        map.insert(&e.word, idx);
    }
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0usize;
    while i < data.len() {
        if is_word_byte(data[i]) {
            let n = run_len(data, i);
            if let Some(&idx) = map.get(&data[i..i + n]) {
                match entries[idx].code {
                    Code::One(b) => out.push(b),
                    Code::Two(j) => {
                        out.push(esc);
                        out.push(1 + j as u8);
                    }
                    Code::Three(k) => {
                        out.push(esc);
                        out.push(0x80 | ((k >> 8) as u8 & 0x7f));
                        out.push((k & 0xff) as u8);
                    }
                }
                i += n;
                continue;
            }
            for &b in &data[i..i + n] {
                if b == esc || one[b as usize] != 0 {
                    out.push(esc);
                    out.push(LITERAL_MARK);
                }
                out.push(b);
            }
            i += n;
            continue;
        }
        let b = data[i];
        if b == esc || one[b as usize] != 0 {
            out.push(esc);
            out.push(LITERAL_MARK);
        }
        out.push(b);
        i += 1;
    }
    (out, header)
}

/// What the decoder needs to turn the body back: the one-byte code table, and the two
/// positional classes.
struct Dict {
    one: [u16; 256],
    words: Vec<Vec<u8>>,
    /// Word index of each two-byte code, in code order.
    two: Vec<usize>,
    /// First word index of the three-byte class: `words.len()` once the first two classes
    /// are in, kept explicit rather than derived from the length of the other two.
    three_base: usize,
}

fn dict_decode(data: &[u8], d: &Dict, esc: u8) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() * 2);
    let mut i = 0usize;
    while i < data.len() {
        let b = data[i];
        i += 1;
        let idx = d.one[b as usize];
        if idx != 0 {
            out.extend_from_slice(d.words.get(idx as usize - 1)?);
            continue;
        }
        if b != esc {
            out.push(b);
            continue;
        }
        let x = *data.get(i)?;
        i += 1;
        match x {
            0 => out.push(esc),
            LITERAL_MARK => {
                out.push(*data.get(i)?);
                i += 1;
            }
            1..=0x7e => {
                let j = (x - 1) as usize;
                let idx = *d.two.get(j)?;
                out.extend_from_slice(d.words.get(idx)?);
            }
            _ => {
                let lo = *data.get(i)?;
                i += 1;
                let k = (((x & 0x7f) as usize) << 8) | lo as usize;
                out.extend_from_slice(d.words.get(d.three_base.checked_add(k)?)?);
            }
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// The pipeline
// ---------------------------------------------------------------------------

/// Apply [`Config`] to one block. The output is self-describing: [`decode`] needs nothing but
/// the bytes.
///
/// A [`Config`] with no pass enabled is not encodable - there would be nothing to undo, and a
/// flags byte of 0 is reserved as damage so a decoder has no identity mode to be tricked by.
/// The block filter never asks for it; the early return is here so the API cannot silently
/// produce a stream [`decode`] refuses.
pub fn encode(data: &[u8], cfg: &Config) -> Vec<u8> {
    let flags = cfg.flags();
    let mut header = vec![flags];
    if flags == 0 {
        return header;
    }
    let mut taken: Vec<u8> = Vec::new();
    let mut body = data.to_vec();
    if cfg.space {
        let esc = rarest(&body, &taken);
        taken.push(esc);
        header.push(esc);
        body = space_encode(&body, esc);
    }
    if cfg.digit {
        let esc = rarest(&body, &taken);
        taken.push(esc);
        let (b, nums) = digit_encode(&body, esc);
        header.push(esc);
        write_varint(&mut header, nums.len() as u64);
        body = b;
        body.extend_from_slice(&nums);
    }
    if cfg.case {
        let (b, bits, nbits) = case_encode(&body);
        write_varint(&mut header, nbits as u64);
        body = b;
        body.extend_from_slice(&bits);
    }
    if cfg.dict_max > 0 {
        let (b, h) = dict_encode(&body, cfg);
        header.extend_from_slice(&h);
        body = b;
    }
    let mut out = header;
    out.extend_from_slice(&body);
    out
}

/// Invert [`encode`]. `None` for any malformed stream - a flag this build does not define, a
/// table entry past the end, a length that does not add up. Never panics.
pub fn decode(data: &[u8]) -> Option<Vec<u8>> {
    let flags = *data.first()?;
    if flags & !FLAG_KNOWN != 0 {
        return None;
    }
    if flags == 0 {
        // Not an identity: a flags byte of 0 names no pass, so there is nothing this reader
        // could be looking at except damage.
        return None;
    }
    let mut pos = 1usize;
    let esc_space = if flags & FLAG_SPACE != 0 {
        let e = *data.get(pos)?;
        pos += 1;
        Some(e)
    } else {
        None
    };
    let (esc_digit, numbers_len) = if flags & FLAG_DIGIT != 0 {
        let e = *data.get(pos)?;
        pos += 1;
        let n = read_varint(data, &mut pos).ok()? as usize;
        (Some(e), n)
    } else {
        (None, 0)
    };
    let nbits = if flags & FLAG_CASE != 0 {
        read_varint(data, &mut pos).ok()? as usize
    } else {
        0
    };
    let mut dict: Option<(u8, Dict)> = None;
    if flags & FLAG_DICT != 0 {
        let esc = *data.get(pos)?;
        pos += 1;
        let mut words: Vec<Vec<u8>> = Vec::new();
        let mut one = [0u16; 256];
        let n1 = read_varint(data, &mut pos).ok()? as usize;
        for _ in 0..n1 {
            let code = *data.get(pos)?;
            pos += 1;
            let len = read_varint(data, &mut pos).ok()? as usize;
            let end = pos.checked_add(len)?;
            if end > data.len() || code == esc {
                return None;
            }
            if one[code as usize] != 0 {
                return None;
            }
            one[code as usize] = (words.len() + 1) as u16;
            words.push(data[pos..end].to_vec());
            pos = end;
        }
        let n2 = read_varint(data, &mut pos).ok()? as usize;
        if n2 > CODE2_MAX {
            return None;
        }
        let mut two = Vec::with_capacity(n2);
        for _ in 0..n2 {
            let len = read_varint(data, &mut pos).ok()? as usize;
            let end = pos.checked_add(len)?;
            if end > data.len() {
                return None;
            }
            two.push(words.len());
            words.push(data[pos..end].to_vec());
            pos = end;
        }
        let three_base = words.len();
        let n3 = read_varint(data, &mut pos).ok()? as usize;
        if n3 > CODE3_MAX {
            return None;
        }
        for _ in 0..n3 {
            let len = read_varint(data, &mut pos).ok()? as usize;
            let end = pos.checked_add(len)?;
            if end > data.len() {
                return None;
            }
            words.push(data[pos..end].to_vec());
            pos = end;
        }
        dict = Some((
            esc,
            Dict {
                one,
                words,
                two,
                three_base,
            },
        ));
    }
    let bitmap_len = if flags & FLAG_CASE != 0 {
        nbits.div_ceil(8)
    } else {
        0
    };
    // The tails were appended by the folds, so the dictionary pass saw them too and the
    // inverse has to run over them before they are cut back off - in the reverse of the
    // order they were written: the digit stream first, then the case bitmap.
    let mut body = data.get(pos..)?.to_vec();
    if let Some((esc, d)) = dict {
        body = dict_decode(&body, &d, esc)?;
    }
    if flags & FLAG_CASE != 0 {
        if body.len() < bitmap_len {
            return None;
        }
        let split = body.len() - bitmap_len;
        let bits = body[split..].to_vec();
        body.truncate(split);
        body = case_decode(&body, &bits, nbits)?;
    }
    if flags & FLAG_DIGIT != 0 {
        if body.len() < numbers_len {
            return None;
        }
        let split = body.len() - numbers_len;
        let nums = body[split..].to_vec();
        body.truncate(split);
        body = digit_decode(&body, esc_digit?, &nums)?;
    }
    if flags & FLAG_SPACE != 0 {
        body = space_decode(&body, esc_space?)?;
    }
    Some(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text() -> Vec<u8> {
        let mut v = Vec::new();
        for i in 0..400 {
            v.extend_from_slice(
                format!(
                    "The quick brown fox jumps over the lazy dog. \
                     Section {i} says: the same words again and again, with 12345 numbers and \
                     \t\tindented lines.\n\
                     A man, a plan, a canal: Panama. THE END of entry {i}.\n"
                )
                .as_bytes(),
            );
        }
        v
    }

    fn round_trip(data: &[u8], cfg: &Config) {
        let enc = encode(data, cfg);
        let dec = decode(&enc).expect("decode");
        assert_eq!(
            dec,
            data,
            "round trip failed for {cfg:?} on {} bytes",
            data.len()
        );
    }

    #[test]
    fn every_pass_round_trips_alone_and_together() {
        let d = text();
        for bits in 1u8..16 {
            let cfg = Config {
                dict_max: if bits & FLAG_DICT != 0 { 512 } else { 0 },
                case: bits & FLAG_CASE != 0,
                digit: bits & FLAG_DIGIT != 0,
                space: bits & FLAG_SPACE != 0,
            };
            round_trip(&d, &cfg);
        }
    }

    #[test]
    fn adversarial_bytes_round_trip() {
        let mut d: Vec<u8> = (0..=255u16).map(|b| b as u8).collect();
        d.extend_from_slice(&[0, 0, 0, 255, 255, 0x7f]);
        d.extend_from_slice(b"The The The The the 0000000 123456789012345 \t\t\t   ");
        for dict in [0usize, 1, 8, 4096] {
            round_trip(
                &d,
                &Config {
                    dict_max: dict,
                    case: true,
                    digit: true,
                    space: true,
                },
            );
        }
    }

    #[test]
    fn a_block_with_no_words_still_round_trips() {
        for d in [
            vec![0u8; 5000],
            vec![0xffu8; 5000],
            (0..5000u32).map(|i| i as u8).collect(),
        ] {
            for dict in [1usize, 64] {
                round_trip(&d, &Config::dict(dict));
            }
        }
    }

    /// A flags byte of 0 names no pass, so it is damage rather than an identity transform.
    #[test]
    fn an_empty_encoding_is_refused() {
        let cfg = Config {
            dict_max: 0,
            case: false,
            digit: false,
            space: false,
        };
        assert_eq!(encode(b"anything", &cfg), vec![0u8]);
        assert!(decode(&[0u8]).is_none());
    }

    #[test]
    fn an_unknown_flag_bit_is_refused() {
        assert!(decode(&[0x80]).is_none());
        assert!(decode(&[]).is_none());
        // A known flag with a truncated body must not panic or produce bytes.
        assert!(decode(&[FLAG_DICT, 0x00]).is_none());
    }

    #[test]
    fn a_dictionary_entry_past_the_end_is_refused() {
        // flags DICT, esc 0, n1 1, code 1, len 5, then two bytes: the entry runs past the end.
        let bad = [FLAG_DICT, 0x00, 1, 1, 5, b'a', b'b'];
        assert!(decode(&bad).is_none());
    }

    #[test]
    fn the_dictionary_pays_for_itself_on_repeated_words() {
        let mut d = Vec::new();
        for _ in 0..2000 {
            d.extend_from_slice(b"internationalization ");
        }
        let enc = encode(&d, &Config::dict(64));
        assert!(enc.len() * 4 < d.len(), "{} vs {}", enc.len(), d.len());
        assert_eq!(decode(&enc).unwrap(), d);
    }

    #[test]
    fn the_codes_are_assigned_by_saving_not_by_rank_alone() {
        // `zzzz` occurs as often as `the` but a one-byte code for it saves more.
        let mut d = Vec::new();
        for _ in 0..100 {
            d.extend_from_slice(b"zzzz the ");
        }
        let (entries, _) = choose(&d, &Config::dict(64));
        assert!(!entries.is_empty());
        assert_eq!(entries[0].word, b"zzzz");
    }

    #[test]
    fn the_case_pass_makes_the_two_capitalisations_one_stream() {
        let a = b"The Cat sat on the MAT.".to_vec();
        let b = b"the cat sat on the MAT.".to_vec();
        let cfg = Config {
            dict_max: 0,
            case: true,
            digit: false,
            space: false,
        };
        assert_eq!(
            case_encode(&a).0,
            case_encode(&b).0,
            "folding must unite the two forms"
        );
        assert_eq!(decode(&encode(&a, &cfg)).unwrap(), a);
        assert_eq!(decode(&encode(&b, &cfg)).unwrap(), b);
    }

    /// On data with no repeated words the transform is allowed to cost the block a few
    /// bytes (its own header, plus one escape per literal occurrence of the rarest byte) -
    /// what it may not do is spend a dictionary on it. The codec filter is what keeps that
    /// off an archive: it declines a transform that is not smaller, and `codec::text_transform`
    /// is that gate's implementation.
    #[test]
    fn a_block_with_no_repeated_words_carries_no_dictionary() {
        let mut x = 0x1234_5678u32;
        let mut d = Vec::with_capacity(4096);
        for _ in 0..4096 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            d.push((x >> 24) as u8);
        }
        let enc = encode(&d, &Config::dict(256));
        assert!(
            enc.len() <= d.len() + 256,
            "grew {} -> {}",
            d.len(),
            enc.len()
        );
        assert_eq!(decode(&enc).unwrap(), d);
    }

    /// The property the round is for: on prose the transform must be *much* smaller than
    /// the block, because that is the only reason a coder would rather see it.
    #[test]
    fn on_prose_the_stream_collapses() {
        let d = text();
        let enc = encode(&d, &Config::dict(512));
        assert!(
            enc.len() * 100 < d.len() * 75,
            "{} -> {} is not a collapse",
            d.len(),
            enc.len()
        );
        assert_eq!(decode(&enc).unwrap(), d);
    }
}
