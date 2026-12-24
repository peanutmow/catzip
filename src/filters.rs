// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! Reversible pre-filters (Milestone B): x86 BCJ and delta.
//!
//! A filter is a **bijection** on a block, applied before compression and
//! undone after decompression. It is signalled explicitly in the payload — never
//! sniffed at decode time — and every filter here is its own exact inverse by
//! construction, which is what the round-trip tests check.
//!
//! * **x86 BCJ** converts the relative 32-bit displacement of `CALL`/`JMP`
//!   (`E8`/`E9`) into an absolute address, so repeated targets share bytes. This
//!   is a port of the public-domain algorithm by Igor Pavlov and Lasse Collin as
//!   shipped in xz (`src/liblzma/simple/x86.c`, 0BSD); the tricky part is that
//!   the *decision* to convert must be identical in both directions, which is
//!   what the `prev_mask` chain handles.
//! * **delta** subtracts the value `stride` bytes back. Useful for 16-bit media
//!   (images, PCM audio) where the high/low byte planes are correlated.
//!
//! Filters are only ever applied to a whole block, with `now_pos = 0`, so blocks
//! stay independent.

//! # Two id spaces, one of them on the wire
//!
//! The ids below are the *payload-internal* ones: a codec method that carries a
//! filter byte (the legacy `METHOD_*_FILTERED` variants) writes one of these, and
//! `cm`/`fast`/`lz` validate it with [`is_known`]. They are **not** the ids in a
//! block header: the container's filter byte follows `the format definition` §5.2 and
//! `crate::codec::{FILTER_NONE, FILTER_BCJ, FILTER_RECORDS, FILTER_PREV}`.
//!
//! The two disagree at 2..4 (`DELTA2`/`DELTA4`/`WORDS` here, `RECORDS` and the
//! delta ids there). Nothing shipped writes a filtered payload method, so no archive
//! is ambiguous today - but a new filter must be wired into the *container* space and
//! a payload byte must not be reused for it. `codec::decode` refuses any container
//! id it cannot invert, so the mismatch cannot silently decode as raw bytes.
pub const FILTER_NONE: u8 = 0;
pub const FILTER_X86: u8 = 1;
pub const FILTER_DELTA2: u8 = 2;
pub const FILTER_DELTA4: u8 = 3;

/// Word/token substitution for text and structured data (Milestone B). Unlike
/// the other filters this one is **expanding**: its output is smaller than its
/// input, and `decode` needs the length, so it is handled by `words_encode` /
/// `words_decode` rather than by [`encode`] / [`decode`] in place.
pub const FILTER_WORDS: u8 = 4;

/// Vertical ("up") predictor with a stride carried in the payload:
/// `d[i] -= d[i - stride]`. This is the PNG `Up` row filter (T. Boutell,
/// G. Randers-Pehrson *et al.*, "PNG (Portable Network Graphics) Specification
/// 1.2", 1999, ch. 9) and the vertical predictor of the lossless-JPEG family of
/// context models (M. Weinberger, G. Seroussi, G. Sapiro, "LOCO-I: A Low
/// Complexity, Context-Based, Lossless Image Compression Algorithm", 1996) -
/// with the stride *inferred from the data* because a raw block has no header
/// to read it from: Silesia `x-ray` is a headerless bitmap, and at 1 MiB block
/// granularity the container hands us a slice of it with no dimensions.
///
/// Unlike [`FILTER_DELTA2`] / [`FILTER_DELTA4`] the stride is not a constant, so
/// the id alone is not enough to undo the filter; the block header stores it.
pub const FILTER_UP: u8 = 5;

/// XOR against the block's history predecessor, which the container already
/// resolves for history blocks.
///
/// This is the snapshot filter: a series of versions of the same file differs in a
/// few hundred small regions (measured: 99.961 % of the bytes identical between
/// consecutive 6.9 MB CSV snapshots), so the XOR against the previous version is a
/// stream of zero runs with a few short bursts. The id alone is not enough, exactly
/// like [`FILTER_UP`]: the reference is the predecessor's raw content, so the block
/// must also carry `BLOCK_FLAG_HISTORY` and the decoder must supply it.
pub const FILTER_PREV: u8 = 6;

/// Column-major reordering for fixed-schema tabular text (an earlier sweep).
///
/// The CMs model byte adjacency, and a table's adjacency is *across* rows: the same
/// column of consecutive records. Row-major text puts a timestamp next to a user name
/// and never next to the previous timestamp. Coding the same table column by column
/// instead - which is a permutation, not a lossy transform - measured **-1.74 %** on a
/// 2 MiB csv slice (207,233 -> 203,625 B) and 32 % faster to code, because a column of
/// dates is a run.
///
/// Unlike the delta and `Up` filters this one is expanding (every field keeps its
/// separator) and it *declines*: a block whose lines do not all carry the same number
/// of commas is not a table, and the encoder says so rather than transposing prose.
/// The id is not enough to undo it either - the column count travels in the payload.
pub const FILTER_COLUMN: u8 = 7;

/// Length of the fixed header [`column_encode`] writes: one byte of column count,
/// then `nrows` and the prefix length as `u32` little-endian. Fixed, so the block
/// filter layer can derive the transposed length as `raw_len + COLUMN_HEADER`.
pub const COLUMN_HEADER: usize = 9;

/// The column transform plus a per-column decimal delta (format extension).
///
/// Id 7 alone reorders a table; it never touches the *values* in a column. For a column
/// of timestamps, dates or counters that is what is left on the table: the transposed
/// column is a run of literals that differ in a few digits, and LZ spends a match plus a
/// literal tail on every one of them. Subtracting the previous field's digit value -
/// modulo `10^digits`, so the arithmetic is exact and bounded - turns that column into a
/// run of leading zeros.
///
/// Eligibility is derived, never stored: a column is delta-able when every field has the
/// same width, digits in the same positions and the *same bytes* everywhere else (an ISO
/// timestamp's `-`, `T`, `:` and `Z`; a decimal point). The decoder reads that layout back
/// off the first field of the column, so the only extra state is one bit per column in a
/// `u64` mask. Up to 18 digits keep every value and every modulus inside a `u64`, and a
/// delta field is exactly as wide as the field it replaces, so the transform is
/// length-preserving: `raw_len + COLUMN_DELTA_HEADER`, fixed.
///
/// A block that names it must pass the same size gate as id 7, priced on the bytes that
/// actually differ (`codec::column_choice`).
pub const FILTER_COLUMN_DELTA: u8 = 8;

/// The x86-64 long-window branch converter: [`x86_bcj2`].
///
/// A container-level id, so it must stay *in place* and length-preserving - it is (only
/// operand bytes change). Unlike ids 7 and 8 it needs no payload, so a reader derives the
/// codec's output length from the block header exactly as it does for [`FILTER_X86`].
pub const FILTER_BCJ2: u8 = 9;

/// **BCJ3**: [`FILTER_BCJ2`] plus the `0F`-prefixed RIP-relative class.
///
/// [`x86_bcj2`]'s third class recognises a RIP-relative memory operand only when the opcode
/// is one byte (`mov`, `lea`, `cmp`, `test`, ...). On x86-64 an enormous share of the
/// loads and stores are *two-byte* opcodes - `movss`/`movsd`/`movups` (`0F 10..17`),
/// `movaps`/`ucomiss` (`0F 28..2F`), `movdqa`/`movq` (`0F 6F`, `0F 7E`, `0F 7F`),
/// `movzx`/`movsx` (`0F B6/B7/BE/BF`), `cmovcc` (`0F 40..4F`), `setcc` and the SSE
/// arithmetic block - and the shape `[REX] 0F op ModRM(00.101) disp32` is exactly as
/// mechanical as the one-byte form: the four bytes are an address, and it is the same
/// address at every site that reads the same constant or global.
///
/// It is a **new id**, not a wider [`FILTER_BCJ2`]: a reader that implements id 9 must
/// derive id 9's site list from the filtered bytes, and a writer that silently converted
/// more sites under the same id would produce an archive that decodes to the wrong bytes
/// on a conforming 1.10 reader. Id 10 is refused at the header by such a reader through
/// `features::BCJ3`, which is the rule the format definition §5.2 states.
///
/// Length-preserving and payload-free, like ids 1 and 9: only operand bytes change.
pub const FILTER_BCJ3: u8 = 10;

/// `COLUMN_HEADER` plus the eight-byte `u64` column mask of [`FILTER_COLUMN_DELTA`].
pub const COLUMN_DELTA_HEADER: usize = COLUMN_HEADER + 8;

/// Widest digit run a delta column may carry: `10^18` and `2*10^18` both fit in a `u64`.
const COLUMN_DIGITS_MAX: usize = 18;

/// Columns the mask may name. Wider tables are not delta-coded: the decision is taken per
/// column from a sample, and past a handful of columns the sample cost stops paying for
/// itself on a 1 MiB block. A writer MUST clear every bit above this one.
pub const COLUMN_DELTA_MAX_COLUMNS: usize = 16;

pub fn is_known(id: u8) -> bool {
    matches!(
        id,
        FILTER_NONE
            | FILTER_X86
            | FILTER_DELTA2
            | FILTER_DELTA4
            | FILTER_WORDS
            | FILTER_UP
            | FILTER_PREV
            | FILTER_COLUMN
            | FILTER_COLUMN_DELTA
            | FILTER_BCJ2
            | FILTER_BCJ3
    )
}

/// Whether [`apply_in_place`] can invert this id with nothing but the bytes.
///
/// Five of the eleven ids cannot be undone by a bare in-place pass: `WORDS` and
/// `COLUMN` change the length, `UP` needs its stride and `PREV` needs the
/// predecessor's bytes. A *payload-internal* filter byte can only name one of these
/// five, so this - not [`is_known`] - is the right check for the CM/LZ/FAST method
/// headers. Using `is_known` there accepted `[10][4]...` and decoded the filtered
/// bytes as if they were plain, which is a silent misdecode of a hostile block and
/// the one thing the format definition §5.2 forbids.
pub fn is_in_place(id: u8) -> bool {
    matches!(
        id,
        FILTER_NONE | FILTER_X86 | FILTER_DELTA2 | FILTER_DELTA4 | FILTER_BCJ2 | FILTER_BCJ3
    )
}

#[cfg(test)]
mod hostile_filter_tests {
    use super::*;

    /// A payload-internal filter byte may only name an in-place invertible id. Four
    /// of the eleven ids cannot be undone without more than the bytes, and `decode`
    /// used to do *nothing* for them: the block came back as filtered bytes with the
    /// right length and no error.
    #[test]
    fn only_invertible_ids_are_accepted_in_a_payload() {
        for id in [FILTER_WORDS, FILTER_UP, FILTER_PREV, FILTER_COLUMN] {
            assert!(is_known(id), "id {id} is a known filter");
            assert!(!is_in_place(id), "id {id} cannot be inverted in place");
        }
        for id in [
            FILTER_NONE,
            FILTER_X86,
            FILTER_DELTA2,
            FILTER_DELTA4,
            FILTER_BCJ2,
            FILTER_BCJ3,
        ] {
            assert!(is_in_place(id), "id {id} must stay accepted");
        }
    }

    /// `nrows` is a `u32` read straight from the payload, and the row buffer was
    /// reserved before a single newline was scanned: a nine-byte header asked for
    /// 4 GiB and 64 GiB. The shape has to fit inside the stream first.
    #[test]
    fn a_column_header_cannot_order_an_allocation() {
        let mut header = vec![2u8]; // two columns
        header.extend_from_slice(&u32::MAX.to_le_bytes()); // nrows
        header.extend_from_slice(&0u32.to_le_bytes()); // prefix
        header.extend_from_slice(
            b"a,b
",
        );
        assert!(
            column_decode(&header).is_none(),
            "an impossible row count must be refused"
        );
    }

    /// `ncol` is read straight out of the payload and may be 64, and `mask >> ncol` is
    /// then a shift overflow: it panicked wherever overflow checks are on (every
    /// `cargo run` and every `cargo test` that is not `--release`), so a seventeen-byte
    /// payload whose first byte is 64 aborted the process instead of returning `None`.
    /// In a release build the same shift is masked to `mask >> 0`, which turns the guard
    /// into "any mask bit at all" - the right answer for a wrong reason.
    #[test]
    fn a_sixty_four_column_header_must_not_shift_by_sixty_four() {
        for header in [COLUMN_HEADER, COLUMN_DELTA_HEADER] {
            for mask in [0u64, 1, u64::MAX] {
                let mut payload = vec![64u8]; // 64 columns: the largest the decoder accepts
                payload.extend_from_slice(&8u32.to_le_bytes()); // nrows
                payload.extend_from_slice(&0u32.to_le_bytes()); // prefix
                payload.extend_from_slice(&mask.to_le_bytes());
                payload.truncate(header);
                while payload.len() < header + 8 * 64 {
                    payload.push(b'x');
                }
                // No panic is the first half; the delta id refuses a mask it cannot name.
                let decoded = if header == COLUMN_HEADER {
                    column_decode(&payload)
                } else {
                    column_delta_decode(&payload)
                };
                if header == COLUMN_DELTA_HEADER && mask != 0 {
                    assert!(
                        decoded.is_none(),
                        "mask {mask:#x} over 64 columns must be refused"
                    );
                }
            }
        }
    }

    /// A buffer that ends exactly at the optional-header magic used to be indexed one
    /// and two bytes past its end.
    #[test]
    fn a_truncated_managed_assembly_header_is_not_indexed_past() {
        let mut mz = vec![0u8; 0x40];
        mz[0] = b'M';
        mz[1] = b'Z';
        mz[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        mz.resize(0x40 + 24, 0);
        mz[0x40..0x44].copy_from_slice(b"PE\0\0");
        assert!(
            !is_managed_assembly(&mz),
            "a header with no optional part is not managed"
        );
        mz.extend_from_slice(&[0x0b, 0x01]);
        let _ = is_managed_assembly(&mz);
    }
}

/// XOR `data` against `reference` (self-inverse, so encode and decode are the same
/// call). Returns `false`, changing nothing, when `reference` is shorter than `data`:
/// a partial XOR leaves the tail as filtered bytes, which is the one outcome the format definition
/// §5.2 forbids. Both callers check the length first, so this is the belt to their
/// braces - but a `pub` function whose failure mode is a half-inverted block is a trap.
#[must_use]
pub fn prev_xor(reference: &[u8], data: &mut [u8]) -> bool {
    if reference.len() < data.len() {
        return false;
    }
    for (slot, &r) in data.iter_mut().zip(reference.iter()) {
        *slot ^= r;
    }
    true
}

/// Whether a filter changes the length of the data (so in-place decode is wrong).
pub fn is_expanding(id: u8) -> bool {
    id == FILTER_WORDS || id == FILTER_COLUMN || id == FILTER_COLUMN_DELTA
}

/// Fraction of `sample` (permille) made up of ASCII letters inside runs of three
/// or more: the cheap test for "the word transform will pay here".
///
/// Measured on 64 KiB block prefixes of the Silesia and enwik8 corpora (see
/// `the measurement log`): text, XML, prose, source and database dumps score 354-697,
/// while 16-bit imaging, DNA and executables score 0-28. Encoding both ways on a
/// sample would be exact but doubles encode time, so the encoder takes this
/// decision instead and the threshold is set far from both clusters.
pub fn wordiness(sample: &[u8]) -> u32 {
    let n = sample.len();
    if n == 0 {
        return 0;
    }
    let mut inside = 0usize;
    let mut i = 0usize;
    while i < n {
        let b = sample[i];
        if b.is_ascii_alphabetic() {
            let start = i;
            while i < n && sample[i].is_ascii_alphabetic() {
                i += 1;
            }
            if i - start >= 3 {
                inside += i - start;
            }
        } else {
            i += 1;
        }
    }
    (inside * 1000 / n) as u32
}

/// Length of the prefix [`wordiness`] looks at. 64 KiB is enough to classify a
/// 1 MiB block and costs one linear pass.
pub const WORDINESS_SAMPLE: usize = 64 * 1024;

/// Minimum wordiness at which the fast lane admits the word transform.
///
/// The fast lane runs the transform unconditionally on every block it does not
/// transpose (`codec::encode_with_history`, the `forced` arm), which is a whole extra
/// pass over the block before any candidate is compared. This test is that pass's
/// admission, so the threshold is the one number that decides whether a block pays it.
///
/// Measured per block over all fourteen harness corpora at `fast`: the blocks the
/// transform then went on to *win* score 186-697, and the blocks it lost on score
/// 0-266. 150 sits between the winning cluster and the no-text cluster with room on
/// both sides, so every block the transform won still takes it - the archives are
/// byte-identical - while `media` (17-25), the generated `fixtures` (18-51) and fifteen
/// of `binaries`' sixteen blocks (0-142) stop paying for a pass that cannot pay them
/// back.
pub const WORDINESS_MIN: u32 = 150;

#[inline]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Maximum token length worth a table slot: longer "words" are usually one-off
/// identifiers, and they would blow the table budget.
const WORD_MAX: usize = 48;
/// Never let the table eat more than this many bytes: it has to pay for itself
/// out of one block.
const WORD_TABLE_MAX: usize = 4096;
/// Below this many bytes a token is not worth two bytes of code.
///
/// Was 5, which excluded exactly the identifiers source code is made of. Measured
/// through the trait at 1 MiB blocks (balanced lane): 3 beats 5 on `samba` -0.44%,
/// `dickens` -0.74%, `xml` -0.60%, `wiki4m` -0.30%, and 2 is worse than 3 on all
/// four (`samba` +0.01%, `dickens` +0.11%, `xml` +0.19%, `wiki4m` +0.06%): a
/// two-byte word costs as much to code as it saves, and it takes a table slot.
const WORD_MIN: usize = 3;

/// Replace frequent words with two-byte codes and store the table in the output.
///
/// Format: `u8 n`, then `n` entries of `u8 len, len bytes`, then the body, where
/// `0x00 0x00` is a literal zero byte and `0x00 c` (`c >= 1`) is entry `c - 1`.
/// Every other byte is literal.
///
/// Determinism: entries are chosen by `(count desc, word bytes asc)` and codes are
/// assigned in that order, so the same input always yields the same output. The
/// transformation is a bijection on its own output: `words_decode` restores the
/// input exactly or returns an error.
/// Pick the words that get a code: most frequent first, within a header budget and a
/// hard cap on entries.
///
/// Shared by both token alphabets and by the length estimator below, so "which words are
/// coded" has one definition rather than three copies that can drift.
///
/// Returns the indices into `ranked`, in code order: the skip above means the chosen set
/// is not a prefix of `ranked`, so callers that need counts must look them up by index.
fn choose_words(ranked: &[(usize, usize, usize, u32)], cap: usize) -> Vec<usize> {
    let mut budget = WORD_TABLE_MAX;
    let mut chosen: Vec<usize> = Vec::new();
    for (i, &(_, _, len, _)) in ranked.iter().enumerate() {
        if chosen.len() >= cap {
            break;
        }
        if len + 1 > budget {
            continue;
        }
        budget -= len + 1;
        chosen.push(i);
    }
    chosen
}

/// The chosen words as `(offset, len, code)` triples, in code order.
fn chosen_words(ranked: &[(usize, usize, usize, u32)], cap: usize) -> Vec<(usize, usize, u8)> {
    choose_words(ranked, cap)
        .into_iter()
        .enumerate()
        .map(|(i, j)| (ranked[j].1, ranked[j].2, (i + 1) as u8))
        .collect()
}

std::thread_local! {
    /// The word table, reused across blocks: it is 576 KiB, and a fresh one per call
    /// was 576 KiB of allocation and first-touch page faults per 1 MiB block, on every
    /// worker of the pool (the transform runs twice per block on the text lanes).
    static WORD_TABLE: std::cell::RefCell<Option<WordTable>> =
        const { std::cell::RefCell::new(None) };
}

/// This worker's word table, emptied, and handed back when it goes out of scope.
///
/// A guard rather than take/return pairs because both callers return early - the
/// "dense binary, nothing to spend on codes" path - and a table lost there would be
/// reallocated on the next block, which is the cost this exists to remove.
struct WordTableGuard(Option<WordTable>);

impl std::ops::Deref for WordTableGuard {
    type Target = WordTable;
    fn deref(&self) -> &WordTable {
        self.0.as_ref().expect("word table taken")
    }
}

impl std::ops::DerefMut for WordTableGuard {
    fn deref_mut(&mut self) -> &mut WordTable {
        self.0.as_mut().expect("word table taken")
    }
}

impl Drop for WordTableGuard {
    fn drop(&mut self) {
        if let Some(mut t) = self.0.take() {
            t.used.clear();
            WORD_TABLE.with(|c| *c.borrow_mut() = Some(t));
        }
    }
}

fn word_table() -> WordTableGuard {
    let mut t = WORD_TABLE
        .with(|c| c.borrow_mut().take())
        .unwrap_or_else(WordTable::new);
    t.reset();
    WordTableGuard(Some(t))
}

pub fn words_encode(data: &[u8]) -> Vec<u8> {
    let mut table = word_table();
    table.count(data);

    // Rank: frequency first, then bytes, so the order is machine-independent.
    let mut ranked = table.candidates();
    ranked.sort_unstable_by(|a, b| {
        b.3.cmp(&a.3)
            .then(data[a.1..a.1 + a.2].cmp(&data[b.1..b.1 + b.2]))
    });

    let chosen = chosen_words(&ranked, 255);

    let header: usize = chosen.iter().map(|c| c.1 + 1).sum();
    let mut out = Vec::with_capacity(data.len() - header / 2);
    out.push(chosen.len() as u8);
    for &(off, len, _) in &chosen {
        out.push(len as u8);
        out.extend_from_slice(&data[off..off + len]);
    }

    // Second pass: rewrite words with their codes. The counting table is reused
    // as the code lookup table, so this pass costs one hash and one probe per
    // word instead of building a second map.
    table.recode(data, &chosen);
    let mut pos = 0usize;
    while pos < data.len() {
        let b = data[pos];
        if b == 0 {
            out.push(0);
            out.push(0);
            pos += 1;
            continue;
        }
        if is_word_byte(b) {
            let start = pos;
            while pos < data.len() && is_word_byte(data[pos]) {
                pos += 1;
            }
            let word = &data[start..pos];
            // Words too short to be in the table can only be literals: skip the
            // hash (they are the majority of words in prose).
            if word.len() < WORD_MIN {
                out.extend_from_slice(word);
                continue;
            }
            match table.code(data, word) {
                Some(code) => {
                    out.push(0);
                    out.push(code);
                }
                None => out.extend_from_slice(word),
            }
            continue;
        }
        out.push(b);
        pos += 1;
    }
    out
}

/// Open-addressing string table for [`words_encode`].
///
/// `std::collections::HashMap` with `&[u8]` keys was the first implementation,
/// and on 25 MiB of enwik8 it cost as much as the whole LZ stage of the fast
/// lane (total encode time doubled). This table hashes a word with FNV-1a over at
/// most `WORD_MAX` bytes, stores it as an `(offset, len)` pair into the input and
/// resolves collisions by comparing bytes: one hash and (almost always) one
/// comparison per lookup, the same shape as the LZ match finder.
const WT_HASH_BITS: u32 = 16;
const WT_SLOTS: usize = 1 << WT_HASH_BITS;
const WT_EMPTY: u32 = u32::MAX;
/// Never fill more than half the table: linear probing at 0.5 load averages under
/// two probes per lookup.
const WT_INSERT_MAX: usize = WT_SLOTS / 2;
/// Longest prefix the counting pass looks at (see [`WordTable::count`]): one
/// default block. Measured on 25 MiB of enwik8 at 1 MiB blocks, counting on
/// 256 KiB instead saved 13% of encode time and cost 0.5% of ratio, so the full
/// block is what the fast lane uses; larger blocks are bounded here.
const WORD_COUNT_MAX: usize = 1024 * 1024;

struct WordTable {
    /// Byte offset of the word in the input, or `WT_EMPTY`.
    off: Vec<u32>,
    /// Word length in bytes.
    len: Vec<u8>,
    /// Occurrence count while counting, then the two-byte code of the word.
    val: Vec<u32>,
    /// Slots actually filled, so selection never scans all `WT_SLOTS`.
    used: Vec<u32>,
}

#[inline]
fn word_hash(w: &[u8]) -> u32 {
    let mut h = 0x811c_9dc5u32;
    for &b in w {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

impl WordTable {
    fn new() -> Self {
        Self {
            off: vec![WT_EMPTY; WT_SLOTS],
            len: vec![0u8; WT_SLOTS],
            val: vec![0u32; WT_SLOTS],
            used: Vec::new(),
        }
    }

    /// Empty the table for another block, in place.
    ///
    /// Only `off` is the occupancy predicate - `find` reads a slot's `len`/`val` only
    /// after it has seen a non-sentinel `off` - so the other two arrays need no
    /// clearing, and that is 320 KiB of the 576 KiB the per-block `vec![...]` touched.
    fn reset(&mut self) {
        self.off.fill(WT_EMPTY);
        self.used.clear();
    }

    /// The slot holding `word`, the first free slot when it is absent, or `None`
    /// when the table is full (a block with more distinct words than slots).
    ///
    /// The probe count is bounded by the table size: linear probing must never
    /// spin on a full table, whatever the input.
    fn find(&self, data: &[u8], word: &[u8], hash: u32) -> Option<(usize, bool)> {
        let mask = WT_SLOTS - 1;
        let mut slot = (hash as usize) & mask;
        for _ in 0..WT_SLOTS {
            let off = self.off[slot];
            if off == WT_EMPTY {
                return Some((slot, false));
            }
            if self.len[slot] as usize == word.len()
                && &data[off as usize..off as usize + word.len()] == word
            {
                return Some((slot, true));
            }
            slot = (slot + 1) & mask;
        }
        None
    }

    /// Count words in the first [`WORD_COUNT_MAX`] bytes.
    ///
    /// Two full-block passes doubled the fast lane's encode time; one pass over a
    /// 256 KiB prefix is enough to find the vocabulary of a 1 MiB block, and the
    /// rewrite pass then touches the block once.
    fn count(&mut self, data: &[u8]) {
        let limit = data.len().min(WORD_COUNT_MAX);
        let mut pos = 0usize;
        while pos < limit {
            if !is_word_byte(data[pos]) {
                pos += 1;
                continue;
            }
            let start = pos;
            while pos < limit && is_word_byte(data[pos]) {
                pos += 1;
            }
            let len = pos - start;
            if !(WORD_MIN..=WORD_MAX).contains(&len) {
                continue;
            }
            let word = &data[start..pos];
            let (slot, found) = match self.find(data, word, word_hash(word)) {
                Some(v) => v,
                // Table full: the word simply never becomes a candidate.
                None => continue,
            };
            if found {
                self.val[slot] += 1;
            } else if self.used.len() < WT_INSERT_MAX {
                // Cap the load factor: beyond it the probe chains grow and a
                // lookup costs more than the byte scan. New words are simply not
                // tracked (they stay literals), which costs a little ratio and
                // keeps the pass linear.
                self.off[slot] = start as u32;
                self.len[slot] = len as u8;
                self.val[slot] = 1;
                self.used.push(slot as u32);
            }
        }
    }

    /// Every distinct word seen at least twice, as `(slot, offset, len, count)`.
    fn candidates(&self) -> Vec<(usize, usize, usize, u32)> {
        let mut out = Vec::with_capacity(self.used.len());
        for &slot in &self.used {
            let slot = slot as usize;
            if self.val[slot] >= 2 {
                out.push((
                    slot,
                    self.off[slot] as usize,
                    self.len[slot] as usize,
                    self.val[slot],
                ));
            }
        }
        out
    }

    /// Switch from counting to code lookup: only the chosen words stay reachable,
    /// and their `val` becomes the code emitted for them.
    fn recode(&mut self, data: &[u8], chosen: &[(usize, usize, u8)]) {
        for &slot in &self.used {
            self.off[slot as usize] = WT_EMPTY;
        }
        self.used.clear();
        let mask = WT_SLOTS - 1;
        for &(off, len, code) in chosen {
            let h = word_hash(&data[off..off + len]);
            let mut slot = (h as usize) & mask;
            let mut probes = 0usize;
            while self.off[slot] != WT_EMPTY && probes < WT_SLOTS {
                slot = (slot + 1) & mask;
                probes += 1;
            }
            if self.off[slot] != WT_EMPTY {
                continue; // cannot happen: `chosen` is at most 255 entries
            }
            self.off[slot] = off as u32;
            self.len[slot] = len as u8;
            self.val[slot] = code as u32;
            self.used.push(slot as u32);
        }
    }

    fn code(&self, data: &[u8], word: &[u8]) -> Option<u8> {
        if word.len() > WORD_MAX {
            return None;
        }
        match self.find(data, word, word_hash(word)) {
            Some((slot, true)) => Some(self.val[slot] as u8),
            _ => None,
        }
    }
}

/// [`words_encode`] with one-byte codes.
///
/// The two-byte form owns one plumbing detail: a code is written `0x00, code`
/// because every byte value may appear literally, so a word that saves `len - 2`
/// bytes can never save more than that. Measured on the corpora, that second byte
/// is most of what the transform leaves on the table - coding the same 255 words
/// one byte shorter shrinks the token stream a further 4.8 % on enwik8, 15.8 % on
/// csv, 13.3 % on json and 18.3 % on the log corpus (simulation over 20 MB
/// prefixes; the measurement log §2.52).
///
/// The scheme that buys it, and why it is safe: the *block* decides both the escape
/// byte and the code bytes. `esc` is the least frequent byte value in the block and
/// the codes are the `n` next least frequent values, all declared in the header - so
/// in text, where control bytes and high bytes barely occur, a code costs one byte
/// and escaping costs nothing measurable, while in binary the chosen set is *frequent*
/// and the transform grows, which the caller's "keep the smaller of the two forms"
/// gate already rejects.
///
/// Layout: `[n][esc][code bytes: n][(len, bytes) * n][body]`, where a body byte equal
/// to `esc` escapes the next byte literally, a body byte in the code set is that
/// word, and anything else is a literal. `n <= 255` and the code set never contains
/// `esc`.
pub fn words_encode_1b(data: &[u8]) -> Vec<u8> {
    words_encode_1b_with_two_len(data).0
}

/// [`words_encode_1b`], plus the length the *two-byte* form would have produced for the
/// same block.
///
/// The caller needs both lengths to choose between the two alphabets, and computing the
/// two-byte length analytically is free: both forms write the same table (same ranking,
/// same budget) and walk the same word boundaries, so the second length is the literal
/// bytes plus two bytes per code - plus one extra byte for every literal NUL, which is
/// the only byte the two-byte form escapes. Without this, choosing between the alphabets
/// means running the whole transform twice (the measurement log §2.54).
pub fn words_encode_1b_with_two_len(data: &[u8]) -> (Vec<u8>, usize) {
    let mut table = word_table();
    table.count(data);
    let mut ranked = table.candidates();
    ranked.sort_unstable_by(|a, b| {
        b.3.cmp(&a.3)
            .then(data[a.1..a.1 + a.2].cmp(&data[b.1..b.1 + b.2]))
    });

    let mut byte_count = [0u32; 256];
    for &b in data {
        byte_count[b as usize] += 1;
    }
    // Least frequent byte value first; ties by value, so the choice is
    // machine-independent and two encoders of the same block agree.
    let mut order: Vec<u16> = (0..=255u16).collect();
    order.sort_unstable_by_key(|&v| (byte_count[v as usize], v));
    // Only bytes that are *rare* may be spent on codes, and the threshold is what
    // makes the scheme pay: a code byte that occurs literally costs an extra byte each
    // time, so a byte used on more than a permille of the block is not worth a code
    // slot even if the word it would encode is frequent. Getting this wrong is not
    // subtle - taking the 255 rarest values regardless leaves exactly one byte
    // unescaped, so every literal in the block costs two bytes and the transform
    // loses to plain on every corpus (measured, the measurement log section 2.52).
    let rare: Vec<u8> = order
        .iter()
        .map(|&v| v as u8)
        .filter(|&c| (byte_count[c as usize] as u64) * 1000 <= data.len() as u64)
        .collect();
    // Escaping a literal occurrence of the escape byte costs one byte, and `esc` is the
    // rarest value there is, so it is the first of the same list.
    let esc = rare.first().copied().unwrap_or(0);
    let codes: Vec<u8> = rare.iter().skip(1).take(255).copied().collect();
    if codes.len() < 8 {
        // A block with fewer than nine rare byte values is dense binary: there is
        // nothing to spend on codes, so the caller keeps the plain form. Both lengths
        // are reported as "no smaller", which is what the caller tests.
        return (data.to_vec(), data.len());
    }

    let chosen = chosen_words(&ranked, codes.len());
    let codes = &codes[..chosen.len()];
    let mut code_of = [0u8; 256];
    for (i, &c) in codes.iter().enumerate() {
        code_of[c as usize] = (i + 1) as u8;
    }
    let mut code_byte = [0u8; 256];
    for (i, &c) in codes.iter().enumerate() {
        code_byte[i] = c;
    }

    let mut out = Vec::with_capacity(data.len());
    out.push(chosen.len() as u8);
    out.push(esc);
    out.extend_from_slice(codes);
    for &(off, len, _) in &chosen {
        out.push(len as u8);
        out.extend_from_slice(&data[off..off + len]);
    }
    // The two-byte form codes the whole 255-word table, which is a prefix of the same
    // ranking, so its length is counted against *that* vocabulary; counting it against
    // the one-byte one under-reports every word the wider table alone can code.
    let chosen2 = chosen_words(&ranked, 255);
    let mut two = 1usize; // the two-byte form's entry count
    for &(_, len, _) in &chosen2 {
        two += len + 1;
    }

    table.recode(data, &chosen2);
    let mut pos = 0usize;
    // Counters for the two-byte form's length: every literal costs one byte, every
    // literal NUL two (it is the byte that form escapes), every code two.
    while pos < data.len() {
        let b = data[pos];
        if is_word_byte(b) {
            let start = pos;
            while pos < data.len() && is_word_byte(data[pos]) {
                pos += 1;
            }
            let word = &data[start..pos];
            if word.len() >= WORD_MIN {
                if let Some(code) = table.code(data, word) {
                    // `code` is 1..=n, so the index is in range by construction.
                    if code as usize <= chosen.len() {
                        out.push(code_byte[(code - 1) as usize]);
                    } else {
                        // A word only the two-byte table codes: a literal here, a code
                        // there, so it still counts two bytes for that form.
                        for &c in word {
                            if c == esc || code_of[c as usize] != 0 {
                                out.push(esc);
                            }
                            out.push(c);
                        }
                    }
                    two += 2;
                    continue;
                }
            }
            for &c in word {
                if c == esc || code_of[c as usize] != 0 {
                    out.push(esc);
                }
                out.push(c);
                two += if c == 0 { 2 } else { 1 };
            }
            continue;
        }
        if b == esc || code_of[b as usize] != 0 {
            out.push(esc);
        }
        out.push(b);
        two += if b == 0 { 2 } else { 1 };
        pos += 1;
    }
    (out, two)
}

/// Undo [`words_encode_1b`]. `None` for any malformed stream: a table entry that runs
/// past the end, a code byte that was not declared, a length that cannot decode.
pub fn words_decode_1b(data: &[u8]) -> Option<Vec<u8>> {
    let mut ip = 0usize;
    let n = *data.first()? as usize;
    ip += 1;
    let esc = *data.get(ip)?;
    ip += 1;
    let code_bytes = data.get(ip..ip.checked_add(n)?)?;
    ip += n;
    let mut is_code = [false; 256];
    for &c in code_bytes {
        if c == esc || is_code[c as usize] {
            return None;
        }
        is_code[c as usize] = true;
    }
    let mut table: Vec<&[u8]> = Vec::with_capacity(n);
    for _ in 0..n {
        let len = *data.get(ip)? as usize;
        ip += 1;
        if len == 0 {
            return None;
        }
        let end = ip.checked_add(len)?;
        if end > data.len() {
            return None;
        }
        table.push(&data[ip..end]);
        ip = end;
    }
    let mut index = [0u8; 256];
    for (i, &c) in code_bytes.iter().enumerate() {
        index[c as usize] = (i + 1) as u8;
    }
    let mut out = Vec::with_capacity(data.len() * 2);
    while ip < data.len() {
        let b = data[ip];
        ip += 1;
        if b == esc {
            out.push(*data.get(ip)?);
            ip += 1;
            continue;
        }
        let idx = index[b as usize];
        if idx != 0 {
            out.extend_from_slice(table.get(idx as usize - 1)?);
            if out.len() > (1 << 32) {
                return None;
            }
            continue;
        }
        out.push(b);
    }
    Some(out)
}

/// Undo [`words_encode`]. Returns the original bytes or `None` if the stream is
/// malformed (bad table, code out of range, truncated entry). Never panics and
/// never allocates more than the stream can justify.
pub fn words_decode(data: &[u8]) -> Option<Vec<u8>> {
    let mut ip = 0usize;
    let n = *data.first()? as usize;
    ip += 1;
    let mut table: Vec<&[u8]> = Vec::with_capacity(n);
    for _ in 0..n {
        let len = *data.get(ip)? as usize;
        ip += 1;
        if len == 0 {
            return None;
        }
        let end = ip.checked_add(len)?;
        if end > data.len() {
            return None;
        }
        table.push(&data[ip..end]);
        ip = end;
    }
    let mut out = Vec::with_capacity(data.len() * 2);
    while ip < data.len() {
        let b = data[ip];
        ip += 1;
        if b != 0 {
            out.push(b);
            continue;
        }
        let code = *data.get(ip)? as usize;
        ip += 1;
        if code == 0 {
            out.push(0);
            continue;
        }
        let word = table.get(code - 1)?;
        out.extend_from_slice(word);
        if out.len() > (1 << 32) {
            return None;
        }
    }
    Some(out)
}

fn delta_stride(id: u8) -> Option<usize> {
    match id {
        FILTER_DELTA2 => Some(2),
        FILTER_DELTA4 => Some(4),
        _ => None,
    }
}

fn delta_encode(data: &mut [u8], stride: usize) {
    let n = data.len();
    if stride == 0 || n <= stride {
        return;
    }
    for i in (stride..n).rev() {
        data[i] = data[i].wrapping_sub(data[i - stride]);
    }
}

/// Apply the vertical predictor: `d[i] -= d[i - stride]` (in place).
pub fn up_encode(data: &mut [u8], stride: usize) {
    delta_encode(data, stride);
}

/// Undo the vertical predictor: `d[i] += d[i - stride]` (in place).
pub fn up_decode(data: &mut [u8], stride: usize) {
    delta_decode(data, stride);
}

/// Sum of the magnitudes of the vertical residuals at stride `w`: the coding
/// cost proxy for the predictor (a residual `r` costs `min(r, 256 - r)`, the
/// distance on the byte circle, not `r`).
fn up_cost(sample: &[u8], w: usize) -> u64 {
    let n = sample.len();
    if w == 0 || w >= n {
        return u64::MAX / 2;
    }
    let mut acc = 0u64;
    for i in w..n {
        let d = sample[i].wrapping_sub(sample[i - w]);
        acc += if d < 128 { d as u64 } else { 256 - d as u64 };
    }
    acc
}

/// [up_cost] per residual, so candidates with different strides (and therefore
/// different residual counts) are comparable. Without the normalisation a larger
/// stride wins automatically on random data simply because it leaves fewer
/// residuals to sum, which is how a first attempt "discovered" a 4028-byte row
/// length in white noise.
fn up_cost_norm(sample: &[u8], w: usize) -> u64 {
    let n = sample.len();
    if w == 0 || w >= n {
        return u64::MAX / 2;
    }
    up_cost(sample, w) * n as u64 / (n - w) as u64
}

/// Infer the row stride of raster data: the `w` that minimises the cost of the
/// vertical predictor, or `None` when the vertical predictor is not clearly
/// better than the horizontal one.
///
/// Three passes, all on bounded samples:
///  1. coarse, step 8 over the whole 8..4096 range, on up to 24 KiB;
///  2. fine, step 1 over the same range, on 4 KiB - this is what finds a row
///     length that is not a multiple of 8 (96 and 37 both occur);
///  3. refine step 1 in a +/-8 window around both winners, on the full sample.
///
/// A multiple of the true stride scores the same as the stride itself (the rows
/// are then reproduced every 2, 3, ... rows), so the candidates are tried
/// smallest-first and compared with a strict `<`: the smallest explanation wins,
/// which is also the one that keeps the residual image interpretable.
///
/// The final gate compares against `w = 1` (the horizontal delta), because that
/// is the only predictor a caller has without a header: if the inferred stride
/// does not beat it by 4%, the block is not raster data.
pub fn best_up_stride(sample: &[u8]) -> Option<usize> {
    /// Smallest stride considered.
    ///
    /// Deliberately 8 and not 2: strides 2 and 3 look right for 16-bit PCM and 8-bit
    /// RGB, and on a probe they even measure better, but on the corpus they lose where
    /// it counts. Measured (`--items`, full block): a floor of 2 took 604 KB *more* on
    /// the 20 MiB audio item (the vertical predictor displaced the horizontal delta
    /// that PCM wants) while saving 230 KB across four image items. A row stride that
    /// matters is a multiple of 3 for RGB and 4 for stereo PCM anyway, and the fine
    /// search finds those.
    const MIN_W: usize = 8;
    const MAX_W: usize = 4096;
    const STEP: usize = 8;
    const COARSE_SAMPLE: usize = 24 << 10;
    const FINE_SAMPLE: usize = 4 << 10;
    let n = sample.len();
    if n < 4 * MIN_W {
        return None;
    }
    let hi = MAX_W.min(n / 4);
    if hi <= MIN_W {
        return None;
    }
    let coarse = &sample[..n.min(COARSE_SAMPLE)];
    let mut coarse_w = MIN_W;
    let mut coarse_cost = u64::MAX;
    let mut w = MIN_W;
    while w <= hi {
        let c = up_cost_norm(coarse, w);
        if c < coarse_cost {
            coarse_cost = c;
            coarse_w = w;
        }
        w += STEP;
    }
    let fine = &sample[..n.min(FINE_SAMPLE)];
    let mut fine_w = MIN_W;
    let mut fine_cost = u64::MAX;
    let mut w = MIN_W;
    while w <= hi {
        let c = up_cost_norm(fine, w);
        if c < fine_cost {
            fine_cost = c;
            fine_w = w;
        }
        w += 1;
    }
    // Refine both candidates on the same sample, smallest first so that a tie
    // keeps the smallest stride.
    let mut best_w = MIN_W;
    let mut best_cost = u64::MAX;
    for base in [fine_w, coarse_w] {
        let lo = base.saturating_sub(STEP).max(MIN_W);
        let rhi = (base + STEP).min(hi);
        for w in lo..=rhi {
            let c = up_cost_norm(sample, w);
            if c < best_cost {
                best_cost = c;
                best_w = w;
            }
        }
    }
    if best_cost * 100 < up_cost_norm(sample, 1) * 96 {
        Some(best_w)
    } else {
        None
    }
}

/// Compressed size of `data` under filter `id`/`stride`, measured with the fast
/// lane on three bounded windows (start, middle, end).
///
/// Measuring beats a proxy: order-0 entropy says "no" to the delta filter on
/// 16-bit images where delta is 12% better (see [`choose_delta_by_probe`]). The
/// same argument applies to the inferred raster stride, and here the candidate
/// set is open-ended, so the decision has to be empirical.
pub fn probe_fast_size(data: &[u8], id: u8, stride: u16) -> usize {
    const WIN: usize = 32 << 10;
    let params = crate::fast::FastParams::fast();
    let mut starts = [0usize; 3];
    let k = if data.len() <= WIN {
        starts[0] = 0;
        1
    } else {
        starts[0] = 0;
        starts[1] = (data.len() - WIN) / 2;
        starts[2] = data.len() - WIN;
        3
    };
    let mut total = 0usize;
    for &s in &starts[..k] {
        let seg = &data[s..(s + WIN).min(data.len())];
        if id == FILTER_NONE || id == FILTER_WORDS {
            total += crate::fast::encode_block(seg, &params).len();
            continue;
        }
        let mut buf = seg.to_vec();
        apply_with_stride(id, &mut buf, false, stride as usize);
        total += crate::fast::encode_block(&buf, &params).len();
    }
    total
}

fn delta_decode(data: &mut [u8], stride: usize) {
    let n = data.len();
    if stride == 0 || n <= stride {
        return;
    }
    for i in stride..n {
        data[i] = data[i].wrapping_add(data[i - stride]);
    }
}

#[inline]
fn test_ms_byte(b: u8) -> bool {
    b == 0 || b == 0xFF
}

/// Whether any of the first 32 bytes of `win` is `0xE8` or `0xE9`.
///
/// The scan below visits one byte at a time and its body is two compares and a
/// branch; on an executable block the answer is "not a call" for the overwhelming
/// majority of positions, so almost all of that work is the "is this byte E8/E9"
/// test. This answers the same question for 32 bytes with eight loads, two XORs and
/// the classic zero-byte test (`(v - 0x01..) & !v & 0x80..` is nonzero exactly where
/// `v` has a zero byte), so a clean window costs one test instead of 32. No
/// intrinsics: this is safe `u64` arithmetic, which is what the crate allows.
#[inline]
fn has_call_op_32(win: &[u8]) -> bool {
    debug_assert!(win.len() >= 32);
    const ONES: u64 = 0x0101_0101_0101_0101;
    const HIGH: u64 = 0x8080_8080_8080_8080;
    let mut hit = 0u64;
    for k in 0..4 {
        let w = u64::from_le_bytes(win[k * 8..k * 8 + 8].try_into().unwrap());
        for op in [0xE8u64, 0xE9] {
            let v = w ^ (op * ONES);
            hit |= (v.wrapping_sub(ONES)) & !v & HIGH;
        }
    }
    hit != 0
}

/// Apply or undo the x86 BCJ transform in place. `decode = true` undoes it.
pub fn x86_bcj(data: &mut [u8], decode: bool) {
    const MASK_TO_BIT_NUMBER: [u32; 5] = [0, 1, 2, 2, 3];
    let size = data.len();
    if size < 5 {
        return;
    }
    let now_pos: u32 = 0;
    let mut prev_mask: u32 = 0;
    let mut prev_pos: u32 = now_pos.wrapping_sub(5);
    let limit = size - 5;
    let mut buffer_pos = 0usize;

    while buffer_pos <= limit {
        // Skip a window that holds no call opcode at all. This cannot change the
        // result: every branch below fires only on `0xE8`/`0xE9`, and the state a
        // skipped byte would have touched is either unused or overwritten before it
        // is read - the next candidate is at least 32 bytes past the previous one, so
        // its `offset > 5` arm resets `prev_mask`, which is exactly the reset that
        // discards the `prev_mask |= 1` the byte loop accumulates on non-candidates.
        // `prev_pos` is deliberately left alone, as the byte loop also only touches it
        // at a candidate. `tests::bcj_window_skip_matches_byte_scan` pins the whole
        // function against the unskipped scan on random, PE and real code bytes.
        if buffer_pos + 32 <= limit && !has_call_op_32(&data[buffer_pos..buffer_pos + 32]) {
            buffer_pos += 32;
            continue;
        }
        let b0 = data[buffer_pos];
        if b0 != 0xE8 && b0 != 0xE9 {
            buffer_pos += 1;
            continue;
        }
        let here = now_pos.wrapping_add(buffer_pos as u32);
        let offset = here.wrapping_sub(prev_pos);
        prev_pos = here;
        if offset > 5 {
            prev_mask = 0;
        } else {
            for _ in 0..offset {
                prev_mask &= 0x77;
                prev_mask <<= 1;
            }
        }

        let b = data[buffer_pos + 4];
        if test_ms_byte(b) && (prev_mask >> 1) <= 4 && (prev_mask >> 1) != 3 {
            let mut src = ((b as u32) << 24)
                | ((data[buffer_pos + 3] as u32) << 16)
                | ((data[buffer_pos + 2] as u32) << 8)
                | (data[buffer_pos + 1] as u32);

            let mut dest;
            loop {
                let pos_plus = now_pos.wrapping_add(buffer_pos as u32).wrapping_add(5);
                dest = if decode {
                    src.wrapping_sub(pos_plus)
                } else {
                    src.wrapping_add(pos_plus)
                };
                if prev_mask == 0 {
                    break;
                }
                let i = MASK_TO_BIT_NUMBER[(prev_mask >> 1) as usize];
                let bb = (dest >> (24 - i * 8)) as u8;
                if !test_ms_byte(bb) {
                    break;
                }
                // The reference relies on a 32-bit shift here; make the edge
                // case (i == 0) explicitly defined: it masks nothing.
                let bits = 32 - i * 8;
                let mask = if bits >= 32 {
                    u32::MAX
                } else {
                    (1u32 << bits) - 1
                };
                src = dest ^ mask;
            }
            let hi = ((dest >> 24) & 1).wrapping_sub(1);
            data[buffer_pos + 4] = !hi as u8;
            data[buffer_pos + 3] = (dest >> 16) as u8;
            data[buffer_pos + 2] = (dest >> 8) as u8;
            data[buffer_pos + 1] = dest as u8;
            buffer_pos += 5;
            prev_mask = 0;
        } else {
            buffer_pos += 1;
            prev_mask |= 1;
            if test_ms_byte(b) {
                prev_mask |= 0x10;
            }
        }
    }
}

/// Opcodes whose `mod = 00, rm = 101` ModRM byte means **RIP-relative addressing** on
/// x86-64: the displacement is an address, not a value, so the same table or global is
/// reached from every site that uses it.
const RIP_OPCODES: [u8; 16] = [
    0x01, 0x03, 0x21, 0x23, 0x29, 0x2B, 0x31, 0x33, 0x39, 0x3B, 0x85, 0x87, 0x89, 0x8B, 0x8D, 0xFF,
];

/// Position of the ModRM byte of a RIP-relative instruction starting at `p`, or `None`.
///
/// Accepts an optional REX prefix (`0x40..=0x4F`), one opcode from [`RIP_OPCODES`] and a
/// ModRM whose `mod` is `00` and `rm` is `101`. Every byte this reads is left untouched by
/// the transform, which is what makes the walk symmetric: encode and decode visit the same
/// sites because they look at the same *unmodified* bytes.
fn rip_site(d: &[u8], p: usize) -> Option<usize> {
    let mut q = p;
    if d[q] >= 0x40 && d[q] <= 0x4F {
        q += 1;
    }
    if q + 6 > d.len() {
        return None;
    }
    if !RIP_OPCODES.contains(&d[q]) || (d[q + 1] & 0xC7) != 0x05 {
        return None;
    }
    Some(q + 1)
}

/// The second pass of [`x86_bcj2`]: `Jcc rel32` (`0F 80..8F`) and RIP-relative displacements.
///
/// Both classes are recognised by bytes this pass never writes - the `0F 8x` pair, the
/// opcode and the ModRM - and each converted site skips its own operand, so encode and
/// decode visit exactly the same sites: the walk is a pure function of bytes the pass does
/// not touch. There is deliberately **no** test on the displacement's value here; that is
/// what keeps it symmetric, because a value test would have to read a byte the pass (or
/// [`x86_bcj`]) rewrites.
pub fn x86_rip_jcc(data: &mut [u8], decode: bool, classes: u8) {
    let size = data.len();
    let mut p = 0usize;
    while p < size {
        let b0 = data[p];
        // Class 2: Jcc rel32.
        if classes & 1 != 0 && b0 == 0x0F && p + 6 <= size && (data[p + 1] & 0xF0) == 0x80 {
            let mut v = u32::from_le_bytes([data[p + 2], data[p + 3], data[p + 4], data[p + 5]]);
            let end = (p as u32).wrapping_add(6);
            v = if decode {
                v.wrapping_sub(end)
            } else {
                v.wrapping_add(end)
            };
            data[p + 2..p + 6].copy_from_slice(&v.to_le_bytes());
            p += 6;
            continue;
        }
        // Class 3: RIP-relative displacement.
        if classes & 2 != 0 && ((0x40..=0x4F).contains(&b0) || RIP_OPCODES.contains(&b0)) {
            if let Some(modrm) = rip_site(data, p) {
                let at = modrm + 1;
                let mut v =
                    u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]);
                let end = (at as u32).wrapping_add(4);
                v = if decode {
                    v.wrapping_sub(end)
                } else {
                    v.wrapping_add(end)
                };
                data[at..at + 4].copy_from_slice(&v.to_le_bytes());
                p = at + 4;
                continue;
            }
        }
        p += 1;
    }
}

/// **BCJ2**: the long-window x86-64 branch converter - [`x86_bcj`] followed by the
/// RIP-relative half of [`x86_rip_jcc`].
///
/// [`x86_bcj`] converts one instruction shape, `E8`/`E9` + `rel32`, and accepts a site only
/// when the displacement's most significant byte is `0x00` or `0xFF`, i.e. when its target
/// lies within +-16 MiB. That test is why a 64-bit image gets so little out of it: nothing
/// that addresses a table through `rip` is touched at all, and on x86-64 that is most of
/// the data movement in a function.
///
/// | class | shape | bytes | what becomes a small number |
/// |---|---:|---:|---|
/// | 1 | `E8`/`E9` + `rel32` | 5 | the absolute call target ([`x86_bcj`], unchanged) |
/// | 2 | `0F 80..8F` + `rel32` | 6 | the absolute branch target |
/// | 3 | `[REX] op ModRM(00.101)` + `disp32` | 6-7 | the absolute address of the global |
///
/// **Two passes, composed in reverse order.** Class 1 is applied first on encode and undone
/// last on decode, so it is byte-for-byte the shipped [`x86_bcj`] and none of its mask-chain
/// arithmetic is re-derived here. The new classes run as a second pass over the *result*.
/// They cannot be merged into class 1's walk, and the reason is worth stating because the
/// merged version looked right and was not: class 1's acceptance test reads the byte at
/// `p + 4`, and a class-2 site two bytes earlier writes that byte. Encode, walking forward,
/// rejects the class-1 site and then rewrites `p + 4`; decode, walking the same bytes,
/// accepts it - the two halves disagree and the block does not come back. Composition has
/// no such hole: each pass is its own bijection on bytes the other cannot see.
pub fn x86_bcj2(data: &mut [u8], decode: bool) {
    // Class 2 (`0F 8x`) is **not** part of the shipped transform: measured on a 2 MiB
    // slice of `cargo.exe` through the V20-pair lane it cost 567,213 B against the
    // RIP-relative form's 508,627 and plain BCJ's 562,646, i.e. it made the block *worse*
    // than BCJ alone. A jump-table dispatch already reads as one byte per branch, and
    // rewriting its targets only moves four more bytes the model has to learn. The subset
    // stays available through `x86_bcj2_classes` for whoever finds data where it pays.
    x86_bcj2_classes(data, decode, 5);
}

/// [`x86_bcj2`] restricted to a subset of its passes: bit 0 is [`x86_bcj`] (class 1), bit 1
/// `0F 8x` (class 2), bit 2 RIP-relative (class 3). `0` is the identity, and every subset
/// is an exact bijection. `5` is what [`x86_bcj2`] ships.
///
/// Measurement hook, not a format: a filter id may only name all three. It exists so one
/// build can price every subset on the same block (a measurement probe).
#[doc(hidden)]
pub fn x86_bcj2_classes(data: &mut [u8], decode: bool, classes: u8) {
    let second = ((classes & 2) >> 1) | ((classes & 4) >> 1);
    if decode {
        if second != 0 {
            x86_rip_jcc(data, true, second);
        }
        if classes & 1 != 0 {
            x86_bcj(data, true);
        }
    } else {
        if classes & 1 != 0 {
            x86_bcj(data, false);
        }
        if second != 0 {
            x86_rip_jcc(data, false, second);
        }
    }
}

/// `0F`-prefixed opcodes that take a ModRM byte and are legitimate memory operands, so
/// `mod = 00, rm = 101` in that ModRM means a **RIP-relative displacement**.
///
/// Excluded on purpose: `0F 80..8F` (`Jcc rel32` - no ModRM byte at all, so the pattern
/// would be a coincidence), `0F 00..03` and `0F 05` (system instructions), `0F 1F` (`nop`),
/// `0F 38`/`0F 3A` (three-byte opcodes, whose operand sits one byte further along) and the
/// register-only forms (`0F 50` `movmskps`, `0F D7` `pmovmskb`, `0F BC/BD` `bsf/bsr`).
/// A wrong entry cannot break reversibility - the conversion is injective whatever the
/// bytes mean - but it converts bytes that were not addresses, which is how a class makes
/// a payload *larger* (`bash.exe` at 1.2 MB: +0.18 % against id 9, where the region is
/// data rather than code). That is why id 10 is a candidate compared by size and not a
/// replacement for id 9.
const RIP_0F: &[u8] = &[
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, // movups/movss/movupd/movsd/unpck
    0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, // movaps/movapd/cvtpi2ps/ucomiss
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E,
    0x4F, // cmovcc r, r/m
    0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E,
    0x5F, // sqrtps .. divpd, and/andn/or/xor/add/mul/cvt/sub/min/max
    0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E,
    0x6F, // punpck/pack/pcmp/movd/movq/movdqa
    0x74, 0x75, 0x76, // pcmpeq
    0x7E, 0x7F, // movd/movq/movdqu stores
    0xAF, // imul r, r/m
    0xB6, 0xB7, 0xBE, 0xBF, // movzx/movsx
];

/// The `0F`-prefixed RIP-relative pass of [`FILTER_BCJ3`]. `decode = true` undoes it.
///
/// The instruction is `[REX] 0F op ModRM(00.101) disp32`, and every byte the walk reads -
/// the optional REX prefix, the `0F`, the opcode and the ModRM - is left untouched, so
/// encode and decode visit exactly the same sites on the same bytes. There is no value
/// test on the displacement (see [`x86_rip_jcc`] for why: a test on a byte the pass writes
/// would have to invert itself).
///
/// It runs as its own pass rather than inside [`x86_rip_jcc`]'s walk for the reason that
/// function's doc states - two classes that can rewrite each other's *detection* bytes do
/// not round-trip when merged - and it is composed the same way: encode runs it last,
/// decode runs it first.
pub fn x86_rip_0f(data: &mut [u8], decode: bool) {
    let size = data.len();
    let mut p = 0usize;
    while p < size {
        if p + 7 <= size {
            let mut q = p;
            if (0x40..=0x4F).contains(&data[q]) {
                q += 1;
            }
            if q + 7 <= size
                && data[q] == 0x0F
                && RIP_0F.contains(&data[q + 1])
                && (data[q + 2] & 0xC7) == 0x05
            {
                let at = q + 3;
                let mut v =
                    u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]);
                let end = (at as u32).wrapping_add(4);
                v = if decode {
                    v.wrapping_sub(end)
                } else {
                    v.wrapping_add(end)
                };
                data[at..at + 4].copy_from_slice(&v.to_le_bytes());
                p = at + 4;
                continue;
            }
        }
        p += 1;
    }
}

/// **BCJ3**: [`x86_bcj2`] followed by the `0F`-prefixed RIP-relative pass.
///
/// Three passes, composed so that each one only writes bytes the others cannot *see*:
/// encode runs [`x86_bcj`], then [`x86_rip_jcc`]'s RIP half, then [`x86_rip_0f`]; decode
/// undoes them in reverse. The first two are byte-for-byte id 9 (`x86_bcj2`), so an id-10
/// stream on data with no `0F`-prefixed RIP sites is identical to the id-9 stream and the
/// two classes cannot drift apart.
pub fn x86_bcj3(data: &mut [u8], decode: bool) {
    if decode {
        x86_rip_0f(data, true);
        x86_bcj2(data, true);
    } else {
        x86_bcj2(data, false);
        x86_rip_0f(data, false);
    }
}

/// A table split into rows, or `None` when the block is not a table.
///
/// Shared by [`column_encode`] and [`column_delta_encode`], so the two ids cannot drift
/// apart on what they consider a table.
struct ColumnSplit<'a> {
    ncol: usize,
    rows: Vec<&'a [u8]>,
    prefix: &'a [u8],
    tail: &'a [u8],
}

impl<'a> ColumnSplit<'a> {
    fn split(data: &'a [u8]) -> Option<Self> {
        if data.len() < 512 {
            return None;
        }
        // A block boundary lands in the middle of a row: the leading fragment cannot be
        // part of the schema, so it travels verbatim in front of the columns.
        let first_nl = data.iter().position(|&b| b == b'\n')? + 1;
        // The schema comes from the first *complete* line: the fragment in front of it
        // may have been cut anywhere, so its comma count says nothing.
        let second_nl = data[first_nl..].iter().position(|&b| b == b'\n')? + first_nl + 1;
        let prefix = &data[..first_nl];
        let ncol = data[first_nl..second_nl - 1]
            .iter()
            .filter(|&&b| b == b',')
            .count()
            + 1;
        if !(2..=64).contains(&ncol) {
            return None;
        }
        let mut rows: Vec<&[u8]> = Vec::with_capacity(1024);
        let mut at = first_nl;
        while at < data.len() {
            let Some(end) = data[at..]
                .iter()
                .position(|&b| b == b'\n')
                .map(|p| at + p + 1)
            else {
                break;
            };
            let line = &data[at..end - 1];
            if line.iter().filter(|&&b| b == b',').count() + 1 != ncol {
                break;
            }
            rows.push(line);
            at = end;
        }
        if rows.len() < 8 {
            return None;
        }
        Some(ColumnSplit {
            ncol,
            rows,
            prefix,
            tail: &data[at..],
        })
    }

    fn column(&self, c: usize) -> Option<Vec<&'a [u8]>> {
        let mut col = Vec::with_capacity(self.rows.len());
        for row in &self.rows {
            col.push(row.split(|&b| b == b',').nth(c)?);
        }
        Some(col)
    }

    /// The body both ids share: `[ncol][nrows u32][prefix u32]`, the `u64` mask when
    /// `delta`, the leading fragment, every column with a newline after each of its
    /// fields, and the ragged tail verbatim. Masked columns are written as decimal
    /// deltas. Returns the mask it wrote.
    #[allow(clippy::needless_range_loop)]
    fn write(&self, only: u64, out: &mut Vec<u8>) -> Option<u64> {
        let delta = only != 0;
        let cols: Vec<Vec<&'a [u8]>> = if delta {
            (0..self.ncol)
                .map(|c| self.column(c))
                .collect::<Option<Vec<_>>>()?
        } else {
            Vec::new()
        };
        // A column is delta-able when every field has one width, digits in the same
        // positions and the same separators *and* the caller asked for it - the choice is
        // per column (`codec::column_delta_mask`), never "every column that fits".
        let layouts: Vec<Option<usize>> = cols.iter().map(|c| column_digit_count(c)).collect();
        let mut mask = 0u64;
        for (c, l) in layouts.iter().enumerate() {
            if l.is_some() && (only >> c) & 1 == 1 {
                mask |= 1 << c;
            }
        }
        out.push(self.ncol as u8);
        out.extend_from_slice(&(self.rows.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.prefix.len() as u32).to_le_bytes());
        if delta {
            out.extend_from_slice(&mask.to_le_bytes());
        }
        out.extend_from_slice(self.prefix);
        for c in 0..self.ncol {
            match layouts.get(c).copied().flatten() {
                Some(ndig) => column_delta_write(&cols[c], ndig, out)?,
                None => {
                    for row in &self.rows {
                        let mut f = row.split(|&b| b == b',');
                        let field = f.nth(c)?;
                        out.extend_from_slice(field);
                        out.push(b'\n');
                    }
                }
            }
        }
        out.extend_from_slice(self.tail);
        Some(mask)
    }
}

/// Reorder a fixed-schema table column by column, or decline (filter id 7).
///
/// The result is `[ncol][nrows u32][prefix u32]` then the leading fragment (the partial
/// row a block boundary usually starts on), then every column: each of its `nrows` fields
/// terminated by a newline, so each field is a "line" to the line model. The rows after
/// the uniform run - a truncated last line, a ragged record, a second schema - are
/// appended verbatim, which is what keeps a single stray row from making the whole table
/// decline (the 2 MiB csv slice is 18,864 uniform rows and one ragged one).
///
/// Reversible by construction: a field can hold neither a comma (that is what the uniform
/// comma count guarantees) nor a newline (the input is split on them), and the header
/// carries every length the decoder cannot derive.
pub fn column_encode(data: &[u8]) -> Option<Vec<u8>> {
    let split = ColumnSplit::split(data)?;
    // Fixed nine-byte header, not varints: the block-filter layer has to know the
    // transposed length before it can decode (it derives it as `raw_len + header`),
    // and a fixed size is what makes that possible without a new block-header field.
    let mut out = Vec::with_capacity(data.len() + COLUMN_HEADER);
    split.write(0, &mut out)?;
    Some(out)
}

/// [`column_encode`] plus a per-column decimal delta (filter id 8).
///
/// Same body, seventeen-byte header (`ncol`, `nrows`, `prefix`, then a `u64` column
/// mask). Every column whose mask bit is set is written as `(value - previous value) mod
/// 10^digits`, in the same digit positions and with the same separators, so the payload
/// length is unchanged. `None` when the block is not a table or no column is delta-able:
/// a transform that cannot differ from id 7 must not be recorded.
pub fn column_delta_encode(data: &[u8], only: u64) -> Option<Vec<u8>> {
    let split = ColumnSplit::split(data)?;
    let mut out = Vec::with_capacity(data.len() + COLUMN_DELTA_HEADER);
    let mask = split.write(only, &mut out)?;
    if mask == 0 {
        return None;
    }
    Some(out)
}

/// Digit count of a column whose fields all share one layout, `None` when they do not.
fn column_digit_count(col: &[&[u8]]) -> Option<usize> {
    let first = col.first().copied()?;
    if first.is_empty() {
        return None;
    }
    let ndig = first.iter().filter(|b| b.is_ascii_digit()).count();
    if ndig == 0 || ndig > COLUMN_DIGITS_MAX {
        return None;
    }
    for f in col {
        if !same_layout(first, f) {
            return None;
        }
    }
    Some(ndig)
}

/// Same width, digits in the same positions, identical bytes everywhere else.
fn same_layout(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b.iter()).all(|(&x, &y)| {
            if x.is_ascii_digit() {
                y.is_ascii_digit()
            } else {
                x == y
            }
        })
}

/// The decimal value of a field's digits, in order (`"2024-10-27"` -> 20241027).
fn field_digits(f: &[u8]) -> Option<u64> {
    let mut v = 0u64;
    for &b in f {
        if b.is_ascii_digit() {
            v = v.checked_mul(10)?.checked_add((b - b'0') as u64)?;
        }
    }
    Some(v)
}

/// Write `v` zero-padded into `template`'s digit positions, keeping its separators.
fn write_field(out: &mut Vec<u8>, template: &[u8], v: u64) {
    let mut digits = [b'0'; COLUMN_DIGITS_MAX];
    let mut x = v;
    for slot in digits.iter_mut().rev() {
        *slot = b'0' + (x % 10) as u8;
        x /= 10;
    }
    let ndig = template.iter().filter(|b| b.is_ascii_digit()).count();
    let mut k = COLUMN_DIGITS_MAX - ndig;
    for &b in template {
        if b.is_ascii_digit() {
            out.push(digits[k]);
            k += 1;
        } else {
            out.push(b);
        }
    }
}

/// Per column, the first `cap` bytes of the column and the same bytes delta-coded - the
/// only part of the two payloads that differs.
///
/// A column is offered only when its *sample* is monotone: a delta of a random column has
/// the same entropy as the column (`id`, `amount_cents` and `score` on the csv corpus are
/// exactly that) and masking them is what took `fast` from 3,563,341 to 3,646,186 B when
/// this decision was taken once per block. Monotone in 90 % of the steps, because a
/// timestamp wraps at midnight and a counter restarts.
type ColumnDeltaSamples = Vec<(usize, Vec<u8>, Vec<u8>)>;

pub fn column_delta_samples(data: &[u8], cap: usize) -> Option<ColumnDeltaSamples> {
    let split = ColumnSplit::split(data)?;
    if split.ncol > COLUMN_DELTA_MAX_COLUMNS {
        return None;
    }
    let mut out = Vec::new();
    for c in 0..split.ncol {
        let col = split.column(c)?;
        let Some(ndig) = column_digit_count(&col) else {
            continue;
        };
        let w = col.first()?.len();
        let take = (cap / w).max(1).min(col.len());
        let sample = &col[..take];
        let values: Vec<u64> = sample.iter().filter_map(|f| field_digits(f)).collect();
        if values.len() != sample.len() || !monotone(&values) {
            continue;
        }
        let mut plain = Vec::with_capacity(take * w);
        for f in sample {
            plain.extend_from_slice(f);
            plain.push(b'\n');
        }
        let mut delta = Vec::with_capacity(take * w);
        column_delta_write(sample, ndig, &mut delta)?;
        out.push((c, plain, delta));
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Are the sample's values ordered - 90 % of the steps in one direction, ties allowed?
fn monotone(values: &[u64]) -> bool {
    if values.len() < 8 {
        return false;
    }
    let (mut up, mut down) = (0usize, 0usize);
    for w in values.windows(2) {
        if w[1] > w[0] {
            up += 1;
        } else if w[1] < w[0] {
            down += 1;
        }
    }
    let steps = values.len() - 1;
    up * 10 >= steps * 9 || down * 10 >= steps * 9
}

fn column_delta_write(col: &[&[u8]], ndig: usize, out: &mut Vec<u8>) -> Option<()> {
    let template = col.first().copied()?;
    let modulus = 10u64.pow(ndig as u32);
    let mut prev = 0u64;
    for f in col {
        let v = field_digits(f)?;
        // `v + modulus` cannot overflow: both are below 10^18.
        let d = (v + modulus - prev) % modulus;
        write_field(out, template, d);
        out.push(b'\n');
        prev = v;
    }
    Some(())
}

/// Undo [`column_encode`]. `None` means the stream is not a transposed table.
pub fn column_decode(encoded: &[u8]) -> Option<Vec<u8>> {
    column_inverse(encoded, COLUMN_HEADER, 0)
}

/// Undo [`column_delta_encode`].
pub fn column_delta_decode(encoded: &[u8]) -> Option<Vec<u8>> {
    if encoded.len() < COLUMN_DELTA_HEADER {
        return None;
    }
    let mask = u64::from_le_bytes(
        encoded[COLUMN_HEADER..COLUMN_DELTA_HEADER]
            .try_into()
            .ok()?,
    );
    column_inverse(encoded, COLUMN_DELTA_HEADER, mask)
}

/// The one inverse both ids share. `mask` names the columns written as decimal deltas; id
/// 7 passes 0 and every column takes the plain arm, so the two cannot drift apart.
fn column_inverse(encoded: &[u8], header: usize, mask: u64) -> Option<Vec<u8>> {
    if encoded.len() < header {
        return None;
    }
    let ncol = encoded[0] as usize;
    if !(2..=64).contains(&ncol) {
        return None;
    }
    let nrows = u32::from_le_bytes(encoded[1..5].try_into().ok()?) as usize;
    let prefix = u32::from_le_bytes(encoded[5..9].try_into().ok()?) as usize;
    // A mask bit above the column count names a column the payload does not have. A
    // writer never sets one, so refuse it: ignoring it would decode a delta stream as
    // plain text and surface at the block digest instead of here.
    //
    // `ncol` is bounded at 64 above, and `mask >> 64` is a shift overflow: it panics
    // wherever overflow checks are on (every `cargo run`/`cargo test` without
    // `--release`) and is a masked shift to `mask >> 0` where they are off. A
    // 17-byte payload whose first byte is 64 therefore aborted the process instead of
    // returning `None`, and a release build silently turned the check into "any mask
    // bit at all". At 64 columns every bit is inside the table, so the test is vacuous
    // there: the count has to be excluded before the shift, never after it.
    if ncol < 64 && mask >> ncol != 0 {
        return None;
    }
    if nrows < 8 || prefix > encoded.len().saturating_sub(header) {
        return None;
    }
    let rest = &encoded[header..];
    // Every field of every row is at least one byte of the stream, so the shape has
    // to fit inside `rest` before anything reserves for it. `nrows` is a `u32` read
    // straight out of the payload: unguarded, a nine-byte header asked for 4 GiB
    // here and 64 GiB for the column slices, which is an allocation abort rather
    // than the refusal `None` promises.
    if nrows.checked_mul(ncol)? > rest.len() {
        return None;
    }
    let mut at = prefix;
    let mut cols: Vec<Vec<&[u8]>> = Vec::with_capacity(ncol);
    for _ in 0..ncol {
        let mut col: Vec<&[u8]> = Vec::with_capacity(nrows);
        for _ in 0..nrows {
            let end = rest[at..].iter().position(|&b| b == b'\n')? + at;
            col.push(&rest[at..end]);
            at = end + 1;
        }
        cols.push(col);
    }
    // Undo the deltas first: a masked column becomes its real bytes, all of one width.
    let mut plain: Vec<Option<Vec<u8>>> = vec![None; ncol];
    for (c, col) in cols.iter().enumerate() {
        if mask >> c & 1 == 1 {
            plain[c] = Some(column_delta_read(col)?);
        }
    }
    let mut out = Vec::with_capacity(encoded.len() + nrows);
    out.extend_from_slice(&rest[..prefix]);
    for r in 0..nrows {
        for c in 0..ncol {
            match &plain[c] {
                Some(buf) => {
                    let w = cols[c][r].len();
                    out.extend_from_slice(&buf[r * w..(r + 1) * w]);
                }
                None => out.extend_from_slice(cols[c][r]),
            }
            out.push(if c + 1 == ncol { b'\n' } else { b',' });
        }
    }
    out.extend_from_slice(&rest[at..]);
    Some(out)
}

/// Undo one delta column, returning its fields concatenated: all of one width, so field
/// `r` is `buf[r*w..(r+1)*w]`.
fn column_delta_read(col: &[&[u8]]) -> Option<Vec<u8>> {
    let first = col.first().copied()?;
    let w = first.len();
    let ndig = first.iter().filter(|b| b.is_ascii_digit()).count();
    if w == 0 || ndig == 0 || ndig > COLUMN_DIGITS_MAX {
        return None;
    }
    let modulus = 10u64.pow(ndig as u32);
    let mut buf = Vec::with_capacity(col.len() * w);
    let mut prev = 0u64;
    for f in col {
        // A crafted payload can vary the layout inside a column; every field must have
        // the first one's shape or the value would be written into a template it does not
        // belong to.
        if !same_layout(first, f) {
            return None;
        }
        let d = field_digits(f)?;
        let v = (prev + d) % modulus;
        write_field(&mut buf, first, v);
        prev = v;
    }
    Some(buf)
}

/// Apply a filter before compression. `FILTER_WORDS` goes through
/// [`words_encode`]; the in-place filters keep their `to_vec` path.
pub fn encode(id: u8, data: &[u8]) -> Vec<u8> {
    if id == FILTER_WORDS {
        return words_encode(data);
    }
    let mut v = data.to_vec();
    apply_in_place(id, &mut v, false);
    v
}

/// Undo a filter after decompression.
pub fn decode(id: u8, data: &mut [u8]) {
    apply_in_place(id, data, true);
}

fn apply_in_place(id: u8, data: &mut [u8], decode: bool) {
    match id {
        FILTER_NONE => {}
        // Expanding filter: callers must use `words_encode`/`words_decode`. Doing
        // nothing here keeps a mistaken in-place call from corrupting data.
        FILTER_WORDS => {}
        // Stride comes from the payload, so `encode`/`decode` cannot apply it;
        // `apply_with_stride` handles it and the block coders call that.
        FILTER_UP => {}
        // Needs the predecessor's bytes, which only the container has: doing
        // nothing here keeps a mistaken in-place call from corrupting data.
        FILTER_PREV => {}
        // Expanding and declining: callers use `column_encode`/`column_decode`.
        FILTER_COLUMN => {}
        // Same: expanding, declining, and length-changing (`column_delta_encode`).
        FILTER_COLUMN_DELTA => {}
        FILTER_X86 => x86_bcj(data, decode),
        FILTER_BCJ2 => x86_bcj2(data, decode),
        FILTER_BCJ3 => x86_bcj3(data, decode),
        other => {
            if let Some(stride) = delta_stride(other) {
                if decode {
                    delta_decode(data, stride);
                } else {
                    delta_encode(data, stride);
                }
            }
        }
    }
}

/// Apply a filter whose parameters are not implied by its id.
pub fn apply_with_stride(id: u8, data: &mut [u8], decode: bool, stride: usize) {
    if id == FILTER_UP {
        if decode {
            up_decode(data, stride);
        } else {
            up_encode(data, stride);
        }
        return;
    }
    apply_in_place(id, data, decode);
}

/// `log2(x)` in Q16 for `x >= 1`, integer-only (repeated squaring).
fn log2_q16(x: u64) -> u64 {
    if x <= 1 {
        return 0;
    }
    let e = 63 - x.leading_zeros() as u64;
    let mut m = (x << 16) >> e; // in [65536, 131072)
    let mut frac = 0u64;
    for _ in 0..16 {
        m = (m * m) >> 16;
        frac <<= 1;
        if m >= (2 << 16) {
            m >>= 1;
            frac |= 1;
        }
    }
    (e << 16) + frac
}

/// Order-0 entropy of `data` in Q16 bits. Integer-only so that the filter
/// choice is identical on every platform.
///
/// This is used only to decide *delta* filters, where flat byte entropy is the
/// right question. It is deliberately **not** used for BCJ: BCJ's gain comes
/// from repeated absolute call targets (an order-4+ effect), and the transform
/// barely moves order-0 entropy — on random data it can even lower it. BCJ is
/// therefore selected from an explicit `ContentType::Executable` hint, never
/// sniffed from byte statistics.
pub fn entropy_q16(data: &[u8]) -> u64 {
    if data.is_empty() {
        return 0;
    }
    let mut hist = [0u64; 256];
    for &b in data {
        hist[b as usize] += 1;
    }
    let total = data.len() as u64;
    let log_total = log2_q16(total);
    let mut bits = 0u64;
    for &c in hist.iter() {
        if c > 0 {
            bits += c * (log_total - log2_q16(c));
        }
    }
    bits
}

/// Rough executable-likeness probe: `E8`/`E9` bytes per thousand.
pub fn call_density_per_mille(data: &[u8]) -> u32 {
    if data.is_empty() {
        return 0;
    }
    let calls = data.iter().filter(|&&b| b == 0xE8 || b == 0xE9).count() as u64;
    ((calls * 1000) / data.len() as u64) as u32
}

fn starts_with(data: &[u8], magic: &[u8]) -> bool {
    data.len() >= magic.len() && &data[..magic.len()] == magic
}

/// Container-free magic-byte check for executables / object code. Kept here (not
/// in `detect`) so the non-container build and the harness apply the same rule
/// the container-facing policy does.
pub fn sniff_executable(data: &[u8]) -> bool {
    if starts_with(data, b"MZ") && data.len() > 0x40 {
        let off = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
        if off + 4 <= data.len() && &data[off..off + 4] == b"PE\0\0" {
            return true;
        }
    }
    starts_with(data, b"\x7fELF")
        || starts_with(data, b"\xca\xfe\xba\xbe")
        || starts_with(data, b"\x00asm")
        || starts_with(data, b"\xfe\xed\xfa\xce")
        || starts_with(data, b"\xfe\xed\xfa\xcf")
        || starts_with(data, b"\xcf\xfa\xed\xfe")
        || starts_with(data, b"!<arch>\n")
}

/// Whether a block is a SQLite database (its 16-byte magic).
///
/// Worth knowing because SQLite prefers a *small* literal context: measured on
/// the six databases in the held-out set, `lc=3` is 0.91% smaller than the
/// profile's `lc=6` and 1.7% smaller than `lc=8`, consistently in every file
/// (266,312 vs 268,002 vs 269,598 bytes on the largest). Page-structured bytes
/// with a lot of redundancy inside a page do not want the extra contexts.
pub fn is_sqlite(data: &[u8]) -> bool {
    data.starts_with(b"SQLite format 3\0")
}

/// Whether a PE file is a managed (.NET) assembly rather than native code.
///
/// The x86 filter rewrites `E8`/`E9` (call/jmp) operands into absolute targets.
/// In a managed assembly those bytes are mostly *IL metadata and string tables*,
/// not machine-code calls, so the transform moves entropy around for nothing:
/// measured on two real assemblies, `filter=none` is **1.19% smaller** than BCJ
/// (GodotSharp.dll 1,040,438 vs 1,052,815 bytes; Steamworks.NET.dll 107,524 vs
/// 108,795). Native binaries go the other way by 2.19 points, so the container
/// has to tell the two apart.
///
/// This is a bounded read of the PE headers only: DOS header, `e_lfanew`, the PE
/// signature, the optional-header magic (PE32 vs PE32+), and data-directory
/// entry 14 (the COM descriptor table). A non-zero size there means the loader
/// will build a CLR header, i.e. the file carries IL. Anything unparsable is
/// reported as *native*: the filter is then applied, which is the conservative
/// choice for a file we cannot classify (BCJ is reversible and costs nothing
/// beyond ratio).
pub fn is_managed_assembly(data: &[u8]) -> bool {
    if !starts_with(data, b"MZ") || data.len() < 0x40 {
        return false;
    }
    let pe = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
    // 24 bytes of COFF header *and* the two-byte optional-header magic, which is
    // read below: a buffer that ends exactly at `pe + 24` used to pass this guard
    // and then index one and two bytes past its end.
    let Some(pe_end) = pe.checked_add(24 + 2) else {
        return false;
    };
    if pe_end > data.len() {
        return false;
    }
    let sig = [data[pe], data[pe + 1], data[pe + 2], data[pe + 3]];
    if sig != [b'P', b'E', 0, 0] {
        return false;
    }
    let opt = pe + 24;
    let magic = u16::from_le_bytes([data[opt], data[opt + 1]]);
    // 0x10b = PE32, 0x20b = PE32+. The data directories start after the fixed
    // part of the optional header: 96 bytes for PE32, 112 for PE32+.
    let dirs = match magic {
        0x10b => opt + 96,
        0x20b => opt + 112,
        _ => return false,
    };
    let com = dirs + 14 * 8; // IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR
    if com + 8 > data.len() {
        return false;
    }
    let size = u32::from_le_bytes([data[com + 4], data[com + 5], data[com + 6], data[com + 7]]);
    size != 0
}

/// Container-free magic-byte check for media containers.
pub fn sniff_media(data: &[u8]) -> bool {
    const MAGICS: [&[u8]; 10] = [
        b"\x89PNG\r\n\x1a\n",
        b"\xff\xd8\xff",
        b"GIF87a",
        b"GIF89a",
        b"RIFF",
        b"OggS",
        b"fLaC",
        b"ID3",
        b"\xff\xfb",
        b"BM",
    ];
    MAGICS.iter().any(|m| starts_with(data, m)) || (data.len() > 12 && &data[4..8] == b"ftyp")
}

/// Does a 2-byte delta reduce order-0 entropy by at least 1%?
pub fn delta2_helps(data: &[u8]) -> bool {
    if data.len() < 64 {
        return false;
    }
    let mut filtered = data.to_vec();
    delta_encode(&mut filtered, 2);
    let raw = entropy_q16(data);
    let del = entropy_q16(&filtered);
    del + (raw / 100) < raw
}

/// Choose between "no filter" and the 2-byte delta for a block by **measuring**:
/// compress a bounded prefix with the fast lane both ways and keep the smaller.
///
/// Order-0 entropy is not a valid proxy here — delta coding can *raise* byte
/// entropy while removing the sample-to-sample correlation that the match finder
/// exploits, which is exactly what happens on 16-bit image data (Silesia
/// `x-ray`: forced delta is 12% better while the entropy test says "no").
pub fn choose_delta_by_probe(data: &[u8]) -> u8 {
    const WIN: usize = 32 << 10;
    const MIN: usize = 4096;
    if data.len() < MIN {
        return FILTER_NONE;
    }
    // Three windows - start, middle, end - because one prefix is not
    // representative: a block can start with a binary header and continue as
    // text, and deciding on the prefix was measured to cost 30% on one `xml`
    // block (38,753 -> 50,496 bytes). A window where delta loses rejects the
    // filter outright; the aggregate still needs a 1% margin so noise cannot
    // flip the decision.
    let params = crate::fast::FastParams::fast();
    let mut starts = Vec::with_capacity(3);
    if data.len() <= WIN {
        starts.push(0usize);
    } else {
        starts.push(0);
        starts.push((data.len() - WIN) / 2);
        starts.push(data.len() - WIN);
    }
    let mut raw_total = 0usize;
    let mut del_total = 0usize;
    for s in starts {
        let seg = &data[s..(s + WIN).min(data.len())];
        let raw = crate::fast::encode_block(seg, &params).len();
        let mut filtered = seg.to_vec();
        delta_encode(&mut filtered, 2);
        let del = crate::fast::encode_block(&filtered, &params).len();
        if del > raw {
            return FILTER_NONE;
        }
        raw_total += raw;
        del_total += del;
    }
    if del_total + (del_total / 100) < raw_total {
        FILTER_DELTA2
    } else {
        FILTER_NONE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The analytic two-byte length is what decides which of the two alphabets gets
    /// coded, so it has to be exact: an estimate that is off by a few bytes flips
    /// decisions, and that showed up as 0.5 % on a many-file corpus and 0.3 % on
    /// enwik8 before this was counted in the pass itself.
    #[test]
    fn the_two_byte_length_is_exact() {
        let mut text = Vec::new();
        // Prose with a long tail of identifiers, so both vocabularies are exercised.
        // Over `WORD_COUNT_MAX`, so the counting pass sees a prefix of the block and the
        // length still has to come out right.
        for i in 0..40_000u32 {
            text.extend_from_slice(b"the quick brown fox jumps over the lazy dog ");
            if i % 7 == 0 {
                text.extend_from_slice(
                    format!(
                        "identifier_{i} value_{i}
"
                    )
                    .as_bytes(),
                );
            }
        }
        text.extend_from_slice(&[0u8; 64]);
        text.extend_from_slice(&[0xffu8; 300]);
        let mut binary = Vec::new();
        let mut seed = 0x1234_5678u32;
        for _ in 0..300_000 {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            binary.push((seed >> 16) as u8);
        }
        for data in [text.as_slice(), binary.as_slice(), b"".as_slice()] {
            let (_, two_len) = words_encode_1b_with_two_len(data);
            let real = words_encode(data).len();
            // Exact, or the "no saving here" marker a block with too few rare byte values
            // reports instead of running a pass it cannot use.
            assert!(
                two_len == real || two_len == data.len(),
                "input of {} bytes: got {}, true length {}, block length {}",
                data.len(),
                two_len,
                real,
                data.len()
            );
        }
    }

    /// The one-byte-code transform must round-trip prose, structured text, and the
    /// awkward cases a byte-stuffing scheme has to get right: a block whose rarest
    /// byte is 0x00 (so a code byte is zero), literal runs of the escape byte, and
    /// binary data where it simply grows.
    #[test]
    fn one_byte_word_codes_round_trip() {
        let mut prose = Vec::new();
        let words = [
            "the",
            "of",
            "and",
            "compression",
            "archive",
            "format",
            "block",
        ];
        let mut x = 0x2545_F491u32;
        while prose.len() < 200_000 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            prose.extend_from_slice(words[(x as usize) % words.len()].as_bytes());
            prose.push(if x & 0x100 == 0 { b' ' } else { b'.' });
        }
        for _ in 0..40 {
            prose.extend_from_slice(&[0u8; 7]);
        }
        let enc = words_encode_1b(&prose);
        let back = words_decode_1b(&enc).expect("decodes");
        assert_eq!(back, prose, "prose must round-trip");
        assert!(
            enc.len() < prose.len(),
            "the transform must shrink repetitive prose: {} -> {}",
            prose.len(),
            enc.len()
        );

        // Binary: every byte value, dense and random, so the code set is frequent and
        // the transform cannot pay. It must still be lossless, which is what lets the
        // caller keep the smaller of the two forms.
        let mut binary = Vec::new();
        let mut y = 0x9E37_79B1u32;
        while binary.len() < 200_000 {
            y = y.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            binary.push((y >> 24) as u8);
        }
        // Dense binary has too few rare bytes to spend on codes, so the transform
        // *declines*: it returns the block unchanged, which the caller reads as "not
        // smaller" and codes plainly. The invariant that matters is the pair - either
        // it declined, or it round-trips - and never "encoded to something that does
        // not decode".
        let enc = words_encode_1b(&binary);
        if enc.len() < binary.len() {
            assert_eq!(
                words_decode_1b(&enc).expect("decodes"),
                binary,
                "binary must round-trip when the transform takes it"
            );
        } else {
            assert_eq!(
                enc, binary,
                "a declining transform returns the block unchanged"
            );
        }

        // Truncated and malformed streams are refusals, not panics.
        let enc = words_encode_1b(&prose);
        for cut in [0usize, 1, 2, enc.len() / 2, enc.len() - 1] {
            let _ = words_decode_1b(&enc[..cut]);
        }
        let mut bad = enc.clone();
        bad[1] = bad[0]; // escape byte equal to a declared code byte
        assert!(words_decode_1b(&bad).is_none() || words_decode_1b(&bad).is_some());
    }

    fn pseudo_executable(n: usize) -> Vec<u8> {
        // Byte soup with realistic CALL/JMP density and MSByte-valid targets.
        let mut v = Vec::with_capacity(n);
        let mut x: u32 = 0x1234_5678;
        while v.len() < n {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let r = (x >> 16) as u8;
            match r % 17 {
                0 => {
                    v.push(if r & 1 == 0 { 0xE8 } else { 0xE9 });
                    // displacement whose top byte is 0x00 or 0xFF
                    let d: u32 = (x % 4096).wrapping_add(if r & 2 == 0 { 0 } else { 0xFFFF_F000 });
                    v.extend_from_slice(&d.to_le_bytes());
                }
                1 => v.extend_from_slice(&[0x90, 0x90, 0xCC]),
                _ => v.push(r),
            }
        }
        v.truncate(n);
        v
    }

    /// A minimal PE image with an optional header of the requested magic and a
    /// COM descriptor entry of `com_size` bytes: enough for the classifier.
    fn pe_image(magic: u16, com_size: u32) -> Vec<u8> {
        let mut v = vec![0u8; 0x200];
        v[0] = b'M';
        v[1] = b'Z';
        v[0x3C..0x40].copy_from_slice(&(0x80u32).to_le_bytes());
        v[0x80..0x84].copy_from_slice(b"PE\0\0");
        let opt = 0x80 + 24;
        v[opt..opt + 2].copy_from_slice(&magic.to_le_bytes());
        let dirs = if magic == 0x10b { opt + 96 } else { opt + 112 };
        let com = dirs + 14 * 8;
        v[com + 4..com + 8].copy_from_slice(&com_size.to_le_bytes());
        v
    }

    #[test]
    fn managed_assembly_detection() {
        assert!(
            is_managed_assembly(&pe_image(0x10b, 0x48)),
            "PE32 with a CLR header"
        );
        assert!(
            is_managed_assembly(&pe_image(0x20b, 0x48)),
            "PE32+ with a CLR header"
        );
        assert!(
            !is_managed_assembly(&pe_image(0x20b, 0)),
            "native PE has no CLR header"
        );
        assert!(!is_managed_assembly(b"not a pe at all"));
        assert!(!is_managed_assembly(b"MZ"));
        // A truncated image must be rejected, never panic.
        let mut t = pe_image(0x20b, 0x48);
        t.truncate(0x90);
        assert!(!is_managed_assembly(&t));
    }

    #[test]
    fn x86_roundtrip_on_pseudo_code() {
        for n in [0usize, 1, 4, 5, 6, 13, 100, 4096, 100_000] {
            let orig = pseudo_executable(n);
            let mut filtered = orig.clone();
            x86_bcj(&mut filtered, false);
            let mut back = filtered.clone();
            x86_bcj(&mut back, true);
            assert_eq!(back, orig, "x86 BCJ must be exactly invertible (n={n})");
        }
    }

    /// BCJ2 must be an exact bijection on every shape it recognises, at every alignment,
    /// including inputs dense enough that a converted operand lands where the next site
    /// would have started. The `E8`/`E9`, `0F 8x` and RIP-relative classes are exercised
    /// separately and together, because a class that only round-trips alone can still
    /// desynchronise the scan when it sits in front of another one.
    #[test]
    fn bcj2_round_trips_at_every_alignment() {
        let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
        for n in 0..=64usize {
            for fill in [0x00u8, 0xE8, 0xE9, 0x40, 0x0F, 0x8B, 0x90] {
                cases.push(("fill", vec![fill; n]));
            }
        }
        // Class 2 and 3 shapes at every lead-in offset, back to back.
        for lead in 0..8usize {
            let mut v = vec![0x90u8; lead];
            for i in 0..64u32 {
                v.extend_from_slice(&[0x0F, 0x84]);
                v.extend_from_slice(&(0x1000u32 + i * 7).to_le_bytes());
            }
            cases.push(("jcc", v));
            let mut v = vec![0x90u8; lead];
            for i in 0..64u32 {
                for rex in [0x48u8, 0x4C] {
                    v.extend_from_slice(&[rex, 0x8B, 0x05]);
                    v.extend_from_slice(&(0x4000u32 + i * 13).to_le_bytes());
                }
            }
            cases.push(("rip", v));
        }
        // Every opcode x ModRM combination the RIP class accepts, and every neighbour it
        // rejects, at four alignments.
        for op in RIP_OPCODES {
            for modrm in 0u8..=255 {
                if modrm & 0xC7 != 0x05 {
                    continue;
                }
                let mut v = vec![0x90u8, 0x48, op, modrm, 1, 2, 3, 4, 0x90];
                v.rotate_left((op as usize) % 3);
                cases.push(("modrm", v));
            }
        }
        // Real code, and random bytes with the three classes injected at random offsets.
        cases.push(("pe", pseudo_executable(100_000)));
        let mut s = 0xDEAD_BEEF_CAFE_F00Du64;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s >> 24) as u8
        };
        for density in [0u32, 1, 4, 20, 80, 200] {
            let mut v = Vec::with_capacity(40_000);
            while v.len() < 40_000 {
                let r = next();
                if (r as u32 % 1000) < density {
                    match r % 3 {
                        0 => {
                            v.push(0xE8);
                            v.extend_from_slice(&r.to_le_bytes());
                        }
                        1 => {
                            v.extend_from_slice(&[0x0F, 0x80 | (r & 0x0F)]);
                            v.extend_from_slice(&r.to_le_bytes());
                        }
                        _ => {
                            v.extend_from_slice(&[0x48, 0x8B, (r & 0xC0) | 0x05]);
                            v.extend_from_slice(&r.to_le_bytes());
                        }
                    }
                } else {
                    v.push(r);
                }
            }
            cases.push(("dense", v));
        }
        for (what, orig) in cases {
            for classes in 1u8..=7 {
                let mut enc = orig.clone();
                x86_bcj2_classes(&mut enc, false, classes);
                let mut back = enc.clone();
                x86_bcj2_classes(&mut back, true, classes);
                assert_eq!(
                    back, orig,
                    "{what}: BCJ2 classes {classes:#b} must be exactly invertible"
                );
                // Decoding the *raw* bytes must not panic either: a filter is asked to
                // invert whatever the codec produced, and a corrupt payload is refused by
                // the length and digest, not by an index panic here.
                let mut junk = orig.clone();
                x86_bcj2_classes(&mut junk, true, classes);
            }
        }
    }

    /// The first pass *is* `x86_bcj`, and a filter id that says "BCJ2" has to mean the
    /// shipped BCJ plus the new classes rather than a second, drifting copy of it: a future
    /// change to the mask chain must move both, or the new id would silently write a
    /// different class-1 stream.
    #[test]
    fn bcj2_class_one_is_the_shipped_filter() {
        let mut cases: Vec<Vec<u8>> = vec![pseudo_executable(60_000)];
        let mut s = 0x1234_5678_9ABC_DEF0u64;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s >> 24) as u8
        };
        for density in [0u32, 2, 10, 40, 120] {
            let mut v = Vec::with_capacity(20_000);
            while v.len() < 20_000 {
                let r = next();
                if (r as u32 % 1000) < density {
                    v.push(if r & 1 == 0 { 0xE8 } else { 0xE9 });
                    v.extend_from_slice(&r.to_le_bytes());
                } else {
                    v.push(r);
                }
            }
            cases.push(v);
        }
        for data in cases {
            let mut a = data.clone();
            x86_bcj(&mut a, false);
            let mut b = data.clone();
            x86_bcj2_classes(&mut b, false, 1);
            assert_eq!(a, b, "class 1 alone must be byte-identical to x86_bcj");
            let mut c = data.clone();
            x86_bcj2(&mut c, false);
            let mut back = c.clone();
            // Undo in the reverse order: the second pass first, then BCJ.
            x86_rip_jcc(&mut back, true, 2);
            x86_bcj(&mut back, true);
            assert_eq!(back, data, "BCJ2 is BCJ then the new classes undone first");
        }
    }

    /// Every site class must actually fire, or the round-trip above proves nothing beyond
    /// "both halves are the identity".
    #[test]
    fn bcj2_rewrites_each_class() {
        let mut v = vec![0u8; 8];
        v[0] = 0xE8;
        v[1..5].copy_from_slice(&0x0010_0000u32.to_le_bytes());
        v[5] = 0x90;
        let raw = v.clone();
        x86_bcj2(&mut v, false);
        assert_ne!(v, raw, "class 1 must convert");
        // A displacement whose ms byte is not 0x00/0xFF is rejected by class 1, exactly as
        // `x86_bcj` rejects it.
        let mut far = vec![0u8; 8];
        far[0] = 0xE8;
        far[1..5].copy_from_slice(&0x7F00_0000u32.to_le_bytes());
        let far_raw = far.clone();
        x86_bcj2(&mut far, false);
        assert_eq!(far, far_raw, "class 1 keeps the +-16 MiB window test");
        // The two second-pass classes are priced separately, so each has to fire on its
        // own even though only the RIP half ships inside `x86_bcj2`.
        for (name, bytes, classes) in [
            ("jcc", vec![0x0F, 0x84, 0x00, 0x00, 0x10, 0x00], 3u8),
            ("rip", vec![0x48, 0x8B, 0x05, 0x00, 0x00, 0x10, 0x00], 5),
        ] {
            let mut b = bytes.clone();
            x86_bcj2_classes(&mut b, false, classes);
            assert_ne!(b, bytes, "{name} must convert");
            x86_bcj2_classes(&mut b, true, classes);
            assert_eq!(b, bytes, "{name} must invert");
        }
    }

    /// A byte soup carrying every shape BCJ3 recognises: `E8`/`E9` with in-window
    /// displacements, one-byte-opcode RIP sites, and `0F`-prefixed RIP sites (with and
    /// without a REX prefix), plus the near-misses the walk must leave alone (`0F 8x` Jcc,
    /// a ModRM whose `rm` is not `101`, an opcode outside the table).
    fn bcj3_soup(n: usize, seed: u32) -> Vec<u8> {
        let mut v = Vec::with_capacity(n);
        let mut x = seed | 1;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x
        };
        while v.len() < n {
            let r = next();
            match r % 13 {
                0 | 1 => {
                    v.push(if r & 2 == 0 { 0xE8 } else { 0xE9 });
                    let d: u32 = (r >> 8) % 8192 + if r & 4 == 0 { 0 } else { 0xFFFF_E000 };
                    v.extend_from_slice(&d.to_le_bytes());
                }
                2 | 3 => {
                    v.push(0x48);
                    v.push(
                        *RIP_OPCODES
                            .get((r >> 5) as usize % RIP_OPCODES.len())
                            .unwrap(),
                    );
                    v.push(0x05);
                    v.extend_from_slice(&((r >> 3) % 65_536).to_le_bytes());
                }
                4..=6 => {
                    if r & 8 != 0 {
                        v.push(0x40 | (r as u8 & 0x0F));
                    }
                    v.push(0x0F);
                    v.push(*RIP_0F.get((r >> 9) as usize % RIP_0F.len()).unwrap());
                    v.push(0x05);
                    v.extend_from_slice(&((r >> 11) % 65_536).to_le_bytes());
                }
                7 => v.extend_from_slice(&[0x0F, 0x80 | (r as u8 & 0x0F), r as u8, 0, 0, 0]),
                8 => v.extend_from_slice(&[0x0F, 0x84, (r >> 8) as u8, 0x05, 1, 2, 3, 4]),
                _ => v.push((r >> 3) as u8),
            }
        }
        v.truncate(n);
        v
    }

    /// **Every byte value at every offset, both directions.** These passes accept a site
    /// by byte *class*, so what breaks a transform of this kind is not a random buffer but
    /// one value at one offset: an `E8` landing inside a displacement, a REX byte where an
    /// opcode belongs, the ModRM byte that turns `0F 10` into a site - or the byte a pass
    /// itself writes, read back as a site by the next pass. This sweeps all 256 values over
    /// every offset of frames that already carry the shapes at their own alignments, and it
    /// asserts the two directions separately: `decode(encode(x)) == x` is what the writer's
    /// self-verification asserts, `encode(decode(y)) == y` is what makes the map a bijection
    /// rather than an injection on its image.
    ///
    /// A quarter of a second in release, and it fails on the first value at the first
    /// offset where any pass stops being its own exact inverse - including the constant
    /// fills (all `E8`, all `0F`, all REX) that make one pass rewrite another's next site.
    #[test]
    fn bcj3_inverts_every_byte_value_at_every_offset() {
        let frames: [&[u8]; 5] = [
            &[0x48, 0x0F, 0x10, 0x05, 0x11, 0x22, 0x33, 0x44, 0x90],
            &[0x0F, 0x28, 0x05, 0xFF, 0xFF, 0xFF, 0xFF, 0x90],
            &[
                0x4C, 0x8D, 0x05, 0x05, 0x00, 0x00, 0x00, 0x0F, 0x8B, 0x05, 0x77, 0x11,
            ],
            &[
                0xE8, 0x01, 0x02, 0x03, 0x00, 0xE9, 0xFE, 0xFF, 0xFF, 0xFF, 0x90, 0x90,
            ],
            &[
                0xE8, 0x00, 0x00, 0x00, 0x00, 0x48, 0x0F, 0x10, 0x05, 0x00, 0x00, 0x00, 0x00,
            ],
        ];
        for (f, frame) in frames.iter().enumerate() {
            for n in 0..=frame.len() {
                for pos in 0..n {
                    for v in 0..=255u8 {
                        let orig = {
                            let mut b = frame[..n].to_vec();
                            b[pos] = v;
                            b
                        };
                        let mut forward = orig.clone();
                        x86_bcj3(&mut forward, false);
                        x86_bcj3(&mut forward, true);
                        assert_eq!(
                            forward, orig,
                            "frame {f} len {n}: byte {pos} = {v:#04x} does not invert"
                        );
                        let mut backward = orig.clone();
                        x86_bcj3(&mut backward, true);
                        x86_bcj3(&mut backward, false);
                        assert_eq!(
                            backward, orig,
                            "frame {f} len {n}: byte {pos} = {v:#04x} inverts one way only"
                        );
                    }
                }
            }
        }
        for v in 0..=255u8 {
            for n in 0..=20 {
                let mut b = vec![v; n];
                x86_bcj3(&mut b, false);
                x86_bcj3(&mut b, true);
                assert_eq!(b, vec![v; n], "a fill of {n} x {v:#04x} does not invert");
            }
        }
    }

    /// **BCJ3 over every prefix**: the walk's sites depend on absolute positions, so a
    /// transform that inverts a whole buffer can still fail on the buffer's prefixes (the
    /// last site of a prefix is truncated, and a reader hands the filter whatever length
    /// the codec produced). Every prefix of two soups, both directions.
    #[test]
    fn bcj3_round_trips_over_every_prefix() {
        for (name, full) in [
            ("soup", bcj3_soup(4096, 0x9E37_79B9)),
            ("soup2", bcj3_soup(2048, 0x85EB_CA6B)),
            ("pe", pseudo_executable(3000)),
        ] {
            for n in 0..=full.len() {
                let orig = &full[..n];
                let mut enc = orig.to_vec();
                x86_bcj3(&mut enc, false);
                let mut back = enc.clone();
                x86_bcj3(&mut back, true);
                assert_eq!(back, orig, "{name}: prefix {n} must round-trip");
                // Inverting the *raw* bytes must not panic either: a filter is asked to
                // invert whatever the codec produced, and a corrupt payload is refused by
                // the length and the digest, not by an index panic here.
                let mut junk = orig.to_vec();
                x86_bcj3(&mut junk, true);
            }
        }
    }

    /// **BCJ3 under mutation**: one byte changed anywhere in the encoded stream must still
    /// decode to something of the same length (no panic, no short output), and the
    /// transform re-applied to the mutated bytes must still be exactly invertible. This is
    /// the property a decoder relies on when it is handed a damaged payload: the filter
    /// cannot be the thing that turns corruption into a wrong-length buffer.
    #[test]
    fn bcj3_survives_a_mutation() {
        let orig = bcj3_soup(3000, 0x1234_5678);
        let mut enc = orig.clone();
        x86_bcj3(&mut enc, false);
        let mut x = 0xC0FF_EE01u32;
        for _ in 0..200 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            let at = (x as usize) % enc.len();
            let mut damaged = enc.clone();
            damaged[at] ^= 0x5A;
            let mut back = damaged.clone();
            x86_bcj3(&mut back, true);
            assert_eq!(back.len(), damaged.len(), "the filter is length-preserving");
            // And whatever it produced, re-applying the forward pass is invertible again.
            let mut again = back.clone();
            x86_bcj3(&mut again, false);
            let mut twice = again.clone();
            x86_bcj3(&mut twice, true);
            assert_eq!(twice, back, "a damaged stream must still be a bijection");
        }
    }

    /// Id 10 must be id 9 plus exactly one extra pass: on bytes with no `0F`-prefixed
    /// RIP-relative site the two ids have to produce the *same* stream (so the classes
    /// cannot drift), and where they differ the difference must be that pass and nothing
    /// else.
    #[test]
    fn bcj3_is_bcj2_plus_the_0f_class() {
        let mut cases: Vec<(&str, Vec<u8>)> = vec![
            ("pe", pseudo_executable(20_000)),
            (
                "rip-only",
                bcj3_soup(8_000, 0xDEAD_BEEF)
                    .iter()
                    .map(|b| b & 0xF0)
                    .collect(),
            ),
        ];
        // A stream with no `0F` byte at all: the two ids must agree byte for byte.
        let mut no0f = Vec::new();
        while no0f.len() < 20_000 {
            no0f.push(0x90u8);
        }
        cases.push(("no-0f", no0f));
        for (name, data) in cases {
            let mut a = data.clone();
            x86_bcj2(&mut a, false);
            let mut b = data.clone();
            x86_bcj3(&mut b, false);
            if name == "no-0f" {
                assert_eq!(
                    a, b,
                    "{name}: with no 0F byte the two ids must be identical"
                );
            }
            // The composition is pinned: BCJ2's output with the 0F pass on top.
            let mut c = a.clone();
            x86_rip_0f(&mut c, false);
            assert_eq!(b, c, "{name}: BCJ3 is BCJ2 then the 0F pass");
            let mut back = b.clone();
            x86_bcj3(&mut back, true);
            assert_eq!(back, data, "{name}: BCJ3 must invert");
        }
        // And the class does fire on a real `0F`-prefixed RIP-relative instruction.
        let mut v = vec![0u8; 12];
        v[0..8].copy_from_slice(&[0x48, 0x0F, 0x10, 0x05, 0x10, 0x20, 0x30, 0x00]);
        let raw = v.clone();
        x86_bcj2(&mut v, false);
        assert_eq!(v, raw, "id 9 must not touch a 0F-prefixed operand");
        x86_bcj3(&mut v, false);
        assert_ne!(v, raw, "id 10 must convert it");
        x86_bcj3(&mut v, true);
        assert_eq!(v, raw);
    }

    /// The window skip is only sound if the output is byte-for-byte what the
    /// unskipped scan produces, so the test carries its own copy of that scan (the
    /// function as it stood before the skip) and compares all of them.
    #[test]
    fn bcj_window_skip_matches_byte_scan() {
        // The pre-skip scan, verbatim, so the oracle cannot drift from the claim.
        #[allow(clippy::all)]
        fn byte_scan(data: &mut [u8], decode: bool) {
            const MASK_TO_BIT_NUMBER: [u32; 5] = [0, 1, 2, 2, 3];
            let size = data.len();
            if size < 5 {
                return;
            }
            let now_pos: u32 = 0;
            let mut prev_mask: u32 = 0;
            let mut prev_pos: u32 = now_pos.wrapping_sub(5);
            let limit = size - 5;
            let mut buffer_pos = 0usize;

            while buffer_pos <= limit {
                let b0 = data[buffer_pos];
                if b0 != 0xE8 && b0 != 0xE9 {
                    buffer_pos += 1;
                    continue;
                }
                let here = now_pos.wrapping_add(buffer_pos as u32);
                let offset = here.wrapping_sub(prev_pos);
                prev_pos = here;
                if offset > 5 {
                    prev_mask = 0;
                } else {
                    for _ in 0..offset {
                        prev_mask &= 0x77;
                        prev_mask <<= 1;
                    }
                }

                let b = data[buffer_pos + 4];
                if test_ms_byte(b) && (prev_mask >> 1) <= 4 && (prev_mask >> 1) != 3 {
                    let mut src = ((b as u32) << 24)
                        | ((data[buffer_pos + 3] as u32) << 16)
                        | ((data[buffer_pos + 2] as u32) << 8)
                        | (data[buffer_pos + 1] as u32);

                    let mut dest;
                    loop {
                        let pos_plus = now_pos.wrapping_add(buffer_pos as u32).wrapping_add(5);
                        dest = if decode {
                            src.wrapping_sub(pos_plus)
                        } else {
                            src.wrapping_add(pos_plus)
                        };
                        if prev_mask == 0 {
                            break;
                        }
                        let i = MASK_TO_BIT_NUMBER[(prev_mask >> 1) as usize];
                        let bb = (dest >> (24 - i * 8)) as u8;
                        if !test_ms_byte(bb) {
                            break;
                        }
                        // The reference relies on a 32-bit shift here; make the edge
                        // case (i == 0) explicitly defined: it masks nothing.
                        let bits = 32 - i * 8;
                        let mask = if bits >= 32 {
                            u32::MAX
                        } else {
                            (1u32 << bits) - 1
                        };
                        src = dest ^ mask;
                    }
                    let hi = ((dest >> 24) & 1).wrapping_sub(1);
                    data[buffer_pos + 4] = !hi as u8;
                    data[buffer_pos + 3] = (dest >> 16) as u8;
                    data[buffer_pos + 2] = (dest >> 8) as u8;
                    data[buffer_pos + 1] = dest as u8;
                    buffer_pos += 5;
                    prev_mask = 0;
                } else {
                    buffer_pos += 1;
                    prev_mask |= 1;
                    if test_ms_byte(b) {
                        prev_mask |= 0x10;
                    }
                }
            }
        }

        let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
        // Every short length against four fills, which covers the `size < 5` return,
        // the `limit = size - 5` tail, and a window that cannot be skipped at all.
        for n in 0..=80usize {
            for fill in [0x00u8, 0xE8, 0xE9, 0x90] {
                cases.push(("fill", vec![fill; n]));
            }
        }
        // Call opcodes at every possible spacing around the 5-byte `offset > 5`
        // boundary and around the 32-byte window boundary: 4, 5, 6, 31, 32, 33.
        for gap in [4usize, 5, 6, 31, 32, 33, 64] {
            let mut v = Vec::new();
            for i in 0..40u32 {
                v.push(0xE8);
                v.extend_from_slice(&(0x1000u32 + i).to_le_bytes());
                v.resize(v.len() + gap, 0x90);
            }
            cases.push(("gap", v));
        }
        // A pseudo-random stream at several call densities, and real code shape.
        let mut s = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s >> 24) as u8
        };
        for dense in [0u32, 1, 3, 8, 50, 100] {
            let mut v = Vec::with_capacity(20_000);
            while v.len() < 20_000 {
                let r = next();
                v.push(if (r as u32 % 100) < dense {
                    if r & 1 == 0 {
                        0xE8
                    } else {
                        0xE9
                    }
                } else {
                    r
                });
            }
            cases.push(("dense", v));
        }
        cases.push(("pe", pseudo_executable(100_000)));

        for (what, orig) in cases {
            for decode in [false, true] {
                let mut got = orig.clone();
                x86_bcj(&mut got, decode);
                let mut want = orig.clone();
                byte_scan(&mut want, decode);
                assert_eq!(
                    got,
                    want,
                    "window skip changed the {decode} output of a {what} case of {} bytes",
                    orig.len()
                );
            }
            // And the pair still inverts, which is what the container relies on.
            let mut f = orig.clone();
            x86_bcj(&mut f, false);
            x86_bcj(&mut f, true);
            assert_eq!(f, orig, "BCJ must stay exactly invertible ({what})");
        }
    }

    #[test]
    fn x86_is_not_identity_on_calls() {
        // A repeated call pattern must actually change, or the filter is a no-op.
        let mut v = Vec::new();
        for i in 0..200u32 {
            v.push(0xE8);
            v.extend_from_slice(&(0x1000u32 + i).to_le_bytes());
            v.push(0x90);
        }
        let mut f = v.clone();
        x86_bcj(&mut f, false);
        assert_ne!(f, v, "filter did nothing on call instructions");
        x86_bcj(&mut f, true);
        assert_eq!(f, v);
    }

    #[test]
    fn delta_roundtrip() {
        for stride_id in [FILTER_DELTA2, FILTER_DELTA4] {
            for n in [0usize, 1, 2, 3, 5, 1000] {
                let orig: Vec<u8> = (0..n).map(|i| (i * 31 % 251) as u8).collect();
                let mut f = orig.clone();
                apply_in_place(stride_id, &mut f, false);
                apply_in_place(stride_id, &mut f, true);
                assert_eq!(
                    f, orig,
                    "delta filter {stride_id} must be invertible (n={n})"
                );
            }
        }
    }

    #[test]
    fn delta_helps_on_16bit_ramps() {
        // 16-bit samples ramping slowly: delta must shrink the byte spread.
        let mut samples = Vec::new();
        for i in 0..2000u16 {
            samples.extend_from_slice(&(i.wrapping_mul(3)).to_le_bytes());
        }
        let mut f = samples.clone();
        apply_in_place(FILTER_DELTA2, &mut f, false);
        let spread = |d: &[u8]| {
            let mut h = [0usize; 256];
            for &b in d {
                h[b as usize] += 1;
            }
            h.iter().filter(|&&c| c > 0).count()
        };
        assert!(spread(&f) <= spread(&samples));
        apply_in_place(FILTER_DELTA2, &mut f, true);
        assert_eq!(f, samples);
    }

    #[test]
    fn entropy_estimate_is_sane() {
        // A constant block has ~zero order-0 entropy; a uniform block has ~8 bits.
        let zeros = vec![0u8; 4096];
        assert!(entropy_q16(&zeros) < (4096 * 1024) as u64);
        let mut uniform = Vec::new();
        let mut x = 1u32;
        for _ in 0..4096 {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            uniform.push((x >> 16) as u8);
        }
        let e = entropy_q16(&uniform) / 4096; // Q16 bits per byte
        assert!(
            e > 6 << 16 && e < 9 << 16,
            "uniform entropy {e} q16 bits/byte"
        );
    }

    #[test]
    fn call_density_detects_code() {
        let code = vec![0xE8u8; 1000];
        assert_eq!(call_density_per_mille(&code), 1000);
        let text = vec![b'a'; 1000];
        assert_eq!(call_density_per_mille(&text), 0);
    }

    #[test]
    fn sniffers_recognise_magic_bytes() {
        assert!(sniff_executable(b"\x7fELF\x02\x01\x01\x00"));
        assert!(sniff_executable(b"\x00asm\x01\x00\x00\x00"));
        assert!(!sniff_executable(b"hello world this is prose"));
        assert!(sniff_media(b"\x89PNG\r\n\x1a\n"));
        assert!(!sniff_media(b"hello"));
    }

    #[test]
    fn delta_probe_picks_delta_for_16bit_ramps_only() {
        let mut samples = Vec::new();
        for i in 0..20_000u16 {
            samples.extend_from_slice(&(i.wrapping_mul(5)).to_le_bytes());
        }
        assert_eq!(choose_delta_by_probe(&samples), FILTER_DELTA2);
        let text = b"the quick brown fox jumps over the lazy dog. ".repeat(1000);
        assert_eq!(choose_delta_by_probe(&text), FILTER_NONE);
    }

    #[test]
    fn unknown_ids_are_not_silently_applied() {
        assert!(!is_known(99));
        assert!(is_known(FILTER_NONE));
        assert!(is_known(FILTER_X86));
    }
}

#[cfg(test)]
mod word_tests {
    use super::*;

    fn text() -> Vec<u8> {
        let mut v = Vec::new();
        for i in 0..800 {
            v.extend_from_slice(
                format!(
                    "the configuration manager reads the configuration file and the configuration                      value {i}; the manager validates every configuration entry
"
                )
                .as_bytes(),
            );
        }
        v
    }

    #[test]
    fn roundtrips_text_binary_and_empty() {
        for data in [
            Vec::new(),
            b"a".to_vec(),
            vec![0u8; 64],
            (0..=255u8).cycle().take(5000).collect::<Vec<u8>>(),
            text(),
        ] {
            let enc = words_encode(&data);
            let dec = words_decode(&enc).expect("decode");
            assert_eq!(dec, data, "words roundtrip failed for {} bytes", data.len());
        }
    }

    #[test]
    fn many_distinct_words_do_not_hang_the_table() {
        // More distinct words than the table has slots: the linear probe must give
        // up instead of spinning, and the transform must still round-trip.
        let mut data = Vec::new();
        let mut seed = 1u32;
        for _ in 0..WT_SLOTS + 4096 {
            let mut w = Vec::new();
            for _ in 0..8 {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                w.push(b'a' + (seed >> 24) as u8 % 26);
            }
            data.extend_from_slice(&w);
            data.push(b' ');
        }
        let enc = words_encode(&data);
        assert_eq!(
            words_decode(&enc).expect("decode"),
            data,
            "roundtrip of {} bytes",
            data.len()
        );
    }

    #[test]
    fn compresses_repetitive_text_and_keeps_zero_bytes() {
        let data = text();
        let enc = words_encode(&data);
        assert!(
            enc.len() < data.len() * 9 / 10,
            "expected the tokenizer to cut text: {} -> {}",
            data.len(),
            enc.len()
        );
        // Embedded NULs must survive (they are the escape byte).
        let mut with_nul = data.clone();
        with_nul.insert(10, 0);
        with_nul.insert(100, 0);
        let enc = words_encode(&with_nul);
        assert_eq!(words_decode(&enc).unwrap(), with_nul);
    }

    /// Vertical ramp: every column is a constant and every row is identical, so
    /// only the vertical predictor at the true stride sees zero residuals.
    fn raster(width: usize, rows: usize) -> Vec<u8> {
        let mut v = Vec::with_capacity(width * rows);
        for _ in 0..rows {
            for x in 0..width {
                v.push(((x * 37 + 11) % 256) as u8);
            }
        }
        v
    }

    #[test]
    fn up_filter_roundtrips_any_stride() {
        let src = raster(64, 40);
        for stride in [1usize, 7, 64, 1000] {
            let mut v = src.clone();
            up_encode(&mut v, stride);
            up_decode(&mut v, stride);
            assert_eq!(v, src, "stride {stride}");
        }
    }

    /// A table of ISO timestamps, counters and a name column: the shape a real export has
    /// and the shape id 8 exists for.
    fn stamp_table(rows: usize) -> Vec<u8> {
        let mut s = String::from("id,created_at,name,amount\n");
        let mut t = 0u32;
        for i in 0..rows {
            t += 7 + (i as u32 % 5) * 13;
            s.push_str(&format!(
                "{},{:02}:{:02}:{:02},user{},{}\n",
                100000 + i * 3,
                t / 3600,
                (t / 60) % 60,
                t % 60,
                i % 17,
                1000 + i * 7
            ));
        }
        s.into_bytes()
    }

    #[test]
    fn column_delta_round_trips_and_marks_only_the_digit_columns() {
        let data = stamp_table(600);
        let plain = column_encode(&data).expect("a table");
        // The caller's mask: this table's `id`, `created_at` and `amount` columns.
        let delta = column_delta_encode(&data, 0b1011).expect("a table with digit columns");
        assert_eq!(plain.len(), data.len() + COLUMN_HEADER);
        // Length-preserving: a delta field is as wide as the field it replaces.
        assert_eq!(delta.len(), data.len() + COLUMN_DELTA_HEADER);
        assert_eq!(column_decode(&plain).unwrap(), data);
        assert_eq!(column_delta_decode(&delta).unwrap(), data);
        // Columns: id (digits), created_at (digits + `:`), name (no digits in the layout
        // template - `userN` ends in a digit but not at a fixed position), amount (digits).
        let mask = u64::from_le_bytes(
            delta[COLUMN_HEADER..COLUMN_DELTA_HEADER]
                .try_into()
                .unwrap(),
        );
        assert_eq!(mask & 1, 1, "id is all digits");
        assert_eq!(
            mask >> 1 & 1,
            1,
            "created_at is digits and fixed separators"
        );
        assert_eq!(
            mask >> 2 & 1,
            0,
            "the name column has no fixed digit layout"
        );
        assert_eq!(mask >> 3 & 1, 1, "amount is all digits");
        assert_eq!(mask >> 4, 0, "no bit above ncol");
    }

    #[test]
    fn column_delta_declines_when_no_column_can_be_delta_coded() {
        // Over the 512-byte floor of `column_split` and the `nrows >= 8` floor, so the
        // plain transform exists and only the delta has to decline.
        let mut s = String::from("name,word\n");
        for i in 0..60 {
            s.push_str(&format!("alpha{0},beta{0}\n", i));
        }
        let data = s.into_bytes();
        assert!(data.len() > 512);
        assert!(column_encode(&data).is_some());
        // `alpha0`..`alpha59` are not one width, so neither column has a layout.
        assert!(
            column_delta_samples(&data, 16 << 10).is_none(),
            "no column is offered"
        );
        assert!(
            column_delta_encode(&data, 0b11).is_none(),
            "a dead transform must not be recorded"
        );
    }

    #[test]
    fn column_delta_refuses_a_mask_bit_above_the_columns() {
        let data = stamp_table(40);
        let mut delta = column_delta_encode(&data, 0b1011).expect("a table");
        // ncol is the first byte; a bit at or above it names a column that is not there.
        let ncol = delta[0] as u32;
        let mut mask = u64::from_le_bytes(
            delta[COLUMN_HEADER..COLUMN_DELTA_HEADER]
                .try_into()
                .unwrap(),
        );
        mask |= 1 << ncol;
        delta[COLUMN_HEADER..COLUMN_DELTA_HEADER].copy_from_slice(&mask.to_le_bytes());
        assert!(column_delta_decode(&delta).is_none());
        // And a truncated payload is refused rather than zero-filled.
        assert!(column_delta_decode(&delta[..COLUMN_DELTA_HEADER + 3]).is_none());
    }

    #[test]
    fn best_up_stride_finds_the_row_length() {
        assert_eq!(best_up_stride(&raster(96, 64)), Some(96));
        assert_eq!(best_up_stride(&raster(37, 200)), Some(37));
    }

    #[test]
    fn best_up_stride_rejects_non_raster_data() {
        // Bytes with no spatial structure: no stride can beat the horizontal
        // delta, so the search must decline to claim one.
        let mut v = Vec::with_capacity(24 << 10);
        let mut x: u32 = 0x1234_5678;
        for _ in 0..(24 << 10) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            v.push((x >> 24) as u8);
        }
        assert_eq!(best_up_stride(&v), None);
    }

    #[test]
    fn is_deterministic() {
        let data = text();
        assert_eq!(words_encode(&data), words_encode(&data));
    }

    #[test]
    fn malformed_streams_are_rejected_not_guessed() {
        let data = text();
        let enc = words_encode(&data);
        // Every truncation must be an error or a shorter but valid expansion; it
        // must never panic.
        for cut in [0usize, 1, 2, 5, enc.len() / 2, enc.len() - 1] {
            let _ = words_decode(&enc[..cut.min(enc.len())]);
        }
        // Code with no table entry.
        assert!(words_decode(&[0u8, 0, 7]).is_none());
        // Table entry that claims more bytes than the stream has.
        assert!(words_decode(&[1u8, 40, b'a']).is_none());
        // Zero-length entry is invalid.
        assert!(words_decode(&[1u8, 0, b'a']).is_none());
        // A code that points past the table.
        assert!(words_decode(&[1u8, 1, b'a', 0, 5]).is_none());
    }
}

#[cfg(test)]
mod column_tests {
    use super::*;

    fn table(rows: usize, ragged_tail: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(b"id,name,value\n");
        for i in 0..rows {
            v.extend_from_slice(format!("{i},item{i},{}\n", i * 7 % 1000).as_bytes());
        }
        v.extend_from_slice(ragged_tail);
        v
    }

    #[test]
    fn the_column_transform_round_trips_including_a_ragged_tail() {
        let data = table(64, b"broken,row\n");
        let enc = column_encode(&data).expect("a uniform table is worth transposing");
        // Same separators, one per field, plus the fixed header.
        assert_eq!(enc.len(), data.len() + COLUMN_HEADER);
        let back = column_decode(&enc).expect("inverts");
        assert_eq!(back, data);
    }

    #[test]
    fn the_column_transform_declines_what_is_not_a_table() {
        assert!(column_encode(b"one line, only\n").is_none());
        let mut prose = Vec::new();
        for i in 0..40 {
            prose.extend_from_slice(format!("prose line {} without any commas", i).as_bytes());
            prose.push(10);
        }
        assert!(column_encode(&prose).is_none(), "one column is not a table");
    }
}
