// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! The deflate-stream re-encoder: kinds 1 and 2 of the container replay (filter id 11).
//!
//! This is a measurement probe's parser and container, moved here unchanged so the
//! archive and the probe are one implementation rather than two that can drift. The probe
//! keeps its reporting and its synthetic battery and calls [`discover`], [`rebuild`] and
//! [`skeleton_len`], which is the same three-function surface it proved before the move.
//!
//! What a segment is: a deflate stream is *restated* as its symbol stream - each block's
//! Huffman tables, its code lengths and its tokens as varints - so a coder sees the symbols
//! instead of the bytes a Huffman stage already spent. The re-encoder is exact: every block
//! is replayed and compared against its own bytes before a segment is offered, and a stream
//! this build cannot reproduce is refused rather than recorded.
//!
//! The error discipline the composite turns on is [`DError::NotApplicable`]: *this file has
//! no container I understand* is a value, not a failure, and it is how a block that is not a
//! zip, a PNG or a gzip declines instead of being guessed at.

use std::fmt;

// ---------------------------------------------------------------------------------------
// deflate constants - transcribed from deflate.py
// ---------------------------------------------------------------------------------------

/// First length of each length code 257..=285.
const LENBASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
/// Extra bits carried by each length code 257..=285.
const LENEXT: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
/// First distance of each distance code 0..=29. Not needed to *parse* (only [`DISTEXT`] is)
/// but needed to replay a distance's actual value, which is what catches a distance that
/// runs past the output.
const DISTBASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
/// Extra bits carried by each distance code 0..=29.
const DISTEXT: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
/// The order in which code-length code lengths are transmitted.
/// The RFC 1951 code-length alphabet order. `pub` because the probe's synthetic battery
/// builds a dynamic header with it; nothing in the archive path reads it.
pub const CLORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];
/// The PNG signature.
const PNG_SIG: [u8; 8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];

/// The fixed literal/length code lengths (RFC 1951 3.2.6).
fn fixed_ll() -> Vec<u8> {
    let mut v = Vec::with_capacity(288);
    v.extend(std::iter::repeat(8u8).take(144));
    v.extend(std::iter::repeat(9u8).take(112));
    v.extend(std::iter::repeat(7u8).take(24));
    v.extend(std::iter::repeat(8u8).take(8));
    debug_assert_eq!(v.len(), 288);
    v
}

/// The fixed distance code lengths. RFC 1951 defines 32 five-bit codes; only 30 are legal,
/// and the Python built its table from 30, so this does too - codes 30 and 31 then fail as
/// bad codes rather than being silently accepted.
fn fixed_d() -> Vec<u8> {
    vec![5u8; 30]
}

// ---------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------

/// Every way this probe can refuse. All of them are values: nothing here panics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DError {
    /// A read wanted bytes or bits the input does not have.
    Truncated { at: usize, want: &'static str },
    /// The input is not a container this probe understands.
    NotApplicable(&'static str),
    /// A uvarint ran past its bound.
    BadVarint { at: usize },
    /// A Huffman table uses more code space than its longest code allows.
    OverSubscribed {
        table: &'static str,
        len: u8,
        used: u64,
        space: u64,
    },
    /// No code of any length matched within 15 bits.
    BadCode { table: &'static str },
    /// A decoded symbol points past the end of its table.
    SymbolOutOfRange {
        table: &'static str,
        sym: u16,
        n: usize,
    },
    /// Length code 286, 287 or a table longer than 288 entries.
    LengthCodeTooLarge { sym: u16 },
    /// Distance code 30 or 31, which RFC 1951 does not define.
    DistanceCodeTooLarge { ds: u16 },
    /// Code 16 with no previous length to repeat.
    RepeatBeforeFirst,
    /// Reserved block type 3.
    ReservedBlockType,
    /// A back-reference reaches before the first byte the stream produced.
    DistancePastOutput { dist: u64, produced: u64 },
    /// The stream would produce more bytes than its declared size.
    OutputOverflow { need: u64, bound: u64 },
    /// A declared output size did not match what the stream produces.
    DeclaredSizeMismatch { produced: u64, declared: u64 },
    /// A payload's consumed length did not match the length the container declared.
    PayloadMismatch { used: usize, declared: usize },
    /// The container is malformed.
    Container(&'static str),
    /// The rebuilt file is not the input.
    RoundTrip { detail: String },
    /// Reading the file failed.
    Io(String),
}

impl fmt::Display for DError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DError::Truncated { at, want } => write!(f, "truncated stream: wanted {want} at {at}"),
            DError::NotApplicable(why) => write!(f, "not applicable: {why}"),
            DError::BadVarint { at } => write!(f, "bad uvarint at {at}"),
            DError::OverSubscribed {
                table,
                len,
                used,
                space,
            } => write!(
                f,
                "over-subscribed {table} table: {used} codes of length {len} take {space} slots"
            ),
            DError::BadCode { table } => {
                write!(f, "bad code in {table} table (no match in 15 bits)")
            }
            DError::SymbolOutOfRange { table, sym, n } => {
                write!(f, "symbol {sym} out of range for {table} table of {n}")
            }
            DError::LengthCodeTooLarge { sym } => {
                write!(f, "length code {sym} is not defined by RFC 1951")
            }
            DError::DistanceCodeTooLarge { ds } => {
                write!(f, "distance code {ds} is not defined by RFC 1951")
            }
            DError::RepeatBeforeFirst => write!(f, "code 16 with no previous code length"),
            DError::ReservedBlockType => write!(f, "reserved deflate block type 3"),
            DError::DistancePastOutput { dist, produced } => write!(
                f,
                "distance {dist} runs past the {produced} bytes the stream has produced"
            ),
            DError::OutputOverflow { need, bound } => {
                write!(f, "length would overflow: {need} bytes > bound {bound}")
            }
            DError::DeclaredSizeMismatch { produced, declared } => write!(
                f,
                "stream produces {produced} bytes, container declares {declared}"
            ),
            DError::PayloadMismatch { used, declared } => {
                write!(
                    f,
                    "payload consumed {used} bytes, container declared {declared}"
                )
            }
            DError::Container(why) => write!(f, "bad container: {why}"),
            DError::RoundTrip { detail } => write!(f, "round trip failed: {detail}"),
            DError::Io(why) => write!(f, "io: {why}"),
        }
    }
}

type DResult<T> = Result<T, DError>;

// ---------------------------------------------------------------------------------------

struct Br<'a> {
    d: &'a [u8],
    p: usize,
    b: u32,
    n: u32,
    bits: u64,
    /// One past the last byte this reader may touch: the member or stream window. Bounding
    /// here is hardening, never a result change - a valid stream ends inside its window.
    limit: usize,
}

impl<'a> Br<'a> {
    fn new(d: &'a [u8], p: usize, limit: usize) -> Self {
        Br {
            d,
            p,
            b: 0,
            n: 0,
            bits: 0,
            limit: limit.min(d.len()),
        }
    }

    #[inline]
    fn bit(&mut self) -> DResult<u32> {
        if self.n == 0 {
            if self.p >= self.limit {
                return Err(DError::Truncated {
                    at: self.p,
                    want: "1 bit",
                });
            }
            self.b = self.d[self.p] as u32;
            self.p += 1;
            self.n = 8;
        }
        let v = self.b & 1;
        self.b >>= 1;
        self.n -= 1;
        self.bits += 1;
        Ok(v)
    }

    fn get(&mut self, k: u32) -> DResult<u32> {
        let mut v = 0u32;
        for i in 0..k {
            v |= self.bit()? << i;
        }
        Ok(v)
    }

    /// Python's `br.n = 0`: drop the rest of the current byte. `p` already points past it.
    #[inline]
    fn align_to_byte(&mut self) {
        self.n = 0;
    }
}

/// Bit writer: deflate fills bytes LSB-first, Huffman codes go out MSB-first.
///
/// `pub` for the probe's synthetic battery, which builds the worst-case streams the error
/// paths are exercised with; the archive path only ever reads (`Br`).
pub struct Bw {
    pub out: Vec<u8>,
    acc: u8,
    pub n: u8,
    limit: Option<u64>,
}

impl Bw {
    pub fn new(limit: Option<u64>) -> Self {
        Bw {
            out: Vec::new(),
            acc: 0,
            n: 0,
            limit,
        }
    }

    pub fn put(&mut self, v: u32, k: u32) -> DResult<()> {
        for i in 0..k {
            let bit = ((v >> i) & 1) as u8;
            self.acc |= bit << self.n;
            self.n += 1;
            if self.n == 8 {
                self.out.push(self.acc);
                self.acc = 0;
                self.n = 0;
                if let Some(bound) = self.limit {
                    if self.out.len() as u64 > bound {
                        return Err(DError::OutputOverflow {
                            need: self.out.len() as u64,
                            bound,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// MSB-first: Huffman codes go out most-significant bit first.
    pub fn put_code(&mut self, code: u16, len: u8) -> DResult<()> {
        for i in (0..len).rev() {
            self.put(((code >> i) & 1) as u32, 1)?;
        }
        Ok(())
    }

    pub fn flush(mut self) -> Vec<u8> {
        if self.n != 0 {
            self.out.push(self.acc);
            self.acc = 0;
            self.n = 0;
        }
        self.out
    }
}

// ---------------------------------------------------------------------------------------
// Canonical Huffman codes. `build` is deflate.py's `canon` step for step; the decode index
// is built from the same counts and assigns symbols in the same order, so it decodes the
// same bit string to the same symbol - it only avoids a hash lookup per bit.
// ---------------------------------------------------------------------------------------

struct Canon {
    /// Per symbol: (code, length), or None when the symbol has no code.
    codes: Vec<Option<(u16, u8)>>,
    /// Per length: the first code of that length.
    first: [u64; 16],
    /// Per length: how many codes have that length.
    count: [u32; 16],
    /// Per length: the symbols of that length, in assignment order.
    syms: Vec<Vec<u16>>,
    used: u32,
}

impl Canon {
    fn build(lengths: &[u8], table: &'static str) -> DResult<Canon> {
        let maxb = lengths.iter().copied().max().unwrap_or(0) as usize;
        if maxb > 15 {
            return Err(DError::BadCode { table });
        }
        let mut bl = [0u32; 16];
        for &l in lengths {
            if l != 0 {
                bl[l as usize] += 1;
            }
        }
        // canon: bl[0] stays 0 because zero lengths are skipped, so for b == 1 code is 0.
        let mut code = 0u64;
        let mut nxt = [0u64; 16];
        for b in 1..=maxb {
            code = (code + bl[b - 1] as u64) << 1;
            nxt[b] = code;
        }
        // The check the Python did not have: a table may not use more code space than its
        // longest code can address. This is inert on every stream a real encoder produced.
        for b in 1..=maxb {
            let space = 1u64 << b;
            if nxt[b] + bl[b] as u64 > space {
                return Err(DError::OverSubscribed {
                    table,
                    len: b as u8,
                    used: nxt[b] + bl[b] as u64,
                    space,
                });
            }
        }
        let mut first = [0u64; 16];
        for b in 1..=maxb {
            first[b] = nxt[b];
        }
        let mut syms: Vec<Vec<u16>> = (0..16).map(|_| Vec::new()).collect();
        let mut codes = vec![None; lengths.len()];
        let mut used = 0u32;
        for (s, &l) in lengths.iter().enumerate() {
            if l == 0 {
                continue;
            }
            let li = l as usize;
            if li > 15 {
                return Err(DError::BadCode { table });
            }
            let c = nxt[li];
            // `c` fitted in `l` bits, so it fits a u16 for every legal deflate table.
            codes[s] = Some((c as u16, l));
            nxt[li] += 1;
            syms[li].push(s as u16);
            used += 1;
        }
        Ok(Canon {
            codes,
            first,
            count: bl,
            syms,
            used,
        })
    }

    /// deflate.py's `dec_sym`: shift in one bit at a time and stop at the first length that
    /// has a code. The arithmetic below is the same test `(l, c) in dt`.
    fn decode(&self, br: &mut Br<'_>, table: &'static str) -> DResult<u16> {
        if self.used == 0 {
            // No code exists at all: consume nothing and refuse. (A 15-bit walk would also
            // fail, but it would read 15 bits of somebody else's stream first.)
            return Err(DError::BadCode { table });
        }
        let mut c: u64 = 0;
        for l in 1..=15usize {
            c = (c << 1) | br.bit()? as u64;
            let n = self.count[l];
            if n != 0 && c >= self.first[l] {
                let off = c - self.first[l];
                if off < n as u64 {
                    let idx = off as usize;
                    // syms[l] holds exactly n entries.
                    return match self.syms[l].get(idx) {
                        Some(&s) => Ok(s),
                        None => Err(DError::BadCode { table }),
                    };
                }
            }
        }
        Err(DError::BadCode { table })
    }

    fn code(&self, sym: usize, table: &'static str) -> DResult<(u16, u8)> {
        match self.codes.get(sym) {
            Some(&Some((c, l))) => Ok((c, l)),
            _ => Err(DError::SymbolOutOfRange {
                table,
                sym: sym as u16,
                n: self.codes.len(),
            }),
        }
    }
}

// ---------------------------------------------------------------------------------------
// Parse
// ---------------------------------------------------------------------------------------

/// One decoded symbol. The Python used tuples `('L',s)`, `('M',li,e)`, `('D',ds,de)`,
/// `('E',)`; a match is always followed by its distance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tok {
    End,
    Lit(u8),
    Match { li: u8, e: u16 },
    Dist { ds: u8, de: u16 },
}

/// A code-length stream entry: symbol, extra-bit value, and how many extra bits it carries
/// (0, 2, 3 or 7 - the Python re-derived this from the symbol, and so does the reader).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ClTok {
    sym: u8,
    ex: u16,
    ebits: u8,
}

/// Everything needed to replay one block.
#[derive(Debug, Clone)]
struct Block {
    final_bit: u8,
    btype: u8,
    // btype 0
    len: usize,
    raw: Vec<u8>,
    // btype 2, verbatim as transmitted
    hlit: u16,
    hdist: u16,
    hclen: u8,
    cl: [u8; 19],
    clstream: Vec<ClTok>,
    // tables the symbols were decoded with, and the symbols themselves
    ll: Vec<u8>,
    dd: Vec<u8>,
    syms: Vec<Tok>,
}

impl Block {
    fn empty(final_bit: u8, btype: u8) -> Block {
        Block {
            final_bit,
            btype,
            len: 0,
            raw: Vec::new(),
            hlit: 0,
            hdist: 0,
            hclen: 0,
            cl: [0u8; 19],
            clstream: Vec::new(),
            ll: Vec::new(),
            dd: Vec::new(),
            syms: Vec::new(),
        }
    }
}

struct Parse {
    blocks: Vec<Block>,
    endp: usize,
}

fn le16(d: &[u8], p: usize) -> DResult<u16> {
    if p + 2 > d.len() {
        return Err(DError::Truncated {
            at: p,
            want: "2 bytes",
        });
    }
    Ok(u16::from_le_bytes([d[p], d[p + 1]]))
}

fn be32(d: &[u8], p: usize) -> DResult<u32> {
    if p + 4 > d.len() {
        return Err(DError::Truncated {
            at: p,
            want: "4 bytes",
        });
    }
    Ok(u32::from_be_bytes([d[p], d[p + 1], d[p + 2], d[p + 3]]))
}

fn le32(d: &[u8], p: usize) -> DResult<u32> {
    if p + 4 > d.len() {
        return Err(DError::Truncated {
            at: p,
            want: "4 bytes",
        });
    }
    Ok(u32::from_le_bytes([d[p], d[p + 1], d[p + 2], d[p + 3]]))
}

fn take<'a>(d: &'a [u8], p: usize, n: usize) -> DResult<&'a [u8]> {
    if n > d.len().saturating_sub(p) {
        return Err(DError::Truncated {
            at: p,
            want: "n bytes",
        });
    }
    Ok(&d[p..p + n])
}

/// deflate.py's `parse_deflate`, with every read bounded by `limit`.
///
/// `limit` is one past the last byte the stream may touch (the member's end). The Python had
/// no bound and would happily read into the next member; a filter must not, so a stream that
/// runs off its window is `Truncated` here.
fn parse_deflate(data: &[u8], start: usize, limit: usize) -> DResult<Parse> {
    if start > data.len() {
        return Err(DError::Truncated {
            at: start,
            want: "stream start",
        });
    }
    let mut br = Br::new(data, start, limit);
    let mut blocks: Vec<Block> = Vec::new();
    loop {
        let bfinal = br.bit()?;
        let btype = br.get(2)?;
        match btype {
            0 => {
                br.align_to_byte(); // Python's br.n = 0
                let p = br.p;
                let ln = le16(data, p)? as usize;
                // The Python read len and skipped nlen without looking at it; it is read
                // here only to bound the block, and replay recomputes ~len exactly as the
                // Python did. A wrong nlen therefore shows up in the round-trip check
                // rather than being silently rewritten.
                let _nln = le16(data, p + 2)?;
                if p + 4 > br.limit {
                    return Err(DError::Truncated {
                        at: p,
                        want: "stored block header",
                    });
                }
                let raw_end = p + 4 + ln;
                if raw_end > br.limit {
                    return Err(DError::Truncated {
                        at: p + 4,
                        want: "stored block payload",
                    });
                }
                let mut blk = Block::empty(bfinal as u8, 0);
                blk.len = ln;
                blk.raw = data[p + 4..raw_end].to_vec();
                br.p = raw_end;
                blocks.push(blk);
            }
            1 | 2 => {
                let mut blk = Block::empty(bfinal as u8, btype as u8);
                if btype == 1 {
                    blk.hlit = 288;
                    blk.hdist = 30;
                    blk.ll = fixed_ll();
                    blk.dd = fixed_d();
                } else {
                    let hlit = br.get(5)? as usize + 257;
                    let hdist = br.get(5)? as usize + 1;
                    let hclen = br.get(4)? as usize + 4;
                    let mut cl = [0u8; 19];
                    for i in 0..hclen {
                        // hclen <= 19 and CLORDER covers exactly 19 entries.
                        let slot = CLORDER[i];
                        cl[slot] = br.get(3)? as u8;
                    }
                    let clt = Canon::build(&cl, "code-length")?;
                    let need = hlit + hdist; // <= 288 + 32
                    let mut lens: Vec<u8> = Vec::with_capacity(need + 138);
                    let mut clstream: Vec<ClTok> = Vec::new();
                    while lens.len() < need {
                        let s = clt.decode(&mut br, "code-length")?;
                        match s {
                            0..=15 => {
                                lens.push(s as u8);
                                clstream.push(ClTok {
                                    sym: s as u8,
                                    ex: 0,
                                    ebits: 0,
                                });
                            }
                            16 => {
                                let r = br.get(2)? as usize + 3;
                                let last = match lens.last() {
                                    Some(&v) => v,
                                    None => return Err(DError::RepeatBeforeFirst),
                                };
                                for _ in 0..r {
                                    lens.push(last);
                                }
                                clstream.push(ClTok {
                                    sym: 16,
                                    ex: (r - 3) as u16,
                                    ebits: 2,
                                });
                            }
                            17 => {
                                let r = br.get(3)? as usize + 3;
                                for _ in 0..r {
                                    lens.push(0);
                                }
                                clstream.push(ClTok {
                                    sym: 17,
                                    ex: (r - 3) as u16,
                                    ebits: 3,
                                });
                            }
                            _ => {
                                let r = br.get(7)? as usize + 11;
                                for _ in 0..r {
                                    lens.push(0);
                                }
                                clstream.push(ClTok {
                                    sym: 18,
                                    ex: (r - 11) as u16,
                                    ebits: 7,
                                });
                            }
                        }
                    }
                    blk.hlit = hlit as u16;
                    blk.hdist = hdist as u16;
                    blk.hclen = hclen as u8;
                    blk.cl = cl;
                    blk.clstream = clstream;
                    blk.ll = lens[..hlit].to_vec();
                    blk.dd = lens[hlit..hlit + hdist].to_vec();
                }
                let llt = Canon::build(&blk.ll, "literal/length")?;
                let ddt = Canon::build(&blk.dd, "distance")?;
                let mut syms: Vec<Tok> = Vec::new();
                loop {
                    let s = llt.decode(&mut br, "literal/length")?;
                    if s == 256 {
                        syms.push(Tok::End);
                        break;
                    }
                    if s < 256 {
                        syms.push(Tok::Lit(s as u8));
                        continue;
                    }
                    let li = s - 257;
                    // Length codes 286 and 287 have no LENEXT entry, exactly like the
                    // Python's LENEXT[li] would have failed on them.
                    let le = match LENEXT.get(li as usize) {
                        Some(&v) => v,
                        None => return Err(DError::LengthCodeTooLarge { sym: s }),
                    };
                    let e = br.get(le as u32)?;
                    syms.push(Tok::Match {
                        li: li as u8,
                        e: e as u16,
                    });
                    let ds = ddt.decode(&mut br, "distance")?;
                    let de_bits = match DISTEXT.get(ds as usize) {
                        Some(&v) => v,
                        None => return Err(DError::DistanceCodeTooLarge { ds }),
                    };
                    let de = br.get(de_bits as u32)?;
                    syms.push(Tok::Dist {
                        ds: ds as u8,
                        de: de as u16,
                    });
                }
                blk.syms = syms;
                blocks.push(blk);
            }
            _ => return Err(DError::ReservedBlockType),
        }
        if bfinal == 1 {
            break;
        }
    }
    Ok(Parse { blocks, endp: br.p })
}

// ---------------------------------------------------------------------------------------
// Replay
// ---------------------------------------------------------------------------------------

/// deflate.py's `replay`. Its `data`/`start` arguments were unused, so they are gone; the
/// bit output is the same. `bound` caps the produced bytes - the Python had no cap, and a
/// filter must have one.
fn replay(blocks: &[Block], bound: Option<u64>) -> DResult<Vec<u8>> {
    let mut bw = Bw::new(bound);
    for blk in blocks {
        bw.put(blk.final_bit as u32, 1)?;
        bw.put(blk.btype as u32, 2)?;
        if blk.btype == 0 {
            while bw.n != 0 {
                bw.put(0, 1)?;
            }
            let len = blk.len;
            bw.out.push((len & 0xFF) as u8);
            bw.out.push(((len >> 8) & 0xFF) as u8);
            let nl = !len;
            bw.out.push((nl & 0xFF) as u8);
            bw.out.push(((nl >> 8) & 0xFF) as u8);
            if let Some(b) = bw.limit {
                if bw.out.len() as u64 > b {
                    return Err(DError::OutputOverflow {
                        need: bw.out.len() as u64,
                        bound: b,
                    });
                }
            }
            bw.out.extend_from_slice(&blk.raw);
            if let Some(b) = bw.limit {
                if bw.out.len() as u64 > b {
                    return Err(DError::OutputOverflow {
                        need: bw.out.len() as u64,
                        bound: b,
                    });
                }
            }
        } else {
            if blk.btype == 2 {
                bw.put(blk.hlit as u32 - 257, 5)?;
                bw.put(blk.hdist as u32 - 1, 5)?;
                bw.put(blk.hclen as u32 - 4, 4)?;
                for i in 0..blk.hclen as usize {
                    bw.put(blk.cl[CLORDER[i]] as u32, 3)?;
                }
                let clt = Canon::build(&blk.cl, "code-length")?;
                for t in &blk.clstream {
                    let (c, l) = clt.code(t.sym as usize, "code-length")?;
                    bw.put_code(c, l)?;
                    if t.ebits != 0 {
                        bw.put(t.ex as u32, t.ebits as u32)?;
                    }
                }
            }
            let llt = Canon::build(&blk.ll, "literal/length")?;
            let ddt = Canon::build(&blk.dd, "distance")?;
            for t in &blk.syms {
                match *t {
                    Tok::End => {
                        let (c, l) = llt.code(256, "literal/length")?;
                        bw.put_code(c, l)?;
                    }
                    Tok::Lit(s) => {
                        let (c, l) = llt.code(s as usize, "literal/length")?;
                        bw.put_code(c, l)?;
                    }
                    Tok::Match { li, e } => {
                        let (c, l) = llt.code(257 + li as usize, "literal/length")?;
                        bw.put_code(c, l)?;
                        let eb = match LENEXT.get(li as usize) {
                            Some(&v) => v,
                            None => {
                                return Err(DError::LengthCodeTooLarge {
                                    sym: 257 + li as u16,
                                })
                            }
                        };
                        bw.put(e as u32, eb as u32)?;
                    }
                    Tok::Dist { ds, de } => {
                        let (c, l) = ddt.code(ds as usize, "distance")?;
                        bw.put_code(c, l)?;
                        let eb = match DISTEXT.get(ds as usize) {
                            Some(&v) => v,
                            None => return Err(DError::DistanceCodeTooLarge { ds: ds as u16 }),
                        };
                        bw.put(de as u32, eb as u32)?;
                    }
                }
            }
        }
    }
    Ok(bw.flush())
}

/// The checks a filter needs and the Python never made: does every back-reference land on a
/// byte the stream has already produced, and does the stream stay inside its declared size?
///
/// Returns the number of bytes the stream produces. This is an *addition*: it changes no
/// emitted byte, and it must never fire on a stream a real encoder produced - which is
/// exactly what the corpus run demonstrates.
fn validate(blocks: &[Block], declared_out: Option<u64>, window_ok: bool) -> DResult<u64> {
    let mut produced: u64 = 0;
    for blk in blocks {
        if blk.btype == 0 {
            produced += blk.len as u64;
            if let Some(bound) = declared_out {
                if produced > bound {
                    return Err(DError::OutputOverflow {
                        need: produced,
                        bound,
                    });
                }
            }
            continue;
        }
        let mut i = 0usize;
        while i < blk.syms.len() {
            match blk.syms[i] {
                Tok::End => break,
                Tok::Lit(_) => {
                    produced += 1;
                    i += 1;
                }
                Tok::Match { li, e } => {
                    let base = match LENBASE.get(li as usize) {
                        Some(&v) => v as u64,
                        None => {
                            return Err(DError::LengthCodeTooLarge {
                                sym: 257 + li as u16,
                            })
                        }
                    };
                    let len = base + e as u64;
                    let d = match blk.syms.get(i + 1) {
                        Some(Tok::Dist { ds, de }) => {
                            let db = match DISTBASE.get(*ds as usize) {
                                Some(&v) => v as u64,
                                None => {
                                    return Err(DError::DistanceCodeTooLarge { ds: *ds as u16 })
                                }
                            };
                            db + *de as u64
                        }
                        _ => return Err(DError::Container("length symbol without a distance")),
                    };
                    if d > produced && !window_ok {
                        return Err(DError::DistancePastOutput { dist: d, produced });
                    }
                    produced += len;
                    i += 2;
                }
                Tok::Dist { .. } => return Err(DError::Container("distance without a length")),
            }
            if let Some(bound) = declared_out {
                if produced > bound {
                    return Err(DError::OutputOverflow {
                        need: produced,
                        bound,
                    });
                }
            }
        }
    }
    Ok(produced)
}

// ---------------------------------------------------------------------------------------
// Container: the DFL1 stream, byte-identical to probe.py's
// ---------------------------------------------------------------------------------------

/// Write one unsigned LEB128 varint: the container's one integer encoding.
pub fn put_uv(n: u64, o: &mut Vec<u8>) {
    let mut n = n;
    loop {
        let b = (n & 0x7F) as u8;
        n >>= 7;
        if n != 0 {
            o.push(b | 0x80);
        } else {
            o.push(b);
            return;
        }
    }
}

struct Rd<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Rd<'a> {
    fn new(b: &'a [u8]) -> Self {
        Rd { b, p: 0 }
    }
    fn u8(&mut self) -> DResult<u8> {
        match self.b.get(self.p) {
            Some(&v) => {
                self.p += 1;
                Ok(v)
            }
            None => Err(DError::Truncated {
                at: self.p,
                want: "1 byte",
            }),
        }
    }
    fn uv(&mut self) -> DResult<u64> {
        let start = self.p;
        let mut r = 0u64;
        let mut sh = 0u32;
        loop {
            let at = self.p;
            let x = self.u8()?;
            if sh >= 64 {
                return Err(DError::BadVarint { at });
            }
            r |= ((x & 0x7F) as u64) << sh;
            if x & 0x80 == 0 {
                return Ok(r);
            }
            sh += 7;
            if self.p - start > 10 {
                return Err(DError::BadVarint { at });
            }
        }
    }
    fn take(&mut self, n: usize) -> DResult<&'a [u8]> {
        let v = take(self.b, self.p, n)?;
        self.p += n;
        Ok(v)
    }
}

/// One deflate segment's restated deflate, plus what the table needs to report.
struct SerOut {
    payload: Vec<u8>,
    blocks: usize,
    syms: usize,
    lits: usize,
    matches: usize,
    /// Bytes the segment's stream produces once inflated (from the symbol sequence).
    produced: u64,
}

/// probe.py's `ser`: the header (zlib's 2 bytes for kind 2), the block count, the blocks,
/// and the trailing 4 Adler-32 bytes for kind 2.
fn ser(data: &[u8], start: usize, kind: u8, limit: usize, window_ok: bool) -> DResult<SerOut> {
    let hdr: &[u8] = if kind == 2 {
        take(data, start, 2)?
    } else {
        &[]
    };
    let p = parse_deflate(data, start + hdr.len(), limit)?;
    let mut o = Vec::with_capacity(64);
    o.extend_from_slice(hdr);
    put_uv(p.blocks.len() as u64, &mut o);
    let mut nsym = 0usize;
    let mut nlit = 0usize;
    let mut nmatch = 0usize;
    for blk in &p.blocks {
        o.push((blk.final_bit << 2) | blk.btype);
        if blk.btype == 0 {
            put_uv(blk.len as u64, &mut o);
            o.extend_from_slice(&blk.raw);
            continue;
        }
        if blk.btype == 2 {
            put_uv(blk.hlit as u64, &mut o);
            put_uv(blk.hdist as u64, &mut o);
            put_uv(blk.hclen as u64, &mut o);
            for i in 0..blk.hclen as usize {
                o.push(blk.cl[CLORDER[i]]);
            }
            put_uv(blk.clstream.len() as u64, &mut o);
            for t in &blk.clstream {
                o.push(t.sym);
                put_uv(t.ex as u64, &mut o);
            }
        }
        for t in &blk.syms {
            match *t {
                Tok::Lit(s) => {
                    o.push(0);
                    o.push(s);
                    nlit += 1;
                }
                Tok::Match { li, e } => {
                    o.push(1);
                    put_uv(257 + li as u64, &mut o);
                    put_uv(e as u64, &mut o);
                    nmatch += 1;
                }
                Tok::Dist { ds, de } => {
                    put_uv(ds as u64, &mut o);
                    put_uv(de as u64, &mut o);
                }
                Tok::End => o.push(2),
            }
        }
        nsym += blk.syms.len();
    }
    if kind == 2 {
        let adler = take(data, p.endp, 4)?;
        o.extend_from_slice(adler);
    }
    let produced = validate(&p.blocks, None, window_ok)?;
    Ok(SerOut {
        payload: o,
        blocks: p.blocks.len(),
        syms: nsym,
        lits: nlit,
        matches: nmatch,
        produced,
    })
}

/// The zlib header's FDICT bit: with a preset dictionary a distance may legitimately reach
/// before the stream's own output, so the distance check has to stand down.
fn zlib_has_dict(z: &[u8]) -> bool {
    z.len() >= 2 && (z[1] & 0x20) != 0
}

/// One restated deflate stream, and the numbers that prove it was replayed.
///
/// `replayed` is the check that matters: [`build_stream`] deserializes a segment's own
/// payload back through the token replay and compares it with the bytes it came from, so a
/// segment that is offered is one this build has already rebuilt.
pub struct Seg {
    pub off: usize,
    pub clen: usize,
    pub kind: u8,
    pub payload: Vec<u8>,
    /// kind 2 only
    pub skel: Vec<Vec<u8>>,
    pub lens: Vec<usize>,
    /// verification: the segment's own deflate bytes, and its restated form replayed
    pub original: Vec<u8>,
    pub replayed: bool,
    pub blocks: usize,
    pub syms: usize,
    pub lits: usize,
    pub matches: usize,
    pub produced: u64,
}

/// Every segment of one file plus the kinds-1-and-2 container [`build_stream`] writes for it.
pub struct Stream {
    pub buf: Vec<u8>,
    pub segs: Vec<Seg>,
    pub lit_total: usize,
    pub covered: usize,
}

/// A zip member, as the central directory describes it.
struct Member {
    off: usize,
    ds: usize,
    method: u16,
    csize: usize,
    usize_: usize,
    #[allow(dead_code)]
    name: String,
}

fn rfind(h: &[u8], n: &[u8]) -> Option<usize> {
    if n.len() > h.len() {
        return None;
    }
    (0..=h.len() - n.len())
        .rev()
        .find(|&i| &h[i..i + n.len()] == n)
}

/// probe.py's central-directory walk, with the local header's signature checked and every
/// read bounded. On a well-formed zip this accepts exactly what the Python accepted.
fn zip_members(d: &[u8]) -> DResult<Vec<Member>> {
    let i = rfind(d, b"PK\x05\x06")
        .ok_or(DError::NotApplicable("no end-of-central-directory record"))?;
    if i + 20 > d.len() {
        return Err(DError::Truncated {
            at: i,
            want: "end-of-central-directory record",
        });
    }
    let n = le16(d, i + 10)? as usize;
    let _cdsize = le32(d, i + 12)?;
    let cdoff = le32(d, i + 16)? as usize;
    let mut p = cdoff;
    let mut mem: Vec<Member> = Vec::with_capacity(n.min(4096));
    for _ in 0..n {
        let rec = take(d, p, 46).map_err(|_| DError::Container("central directory past end"))?;
        if &rec[0..4] != b"PK\x01\x02" {
            return Err(DError::Container("bad central directory signature"));
        }
        let method = u16::from_le_bytes([rec[10], rec[11]]);
        let csize = u32::from_le_bytes([rec[20], rec[21], rec[22], rec[23]]) as usize;
        let usize_ = u32::from_le_bytes([rec[24], rec[25], rec[26], rec[27]]) as usize;
        let namel = u16::from_le_bytes([rec[28], rec[29]]) as usize;
        let extral = u16::from_le_bytes([rec[30], rec[31]]) as usize;
        let comml = u16::from_le_bytes([rec[32], rec[33]]) as usize;
        let off = u32::from_le_bytes([rec[42], rec[43], rec[44], rec[45]]) as usize;
        let name_bytes = take(d, p + 46, namel)?;
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        let lh = take(d, off, 30).map_err(|_| DError::Container("local header past end"))?;
        if &lh[0..4] != b"PK\x03\x04" {
            return Err(DError::Container("bad local header signature"));
        }
        let lnl = u16::from_le_bytes([lh[26], lh[27]]) as usize;
        let lel = u16::from_le_bytes([lh[28], lh[29]]) as usize;
        let ds = off
            .checked_add(30 + lnl + lel)
            .ok_or(DError::Container("local header offset overflow"))?;
        mem.push(Member {
            off,
            ds,
            method,
            csize,
            usize_,
            name,
        });
        p = p
            .checked_add(46 + namel + extral + comml)
            .ok_or(DError::Container("central directory walk overflow"))?;
    }
    // probe.py sorts the member tuples, which is the local header offset first.
    mem.sort_by(|a, b| {
        (a.off, a.ds, a.method, a.csize, &a.name).cmp(&(b.off, b.ds, b.method, b.csize, &b.name))
    });
    Ok(mem)
}

/// Walk PNG chunks from `pos` to `limit`, returning the IDAT data runs and their lengths.
fn png_idat_runs(d: &[u8], pos: usize, limit: usize) -> DResult<(Vec<(usize, usize)>, Vec<usize>)> {
    let mut runs = Vec::new();
    let mut lens = Vec::new();
    let mut p = pos;
    loop {
        if p + 8 > limit {
            break;
        }
        let ln = be32(d, p)? as usize;
        let typ = &d[p + 4..p + 8];
        if typ == b"IDAT" {
            let end = p + 8 + ln;
            if end > limit {
                return Err(DError::Truncated {
                    at: p + 8,
                    want: "IDAT payload",
                });
            }
            runs.push((p + 8, ln));
            lens.push(ln);
        }
        let next = p
            .checked_add(12 + ln)
            .ok_or(DError::Container("PNG chunk length overflow"))?;
        if next <= p {
            return Err(DError::Container("PNG chunk length zero"));
        }
        let is_iend = typ == b"IEND";
        p = next;
        if is_iend {
            break;
        }
    }
    Ok((runs, lens))
}

/// A PNG segment: the IDAT runs, their skeleton, and the concatenated zlib stream.
fn png_segment(d: &[u8], png_at: usize, limit: usize) -> DResult<Option<Seg>> {
    let (runs, lens) = png_idat_runs(d, png_at + 8, limit)?;
    if runs.is_empty() {
        return Ok(None);
    }
    let first = runs[0].0;
    let last = runs[runs.len() - 1].0 + runs[runs.len() - 1].1;
    let mut idat: Vec<u8> = Vec::with_capacity(last.saturating_sub(first));
    for &(a, l) in &runs {
        idat.extend_from_slice(take(d, a, l)?);
    }
    // probe.py: the bytes of [first,last) with the IDAT data removed.
    let mut skel: Vec<Vec<u8>> = Vec::new();
    let mut c = first;
    for &(a, l) in &runs {
        if a > c {
            skel.push(take(d, c, a - c)?.to_vec());
        }
        c = a + l;
    }
    if last > c {
        skel.push(take(d, c, last - c)?.to_vec());
    }
    let zlimit = idat.len();
    let s = ser(&idat, 0, 2, zlimit, zlib_has_dict(&idat))?;
    let produced = s.produced;
    let mut payload = Vec::with_capacity(s.payload.len() + 64);
    for r in &skel {
        payload.extend_from_slice(r);
    }
    payload.extend_from_slice(&s.payload);
    Ok(Some(Seg {
        off: first,
        clen: last - first,
        kind: 2,
        payload,
        skel,
        lens,
        original: idat,
        replayed: false,
        blocks: s.blocks,
        syms: s.syms,
        lits: s.lits,
        matches: s.matches,
        produced,
    }))
}

/// A kind-1 segment from a raw deflate stream at `ds`, `clen` bytes long.
fn raw_segment(d: &[u8], ds: usize, clen: usize, limit: usize) -> DResult<Seg> {
    let s = ser(d, ds, 1, limit, false)?;
    let produced = s.produced;
    Ok(Seg {
        off: ds,
        clen,
        kind: 1,
        payload: s.payload,
        skel: Vec::new(),
        lens: Vec::new(),
        original: take(d, ds, clen)?.to_vec(),
        replayed: false,
        blocks: s.blocks,
        syms: s.syms,
        lits: s.lits,
        matches: s.matches,
        produced,
    })
}

/// Which container this input is.
enum InputKind {
    Zip,
    Png,
    Gzip,
}

fn detect(d: &[u8]) -> DResult<InputKind> {
    if d.is_empty() {
        return Err(DError::NotApplicable("0-byte file: no container at all"));
    }
    if d.len() >= 8 && d[..8] == PNG_SIG {
        return Ok(InputKind::Png);
    }
    if d.len() >= 3 && d[0] == 0x1f && d[1] == 0x8b && d[2] == 0x08 {
        return Ok(InputKind::Gzip);
    }
    if rfind(d, b"PK\x05\x06").is_some() {
        return Ok(InputKind::Zip);
    }
    Err(DError::NotApplicable(
        "no zip / PNG / gzip container recognised",
    ))
}

/// Skip a gzip header; returns the offset of the deflate stream.
fn gzip_deflate_start(d: &[u8]) -> DResult<usize> {
    if d.len() < 10 {
        return Err(DError::Truncated {
            at: 0,
            want: "gzip header",
        });
    }
    let mut p = 10usize;
    let flg = d[3];
    if flg & 0x04 != 0 {
        // FEXTRA
        let xlen = le16(d, p)? as usize;
        p += 2 + xlen;
    }
    if flg & 0x08 != 0 {
        // FNAME, zero-terminated
        while p < d.len() && d[p] != 0 {
            p += 1;
        }
        p += 1;
    }
    if flg & 0x10 != 0 {
        // FCOMMENT
        while p < d.len() && d[p] != 0 {
            p += 1;
        }
        p += 1;
    }
    if flg & 0x02 != 0 {
        p += 2; // FHCRC
    }
    if p > d.len() {
        return Err(DError::Truncated {
            at: p,
            want: "gzip header end",
        });
    }
    Ok(p)
}

/// Find every segment and restate it. Mirrors probe.py's discovery and serialization.
pub fn build_stream(d: &[u8]) -> DResult<Stream> {
    let kind = detect(d)?;
    let mut segs: Vec<Seg> = Vec::new();
    match kind {
        InputKind::Zip => {
            let mem = zip_members(d)?;
            for m in &mem {
                let window_end =
                    m.ds.checked_add(m.csize)
                        .ok_or(DError::Container("member size overflow"))?
                        .min(d.len());
                if m.method == 8 {
                    let seg = raw_segment(d, m.ds, m.csize, window_end)?;
                    // The central directory declares an uncompressed size; a filter that
                    // trusts it needs this to agree.
                    if seg.produced != m.usize_ as u64 {
                        return Err(DError::DeclaredSizeMismatch {
                            produced: seg.produced,
                            declared: m.usize_ as u64,
                        });
                    }
                    segs.push(seg);
                } else if d.len() >= m.ds + 8 && d[m.ds..m.ds + 8] == PNG_SIG {
                    if let Some(seg) = png_segment(d, m.ds, window_end)? {
                        segs.push(seg);
                    }
                }
            }
        }
        InputKind::Png => {
            if let Some(seg) = png_segment(d, 0, d.len())? {
                segs.push(seg);
            }
        }
        InputKind::Gzip => {
            let mut base = 0usize;
            loop {
                if base + 10 > d.len() || d[base] != 0x1f || d[base + 1] != 0x8b {
                    break;
                }
                let zstart = gzip_deflate_start(&d[base..])? + base;
                // gzip does not store the compressed length: parse to find where the stream
                // ends, then take the 8-byte trailer (CRC32 + ISIZE) as literal.
                let parsed = parse_deflate(d, zstart, d.len())?;
                let endp = parsed.endp;
                if endp + 8 > d.len() {
                    return Err(DError::Truncated {
                        at: endp,
                        want: "gzip trailer",
                    });
                }
                let seg = raw_segment(d, zstart, endp - zstart, d.len())?;
                segs.push(seg);
                base = endp + 8;
                if base >= d.len() {
                    break;
                }
            }
            if segs.is_empty() {
                return Err(DError::NotApplicable("gzip header but no deflate stream"));
            }
        }
    }
    if segs.is_empty() {
        return Err(DError::NotApplicable(
            "no deflate segment in this container",
        ));
    }
    segs.sort_by_key(|s| s.off);
    // Overlapping segments would make the literal layout ambiguous.
    for w in segs.windows(2) {
        if w[0].off + w[0].clen > w[1].off {
            return Err(DError::Container("overlapping deflate segments"));
        }
    }

    // Per-segment replay: does this segment's own payload rebuild its own bytes? A kind-2
    // payload is prefixed with the chunk skeleton, exactly as probe.py's container is, so the
    // inverse starts after it - the same `paypos + skl` the container's reader uses.
    for s in segs.iter_mut() {
        let skl: usize = s.skel.iter().map(|r| r.len()).sum();
        let (body, used) = deser(&s.payload, skl, s.kind, s.payload.len(), None)?;
        s.replayed = used == s.payload.len() - skl && body == s.original;
    }

    let mut lit: Vec<u8> = Vec::new();
    let mut prev = 0usize;
    let mut litlens: Vec<usize> = Vec::with_capacity(segs.len());
    for s in &segs {
        if s.off < prev {
            return Err(DError::Container("segment out of order"));
        }
        lit.extend_from_slice(&d[prev..s.off]);
        litlens.push(s.off - prev);
        prev = s.off + s.clen;
    }
    lit.extend_from_slice(&d[prev..]);

    let mut o: Vec<u8> = Vec::with_capacity(d.len() + d.len() / 4);
    o.extend_from_slice(b"DFL1");
    put_uv(d.len() as u64, &mut o);
    put_uv(segs.len() as u64, &mut o);
    put_uv(lit.len() as u64, &mut o);
    for (k, s) in segs.iter().enumerate() {
        put_uv(litlens[k] as u64, &mut o);
        put_uv(s.clen as u64, &mut o);
        o.push(s.kind);
        put_uv(s.payload.len() as u64, &mut o);
        if s.kind == 2 {
            put_uv(s.lens.len() as u64, &mut o);
            for &l in &s.lens {
                put_uv(l as u64, &mut o);
            }
            put_uv(s.skel.len() as u64, &mut o);
            for r in &s.skel {
                put_uv(r.len() as u64, &mut o);
            }
            let skl: usize = s.skel.iter().map(|r| r.len()).sum();
            put_uv(skl as u64, &mut o);
        }
    }
    o.extend_from_slice(&lit);
    for s in &segs {
        o.extend_from_slice(&s.payload);
    }
    let covered = segs.iter().map(|s| s.clen).sum();
    Ok(Stream {
        buf: o,
        segs,
        lit_total: lit.len(),
        covered,
    })
}

/// probe.py's `deser`: read one restated deflate back out of the container and replay it.
/// Returns the rebuilt bytes and how many bytes of the payload were consumed.
fn deser(
    buf: &[u8],
    pos: usize,
    kind: u8,
    limit: usize,
    bound: Option<u64>,
) -> DResult<(Vec<u8>, usize)> {
    let mut q = pos;
    let hdr: Vec<u8> = if kind == 2 {
        if q + 2 > limit {
            return Err(DError::Truncated {
                at: q,
                want: "zlib header",
            });
        }
        let h = buf[q..q + 2].to_vec();
        q += 2;
        h
    } else {
        Vec::new()
    };
    if q > limit {
        return Err(DError::Container("payload window ends before it starts"));
    }
    let mut c = Rd::new(take(buf, q, limit - q)?);
    let nbl = c.uv()? as usize;
    let mut blocks: Vec<Block> = Vec::with_capacity(nbl.min(1 << 16));
    for _ in 0..nbl {
        let v = c.u8()?;
        let fin = v >> 2;
        let bt = v & 3;
        if bt == 3 {
            return Err(DError::ReservedBlockType);
        }
        let mut blk = Block::empty(fin, bt);
        if bt == 2 {
            blk.hlit = c.uv()? as u16;
            blk.hdist = c.uv()? as u16;
            blk.hclen = c.uv()? as u8;
            if blk.hclen as usize > CLORDER.len() {
                return Err(DError::Container("hclen past 19"));
            }
            let mut cl = [0u8; 19];
            for i in 0..blk.hclen as usize {
                cl[CLORDER[i]] = c.u8()?;
            }
            blk.cl = cl;
            let nc = c.uv()? as usize;
            let mut clstream = Vec::with_capacity(nc.min(1 << 16));
            for _ in 0..nc {
                let sym = c.u8()?;
                let ex = c.uv()? as u16;
                let ebits = match sym {
                    16 => 2u8,
                    17 => 3u8,
                    18 => 7u8,
                    _ => 0u8,
                };
                clstream.push(ClTok { sym, ex, ebits });
            }
            blk.clstream = clstream;
            // rebuild the code lengths from the code-length stream (probe.py's inverse)
            let mut lens: Vec<u8> =
                Vec::with_capacity(blk.hlit as usize + blk.hdist as usize + 138);
            for t in &blk.clstream {
                match t.sym {
                    0..=15 => lens.push(t.sym),
                    16 => {
                        let last = match lens.last() {
                            Some(&v) => v,
                            None => return Err(DError::RepeatBeforeFirst),
                        };
                        for _ in 0..(t.ex as usize + 3) {
                            lens.push(last);
                        }
                    }
                    17 => {
                        for _ in 0..(t.ex as usize + 3) {
                            lens.push(0);
                        }
                    }
                    18 => {
                        for _ in 0..(t.ex as usize + 11) {
                            lens.push(0);
                        }
                    }
                    _ => return Err(DError::Container("code-length symbol past 18")),
                }
            }
            let hlit = blk.hlit as usize;
            let hdist = blk.hdist as usize;
            if lens.len() < hlit + hdist {
                return Err(DError::Container(
                    "code-length stream is short of hlit+hdist",
                ));
            }
            blk.ll = lens[..hlit].to_vec();
            blk.dd = lens[hlit..hlit + hdist].to_vec();
        } else if bt == 1 {
            blk.hlit = 288;
            blk.hdist = 30;
            blk.ll = fixed_ll();
            blk.dd = fixed_d();
        } else {
            // btype 0: stored
            let ln = c.uv()? as usize;
            blk.len = ln;
            blk.raw = c.take(ln)?.to_vec();
            blocks.push(blk);
            continue;
        }
        let mut syms: Vec<Tok> = Vec::new();
        loop {
            let tag = c.u8()?;
            match tag {
                0 => syms.push(Tok::Lit(c.u8()?)),
                1 => {
                    let raw = c.uv()?;
                    if raw < 257 {
                        return Err(DError::Container("length symbol below 257"));
                    }
                    let li = raw - 257;
                    if li > 30 {
                        return Err(DError::LengthCodeTooLarge { sym: raw as u16 });
                    }
                    let e = c.uv()? as u16;
                    syms.push(Tok::Match { li: li as u8, e });
                    let ds = c.uv()?;
                    if ds > 31 {
                        return Err(DError::DistanceCodeTooLarge { ds: ds as u16 });
                    }
                    let de = c.uv()? as u16;
                    syms.push(Tok::Dist { ds: ds as u8, de });
                }
                2 => {
                    syms.push(Tok::End);
                    break;
                }
                _ => return Err(DError::Container("bad symbol tag")),
            }
        }
        blk.syms = syms;
        blocks.push(blk);
    }
    let hdr_len = q - pos; // 2 for a zlib stream, 0 for raw deflate
    let used_in_body = c.p;
    let defl = replay(&blocks, bound)?;
    let mut body = hdr;
    body.extend_from_slice(&defl);
    let mut used = used_in_body;
    if kind == 2 {
        let trailer = take(c.b, used, 4)?;
        body.extend_from_slice(trailer);
        used += 4;
    }
    // probe.py measured `used` from before the header (`st = pos`), so the header counts.
    Ok((body, used + hdr_len))
}

/// The inverse: read the container and rebuild the original file.
pub fn read_stream(buf: &[u8]) -> DResult<Vec<u8>> {
    let mut r = Rd::new(buf);
    let magic = r.take(4)?;
    if magic != b"DFL1" {
        return Err(DError::Container("bad magic"));
    }
    let orig_size = r.uv()? as usize;
    let nseg = r.uv()? as usize;
    let litlen = r.uv()? as usize;
    struct Tab {
        litlen: usize,
        kind: u8,
        pl: usize,
        lens: Vec<usize>,
        skel: Vec<usize>,
        skl: usize,
    }
    let mut tab: Vec<Tab> = Vec::with_capacity(nseg.min(1 << 16));
    for _ in 0..nseg {
        let ll = r.uv()? as usize;
        // The declared compressed length is not needed to rebuild; the whole-file comparison
        // is what holds it to account (and the payload-length assert below).
        let _cl = r.uv()? as usize;
        let kind = r.u8()?;
        let pl = r.uv()? as usize;
        let mut lens = Vec::new();
        let mut skel = Vec::new();
        let mut skl = 0usize;
        if kind == 2 {
            let cnt = r.uv()? as usize;
            lens.reserve(cnt.min(1 << 16));
            for _ in 0..cnt {
                lens.push(r.uv()? as usize);
            }
            let ns = r.uv()? as usize;
            skel.reserve(ns.min(1 << 16));
            for _ in 0..ns {
                skel.push(r.uv()? as usize);
            }
            skl = r.uv()? as usize;
        }
        tab.push(Tab {
            litlen: ll,
            kind,
            pl,
            lens,
            skel,
            skl,
        });
    }
    let litblob = r.take(litlen)?;
    let mut paypos = r.p;
    // probe.py computed this as len(buf) - sum(pl); assert the two agree.
    let sum_pl: usize = tab.iter().map(|t| t.pl).sum();
    debug_assert_eq!(paypos, buf.len().saturating_sub(sum_pl));

    // A container may declare any original size; reserving it blindly would be an
    // unbounded allocation. The declared size can never exceed what the payloads can
    // produce, and each segment below is held to the remaining budget.
    let mut out: Vec<u8> = Vec::with_capacity(orig_size.min(buf.len().saturating_mul(1024)));
    let mut litpos = 0usize;
    for t in &tab {
        let lit = take(litblob, litpos, t.litlen)?;
        out.extend_from_slice(lit);
        litpos += t.litlen;
        if t.pl < t.skl {
            return Err(DError::Container("payload shorter than its skeleton"));
        }
        let pay_end = paypos
            .checked_add(t.pl)
            .ok_or(DError::Container("payload end overflow"))?;
        if pay_end > buf.len() {
            return Err(DError::Container("payload past end of container"));
        }
        if out.len() > orig_size {
            return Err(DError::OutputOverflow {
                need: out.len() as u64,
                bound: orig_size as u64,
            });
        }
        let budget = orig_size.saturating_sub(out.len()) as u64;
        let skelblob = take(buf, paypos, t.skl)?;
        let (body, used) = deser(buf, paypos + t.skl, t.kind, pay_end, Some(budget))?;
        if used != t.pl - t.skl {
            return Err(DError::PayloadMismatch {
                used,
                declared: t.pl - t.skl,
            });
        }
        paypos = pay_end;
        if t.kind == 1 {
            out.extend_from_slice(&body);
        } else {
            let mut zp = 0usize;
            let mut sp = 0usize;
            for (idx, &l) in t.lens.iter().enumerate() {
                let piece = take(&body, zp, l)?;
                out.extend_from_slice(piece);
                zp += l;
                if idx < t.skel.len() {
                    let n = t.skel[idx];
                    let run = take(skelblob, sp, n)?;
                    out.extend_from_slice(run);
                    sp += n;
                }
            }
            out.extend_from_slice(take(skelblob, sp, skelblob.len() - sp)?);
        }
    }
    out.extend_from_slice(take(litblob, litpos, litblob.len() - litpos)?);
    if out.len() != orig_size {
        return Err(DError::Container(
            "rebuilt size differs from the declared size",
        ));
    }
    Ok(out)
}
// ---------------------------------------------------------------------------------------
// The surface the container calls
// ---------------------------------------------------------------------------------------

/// One discovered segment, as the replay container needs it.
pub struct Seg0 {
    pub off: usize,
    pub clen: usize,
    /// 1 = raw deflate, 2 = zlib (PNG IDAT). Kind 3 is the GIF kind and never appears here.
    pub kind: u8,
    pub payload: Vec<u8>,
    /// kind 2 only: the IDAT run lengths and the chunk skeleton between them.
    pub lens: Vec<usize>,
    pub skel: Vec<Vec<u8>>,
}

/// Nothing was found, versus something was found and is wrong.
///
/// The distinction is the error discipline the whole round turns on: a container this file
/// does not understand is *not applicable* and the composite must be able to carry on with
/// the other segment type, while a container it does understand and cannot replay is a
/// failure and must stop the transform.
pub enum Discovered {
    Segments(Vec<Seg0>),
    NotApplicable(&'static str),
}

/// Every deflate segment in `d`, or `NotApplicable` when this file has no container it
/// understands. Never panics: `build_stream` is the proven parser and its errors are
/// carried out as values.
pub fn discover(d: &[u8]) -> Result<Discovered, DError> {
    match build_stream(d) {
        Ok(st) => Ok(Discovered::Segments(
            st.segs
                .into_iter()
                .map(|s| Seg0 {
                    off: s.off,
                    clen: s.clen,
                    kind: s.kind,
                    payload: s.payload,
                    lens: s.lens,
                    skel: s.skel,
                })
                .collect(),
        )),
        Err(DError::NotApplicable(w)) => Ok(Discovered::NotApplicable(w)),
        Err(e) => Err(e),
    }
}

/// Rebuild one record's bytes. `skl` is the skeleton prefix length the container's table
/// declares for a kind-2 record, and `bound` is the remaining output budget.
pub fn rebuild(
    kind: u8,
    payload: &[u8],
    skl: usize,
    bound: Option<u64>,
) -> Result<Vec<u8>, DError> {
    if skl > payload.len() {
        return Err(DError::Container("payload shorter than its skeleton"));
    }
    let (body, used) = deser(payload, skl, kind, payload.len(), bound)?;
    if used != payload.len() - skl {
        return Err(DError::PayloadMismatch {
            used,
            declared: payload.len() - skl,
        });
    }
    Ok(body)
}

/// The skeleton prefix a payload carries for `kind`: zero for raw deflate, the chunk
/// skeleton's length for zlib. The container's table repeats this, and the reader checks
/// the two agree by construction (it slices exactly `skl` bytes before the deflate body).
pub fn skeleton_len(skel: &[Vec<u8>]) -> usize {
    skel.iter().map(|r| r.len()).sum()
}

/// The magics a deflate container can start with, for the cheap admission test the vote
/// runs before it parses anything: a PNG signature at offset 0, a gzip header at offset 0,
/// or a zip end-of-central-directory record anywhere. `detect` is the authority - this is a
/// *necessary* condition only, so a `false` here is a file `discover` would also decline.
pub fn looks_like_container(d: &[u8]) -> bool {
    (d.len() >= 8 && d[..8] == PNG_SIG)
        || (d.len() >= 3 && d[0] == 0x1f && d[1] == 0x8b && d[2] == 0x08)
        || rfind(d, b"PK\x05\x06").is_some()
}
