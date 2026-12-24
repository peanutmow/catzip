// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! The GIF LZW segment: a `DFL1` record kind that restates a GIF as structure + palette pixels.
//!
//! Shared by a measurement probe and a measurement probe through `#[path]`, so the
//! gzip/zip/PNG half of the container probe and this half are one program with one container
//! and one error discipline.
//!
//! A GIF's 154,867 stored bytes in `media`'s pptx are 148,993 B of LZW code stream plus 5,874 B
//! of headers, palettes, descriptors and extensions. The code stream is near-random to a general
//! coder; the pixels behind it are not. So the segment
//!
//! * keeps the **skeleton** - the GIF's own bytes with each image's sub-block chain removed,
//! * keeps the **palette indices** of every frame, concatenated (and optionally vertically
//!   differenced), and
//! * keeps a small table of the four things a replay cannot derive: each frame's index count,
//!   its minimum code size, the sub-block run length, and the trailing padding bits.
//!
//! Nothing is re-encoded: the replay emits the same clear-code schedule, the same code widths
//! (a pure function of the code sequence), the same sub-block boundaries and the same padding,
//! and every frame is replayed and compared against its original bytes *before* a segment is
//! offered, so a stream this build cannot reproduce is refused rather than recorded.
//!
//! ## The segment payload
//!
//! ```text
//! uvarint(skel_len) uvarint(index_len) uvarint(n_frames) u8 run u8 gflags
//! n_frames x { uvarint(index_count) u8 fflags u8 mcs u8 tail_byte u8 tail_used
//!              [fflags&1 == 0: uvarint(n) u8 size[n]]
//!              [fflags&2 == 0: uvarint(n) uvarint(pos[n])]
//!              [fflags&4 != 0: uvarint(n) u8 extra[n]] }
//! skel_blob  (skel_len bytes: the GIF with every chain removed)
//! index_blob (index_len bytes: every frame's pixels, frame after frame)
//! ```
//!
//! `gflags` bit 0 says the index blob is stored as each row's vertical difference, which is
//! exact and needs no rectangle table: the inverse reads the rectangle off the image descriptor
//! it is already copying.
//!
//! ## Why the skeleton is not walked for its chains
//!
//! In the source GIF each chain sits after its image's minimum code size byte and is framed by
//! its own length bytes. Removing it leaves a stream this module can walk with exactly one extra
//! fact per image (its index count), which is why the table is 1,616 B for 267 frames rather than
//! a byte budget per chain.

#![allow(dead_code)]

// ----------------------------------------------------------------------------------- errors

/// Why a GIF segment was not offered. [`GifError::NotApplicable`] is answered for anything this
/// module does not recognise - never a panic, and never a partially applied transform.
#[derive(Debug)]
pub enum GifError {
    /// Not a GIF, or not a shape this module replays.
    NotApplicable(&'static str),
    /// A GIF structure this module understands but cannot reproduce.
    Unsupported(String),
    /// The input claims to be a GIF and is damaged.
    Malformed(&'static str),
    /// The inverse did not reproduce the bytes it was built from.
    RoundTrip(String),
}

impl std::fmt::Display for GifError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GifError::NotApplicable(w) => write!(f, "not applicable: {w}"),
            GifError::Unsupported(w) => write!(f, "unsupported: {w}"),
            GifError::Malformed(w) => write!(f, "malformed: {w}"),
            GifError::RoundTrip(w) => write!(f, "round trip: {w}"),
        }
    }
}

pub type GResult<T> = Result<T, GifError>;

// ----------------------------------------------------------------------------------- varints

pub fn put_uv(v: &mut Vec<u8>, mut n: u64) {
    loop {
        let b = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            v.push(b);
            return;
        }
        v.push(b | 0x80);
    }
}

pub fn get_uv(d: &[u8], i: &mut usize) -> Option<u64> {
    let mut n = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *d.get(*i)?;
        *i += 1;
        n |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some(n);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

fn uv_len(mut n: u64) -> usize {
    let mut k = 1;
    while n >= 0x80 {
        n >>= 7;
        k += 1;
    }
    k
}

// --------------------------------------------------------------------------------- LZW decode

const NO_CODE: u16 = 0xffff;

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        BitReader { data, pos: 0 }
    }
    fn read(&mut self, n: u8) -> Option<u16> {
        let mut v = 0u32;
        for i in 0..n {
            let byte = *self.data.get(self.pos >> 3)?;
            let bit = (byte >> (self.pos & 7)) & 1;
            v |= (bit as u32) << i;
            self.pos += 1;
        }
        Some(v as u16)
    }
}

struct LzwDecoded {
    indices: Vec<u8>,
    /// Index positions at which a clear code was read (position 0 for the leading one).
    clears: Vec<u32>,
    /// Width of every code read, in order - the replay cross-check.
    widths: Vec<u8>,
    /// Bits consumed by the codes themselves, including the final EOI.
    bits_used: usize,
}

fn lzw_decode(payload: &[u8], mcs: u8) -> GResult<LzwDecoded> {
    let clear = 1u16 << mcs;
    let eoi = clear + 1;
    let mut suffix = vec![0u8; 4096];
    let mut prefix = vec![NO_CODE; 4096];
    for (i, slot) in suffix.iter_mut().take(clear as usize).enumerate() {
        *slot = i as u8;
    }
    let mut indices: Vec<u8> = Vec::new();
    let mut clears: Vec<u32> = Vec::new();
    let mut widths: Vec<u8> = Vec::new();
    let mut next: u16 = clear + 2;
    let mut w: u16 = mcs as u16 + 1;
    let mut prev: Option<u16> = None;
    let mut br = BitReader::new(payload);
    let mut stack: Vec<u8> = Vec::with_capacity(4096);
    let mut codes = 0usize;
    loop {
        let Some(code) = br.read(w as u8) else {
            return Err(GifError::Malformed(
                "LZW stream ended before the end-of-information code",
            ));
        };
        widths.push(w as u8);
        codes += 1;
        if codes > 1 << 24 {
            return Err(GifError::Malformed("LZW stream did not terminate"));
        }
        if code == clear {
            clears.push(indices.len() as u32);
            next = clear + 2;
            w = mcs as u16 + 1;
            prev = None;
            continue;
        }
        if code == eoi {
            break;
        }
        match prev {
            None => {
                if code >= clear {
                    return Err(GifError::Malformed(
                        "first code after a clear is not a literal",
                    ));
                }
                indices.push(code as u8);
            }
            Some(p) => {
                let mut c = code;
                stack.clear();
                if c >= next {
                    if c != next {
                        return Err(GifError::Malformed(
                            "LZW code above the next free dictionary slot",
                        ));
                    }
                    // "KwKwK": the code being defined right now, string(prev) + first(prev).
                    let mut k = p;
                    while k >= clear {
                        stack.push(suffix[k as usize]);
                        if prefix[k as usize] == NO_CODE || stack.len() > 4096 {
                            return Err(GifError::Malformed("LZW dictionary chain is broken"));
                        }
                        k = prefix[k as usize];
                    }
                    stack.push(k as u8);
                    for &b in stack.iter().rev() {
                        indices.push(b);
                    }
                    indices.push(*stack.last().unwrap());
                } else {
                    while c >= clear {
                        stack.push(suffix[c as usize]);
                        if prefix[c as usize] == NO_CODE || stack.len() > 4096 {
                            return Err(GifError::Malformed("LZW dictionary chain is broken"));
                        }
                        c = prefix[c as usize];
                    }
                    stack.push(c as u8);
                    for &b in stack.iter().rev() {
                        indices.push(b);
                    }
                }
                // The entry this code creates: string(prev) + first(string(code)).
                let first = *stack
                    .last()
                    .ok_or(GifError::Malformed("empty LZW string"))?;
                if next < 4096 {
                    prefix[next as usize] = p;
                    suffix[next as usize] = first;
                    next += 1;
                    if next == (1u16 << w) && w < 12 {
                        w += 1;
                    }
                }
            }
        }
        prev = Some(code);
    }
    if indices.is_empty() {
        return Err(GifError::Malformed("LZW stream carries no pixels"));
    }
    Ok(LzwDecoded {
        indices,
        clears,
        widths,
        bits_used: br.pos,
    })
}

// --------------------------------------------------------------------------------- LZW replay

struct BitWriter {
    out: Vec<u8>,
    pos: usize,
}

impl BitWriter {
    fn new() -> Self {
        BitWriter {
            out: Vec::new(),
            pos: 0,
        }
    }
    fn write(&mut self, v: u16, n: u8) {
        for i in 0..n {
            if self.pos & 7 == 0 {
                self.out.push(0);
            }
            let bit = ((v >> i) & 1) as u8;
            let last = self.out.len() - 1;
            self.out[last] |= bit << (self.pos & 7);
            self.pos += 1;
        }
    }
}

/// Replay the code stream for `indices` under a recorded clear schedule.
///
/// The width of each code comes from the decoder's own state machine, advanced once per code,
/// so the replay is the original stream rather than an equivalent one. Two counters and they
/// are not the same number: `next` is the slot this encoder hands to the entry it is creating
/// now, `sched` is the *decoder's* slot counter, which lags by one and is what the width growth
/// is defined by. Feeding the schedule from `next` grew the codes one emission early.
#[allow(unused_assignments)] // the last code's schedule update is deliberately not read
pub fn lzw_encode(indices: &[u8], mcs: u8, clears: &[u32]) -> (Vec<u8>, Vec<u8>) {
    let clear = 1u16 << mcs;
    let eoi = clear + 1;
    let mut bw = BitWriter::new();
    // A generation stamp instead of a 2 MiB clear per frame: clearing the table 267 times was
    // the whole cost of an early version's inverse pass.
    let mut dict = vec![0u16; 4096 * 256];
    let mut stamp = vec![0u32; 4096 * 256];
    let mut gen: u32 = 0;
    let mut widths: Vec<u8> = Vec::new();
    let mut next: u16 = clear + 2;
    let mut sched: u16 = clear + 2;
    let mut w: u16 = mcs as u16 + 1;
    let mut k: usize = 0;
    let mut ci = 0usize;
    macro_rules! emit {
        ($v:expr) => {{
            bw.write($v, w as u8);
            widths.push(w as u8);
            if k >= 1 && sched < 4096 {
                sched += 1;
                if sched == (1u16 << w) && w < 12 {
                    w += 1;
                }
            }
            k += 1;
        }};
    }
    macro_rules! restart {
        () => {{
            gen = gen.wrapping_add(1);
            next = clear + 2;
            sched = clear + 2;
            w = mcs as u16 + 1;
            k = 0;
        }};
    }
    while ci < clears.len() && clears[ci] == 0 {
        emit!(clear);
        restart!();
        ci += 1;
    }
    if !indices.is_empty() {
        let mut cur: u16 = indices[0] as u16;
        let mut i = 1usize;
        while i < indices.len() {
            if ci < clears.len() && clears[ci] == i as u32 {
                emit!(cur);
                emit!(clear);
                restart!();
                ci += 1;
                cur = indices[i] as u16;
                i += 1;
                continue;
            }
            let b = indices[i];
            let key = (cur as usize) * 256 + b as usize;
            let e = if stamp[key] == gen { dict[key] } else { 0 };
            if e != 0 {
                cur = e;
                i += 1;
            } else {
                emit!(cur);
                if next < 4096 {
                    dict[key] = next;
                    stamp[key] = gen;
                    next += 1;
                }
                cur = b as u16;
                i += 1;
            }
        }
        emit!(cur);
    }
    emit!(eoi);
    (bw.out, widths)
}

// ---------------------------------------------------------------------------------- the parser

pub struct Frame {
    pub w: u16,
    pub h: u16,
    /// Offset in the GIF of the first sub-block length byte of this frame's code stream.
    pub chain_off: usize,
    pub chain_len: usize,
    pub indices: Vec<u8>,
    pub mcs: u8,
    pub subblocks: Vec<u8>,
    pub clears: Vec<u32>,
    pub tail_byte: u8,
    pub tail_used: u8,
    pub extra_tail: Vec<u8>,
}

pub struct Parsed {
    pub start: usize,
    /// Offset just past the trailer.
    pub end: usize,
    pub frames: Vec<Frame>,
}

pub const EXT_LABELS: [u8; 4] = [0x01, 0xf9, 0xfe, 0xff];
pub const GIF_MAGICS: [&[u8; 6]; 2] = [b"GIF89a", b"GIF87a"];

pub fn is_gif_magic(m: &[u8]) -> bool {
    m.len() >= 6 && GIF_MAGICS.iter().any(|g| m[..6] == g[..])
}

/// Walk one sub-block chain. Returns (sizes including the terminating 0, its start, its end).
pub fn sub_block_chain(data: &[u8], pos: usize) -> Option<(Vec<u8>, usize, usize)> {
    let mut sizes = Vec::new();
    let mut p = pos;
    loop {
        let n = *data.get(p)? as usize;
        sizes.push(n as u8);
        p += 1;
        if n == 0 {
            break;
        }
        if p + n > data.len() {
            return None;
        }
        p += n;
        if sizes.len() > 1 << 20 {
            return None;
        }
    }
    Some((sizes, pos, p))
}

/// Parse one GIF out of `data` at `start`, decoding and replaying every frame.
///
/// The replay is the gate: a frame whose stream this module cannot reproduce byte for byte is
/// [`GifError::Unsupported`], and the caller must not offer the segment.
pub fn parse_gif(data: &[u8], start: usize) -> GResult<Parsed> {
    let mut p = start;
    let magic = data
        .get(p..p + 6)
        .ok_or(GifError::NotApplicable("truncated GIF header"))?;
    if !is_gif_magic(magic) {
        return Err(GifError::NotApplicable("no GIF87a/GIF89a header"));
    }
    p += 6;
    let lsd = data
        .get(p..p + 7)
        .ok_or(GifError::Malformed("truncated logical screen descriptor"))?;
    let packed = lsd[4];
    p += 7;
    if packed & 0x80 != 0 {
        let n = 3usize << ((packed & 7) + 1);
        p = p.saturating_add(n);
        if p > data.len() {
            return Err(GifError::Malformed("truncated global colour table"));
        }
    }
    let mut frames = Vec::new();
    loop {
        let intro = *data
            .get(p)
            .ok_or(GifError::Malformed("truncated block stream"))?;
        match intro {
            0x3b => {
                p += 1;
                return Ok(Parsed {
                    start,
                    end: p,
                    frames,
                });
            }
            0x21 => {
                let label = *data
                    .get(p + 1)
                    .ok_or(GifError::Malformed("truncated extension"))?;
                if !EXT_LABELS.contains(&label) {
                    return Err(GifError::NotApplicable("unknown extension label"));
                }
                let (_, _, end) = sub_block_chain(data, p + 2)
                    .ok_or(GifError::Malformed("truncated extension sub-blocks"))?;
                p = end;
            }
            0x2c => {
                let desc = data
                    .get(p..p + 10)
                    .ok_or(GifError::Malformed("truncated image descriptor"))?;
                let fw = u16::from_le_bytes([desc[5], desc[6]]);
                let fh = u16::from_le_bytes([desc[7], desc[8]]);
                let ipacked = desc[9];
                if ipacked & 0x40 != 0 {
                    return Err(GifError::NotApplicable("interlaced frame"));
                }
                p += 10;
                if ipacked & 0x80 != 0 {
                    let n = 3usize << ((ipacked & 7) + 1);
                    p = p.saturating_add(n);
                    if p > data.len() {
                        return Err(GifError::Malformed("truncated local colour table"));
                    }
                }
                let mcs = *data
                    .get(p)
                    .ok_or(GifError::Malformed("truncated LZW minimum code size"))?;
                if !(2..=8).contains(&mcs) {
                    return Err(GifError::NotApplicable(
                        "LZW minimum code size is out of range",
                    ));
                }
                p += 1;
                let (sizes, chain_off, end) = sub_block_chain(data, p)
                    .ok_or(GifError::Malformed("truncated LZW sub-blocks"))?;
                let chain_len = end - chain_off;
                let mut payload = Vec::new();
                let mut q = chain_off;
                for &s in &sizes {
                    let n = s as usize;
                    q += 1;
                    if n == 0 {
                        break;
                    }
                    payload.extend_from_slice(&data[q..q + n]);
                    q += n;
                }
                let dec = lzw_decode(&payload, mcs)?;
                if dec.bits_used > payload.len() * 8 {
                    return Err(GifError::Malformed("code stream overruns its sub-blocks"));
                }
                let whole = dec.bits_used / 8;
                let used = dec.bits_used % 8;
                let (tail_byte, tail_used, extra_from) = if used == 0 {
                    (
                        payload.get(whole.saturating_sub(1)).copied().unwrap_or(0),
                        8u8,
                        whole,
                    )
                } else {
                    (
                        payload.get(whole).copied().unwrap_or(0),
                        used as u8,
                        whole + 1,
                    )
                };
                let extra_tail = payload.get(extra_from..).unwrap_or(&[]).to_vec();
                // The writer's self-check: replay and compare before this frame is recorded.
                let (replay, widths) = lzw_encode(&dec.indices, mcs, &dec.clears);
                if widths != dec.widths {
                    return Err(GifError::Unsupported(format!(
                        "code-width schedule does not replay ({} codes vs {})",
                        widths.len(),
                        dec.widths.len()
                    )));
                }
                if replay.len() != extra_from {
                    return Err(GifError::Unsupported(format!(
                        "replayed code stream is {} bytes, original is {}",
                        replay.len(),
                        extra_from
                    )));
                }
                let mut rebuilt = replay;
                let last = match rebuilt.len() {
                    0 => return Err(GifError::Unsupported("empty replay".into())),
                    n => n - 1,
                };
                let keep: u8 = if tail_used >= 8 {
                    0xff
                } else {
                    (1u8 << tail_used) - 1
                };
                rebuilt[last] = (rebuilt[last] & keep) | (tail_byte & !keep);
                rebuilt.extend_from_slice(&extra_tail);
                if rebuilt != payload {
                    return Err(GifError::Unsupported(
                        "replayed LZW stream does not reproduce the original".into(),
                    ));
                }
                frames.push(Frame {
                    w: fw,
                    h: fh,
                    chain_off,
                    chain_len,
                    indices: dec.indices,
                    mcs,
                    subblocks: sizes,
                    clears: dec.clears,
                    tail_byte,
                    tail_used,
                    extra_tail,
                });
                p = end;
            }
            _ => return Err(GifError::NotApplicable("unknown block introducer")),
        }
        if frames.len() > 1 << 16 {
            return Err(GifError::Unsupported("too many frames".into()));
        }
    }
}

// ----------------------------------------------------------------------------- plane predictor

/// The row predictor: each index becomes its vertical difference.
///
/// Palette indices are not ordered, so a difference is only meaningful inside one frame, and
/// `up` is the one that pays a *coder*: on the concatenated index stream brotli -q 11 takes
/// 23,614 B to 20,385 (+13.7 %), where the horizontal difference *costs* 3,332 B (26,946).
/// Through `cat` it does not transfer (+1,671 B at -b 64M, -491 B at the shipped geometry), which
/// is why the flag exists and files it as refused rather than shipped.
pub fn predict_up(indices: &[u8], w: usize, h: usize, inverse: bool) -> Vec<u8> {
    let mut o = indices.to_vec();
    if w == 0 || h == 0 {
        return o;
    }
    if inverse {
        for y in 1..h {
            let row = y * w;
            for x in 0..w {
                let i = row + x;
                if i < o.len() {
                    o[i] = o[i].wrapping_add(o[i - w]);
                }
            }
        }
    } else {
        for y in (1..h).rev() {
            let row = y * w;
            for x in 0..w {
                let i = row + x;
                if i < o.len() {
                    o[i] = o[i].wrapping_sub(o[i - w]);
                }
            }
        }
    }
    o
}

fn is_canonical_subblocks(sizes: &[u8], run: u8) -> bool {
    let n = sizes.len();
    if n < 2 || sizes[n - 1] != 0 || run == 0 {
        return false;
    }
    let last = sizes[n - 2];
    sizes[..n - 2].iter().all(|&s| s == run) && last <= run
}

fn is_canonical_clears(clears: &[u32]) -> bool {
    clears == [0]
}

fn modal_run(frames: &[Frame]) -> u8 {
    let mut counts = [0u32; 256];
    for f in frames {
        if f.subblocks.len() > 2 {
            for &s in &f.subblocks[..f.subblocks.len() - 2] {
                counts[s as usize] += 1;
            }
        }
    }
    let mut best = 255u8;
    let mut best_n = 0u32;
    for (i, &c) in counts.iter().enumerate() {
        if c > best_n && i != 0 {
            best_n = c;
            best = i as u8;
        }
    }
    best
}

fn canonical_sizes(len: usize, run: u8) -> Vec<u8> {
    let run = run.max(1) as usize;
    let mut v = Vec::new();
    let mut left = len;
    while left >= run {
        v.push(run as u8);
        left -= run;
    }
    v.push(left as u8);
    v.push(0);
    v
}

pub const F_CANON_SUBBLOCKS: u8 = 1 << 0;
pub const F_CANON_CLEARS: u8 = 1 << 1;
pub const F_EXTRA_TAIL: u8 = 1 << 2;
pub const G_PREDICT_UP: u8 = 1 << 0;

/// Stats a caller prints, and the evidence that nothing was stored that did not have to be.
pub struct SegmentStats {
    pub frames: usize,
    pub indices: usize,
    pub lzw_bytes: usize,
    pub skel_bytes: usize,
    pub payload_bytes: usize,
    pub canonical_frames: usize,
    pub predicted: bool,
    pub clears: usize,
}

/// Build the segment payload for the GIF occupying `data[start..]`.
///
/// `Ok(None)` is "not applicable" for a candidate that is not a GIF; a GIF that parses but cannot
/// be replayed is `Err(Unsupported)`. Both are refusals, and neither is a panic.
pub fn build_segment(
    data: &[u8],
    start: usize,
    want_predict: bool,
) -> GResult<Option<(Vec<u8>, SegmentStats)>> {
    if !is_gif_magic(data.get(start..).unwrap_or(&[])) {
        return Ok(None);
    }
    let parsed = parse_gif(data, start)?;
    if parsed.frames.is_empty() {
        return Ok(None);
    }
    let gif = &data[parsed.start..parsed.end];
    let run = modal_run(&parsed.frames);
    // The predictor is only defined on a rectangular plane, so it is offered to a GIF all of
    // whose frames decode to exactly their descriptor's pixel count.
    let predict = want_predict
        && parsed
            .frames
            .iter()
            .all(|f| f.w > 0 && f.h > 0 && f.indices.len() == f.w as usize * f.h as usize);
    let mut skel: Vec<u8> = Vec::with_capacity(gif.len());
    let mut index_blob: Vec<u8> =
        Vec::with_capacity(parsed.frames.iter().map(|f| f.indices.len()).sum());
    let mut prev = 0usize;
    for f in &parsed.frames {
        let rel = f.chain_off - parsed.start;
        skel.extend_from_slice(&gif[prev..rel]);
        if predict {
            index_blob.extend_from_slice(&predict_up(
                &f.indices,
                f.w as usize,
                f.h as usize,
                false,
            ));
        } else {
            index_blob.extend_from_slice(&f.indices);
        }
        prev = rel + f.chain_len;
    }
    skel.extend_from_slice(&gif[prev..]);

    let mut p: Vec<u8> = Vec::with_capacity(skel.len() + index_blob.len() + 64);
    put_uv(&mut p, skel.len() as u64);
    put_uv(&mut p, index_blob.len() as u64);
    put_uv(&mut p, parsed.frames.len() as u64);
    p.push(run);
    p.push(if predict { G_PREDICT_UP } else { 0 });
    let mut canonical = 0usize;
    let mut clears = 0usize;
    for f in &parsed.frames {
        put_uv(&mut p, f.indices.len() as u64);
        let canon_sub = is_canonical_subblocks(&f.subblocks, run);
        let canon_clr = is_canonical_clears(&f.clears);
        let mut flags = 0u8;
        if canon_sub {
            flags |= F_CANON_SUBBLOCKS;
        }
        if canon_clr {
            flags |= F_CANON_CLEARS;
        }
        if !f.extra_tail.is_empty() {
            flags |= F_EXTRA_TAIL;
        }
        p.push(flags);
        p.push(f.mcs);
        p.push(f.tail_byte);
        p.push(f.tail_used);
        if !canon_sub {
            put_uv(&mut p, f.subblocks.len() as u64);
            p.extend_from_slice(&f.subblocks);
        }
        if !canon_clr {
            put_uv(&mut p, f.clears.len() as u64);
            for &c in &f.clears {
                put_uv(&mut p, c as u64);
            }
            clears += f.clears.len();
        }
        if !f.extra_tail.is_empty() {
            put_uv(&mut p, f.extra_tail.len() as u64);
            p.extend_from_slice(&f.extra_tail);
        }
        if canon_sub && canon_clr {
            canonical += 1;
        }
    }
    p.extend_from_slice(&skel);
    p.extend_from_slice(&index_blob);
    let stats = SegmentStats {
        frames: parsed.frames.len(),
        indices: index_blob.len(),
        lzw_bytes: parsed.frames.iter().map(|f| f.chain_len).sum(),
        skel_bytes: skel.len(),
        payload_bytes: p.len(),
        canonical_frames: canonical,
        predicted: predict,
        clears: if clears == 0 {
            parsed.frames.len()
        } else {
            parsed.frames.len() - clears
        },
    };
    Ok(Some((p, stats)))
}

// ------------------------------------------------------------------------------- the inverse

struct FrameRec {
    index_count: usize,
    flags: u8,
    mcs: u8,
    tail_byte: u8,
    tail_used: u8,
    subblocks: Vec<u8>,
    clears: Vec<u32>,
    extra_tail: Vec<u8>,
}

/// Rebuild the GIF from a segment payload. `clen` is the length the container declared, and the
/// result must be exactly that long - the same contract `deser` gives the deflate kinds.
pub fn rebuild_segment(payload: &[u8], clen: usize) -> GResult<Vec<u8>> {
    let mut i = 0usize;
    let skel_len =
        get_uv(payload, &mut i).ok_or(GifError::Malformed("truncated payload"))? as usize;
    let index_len =
        get_uv(payload, &mut i).ok_or(GifError::Malformed("truncated payload"))? as usize;
    let n_frames =
        get_uv(payload, &mut i).ok_or(GifError::Malformed("truncated payload"))? as usize;
    if n_frames == 0 || n_frames > 1 << 16 {
        return Err(GifError::Malformed("absurd frame count"));
    }
    let run = *payload.get(i).ok_or(GifError::Malformed("truncated run"))?;
    let gflags = *payload
        .get(i + 1)
        .ok_or(GifError::Malformed("truncated flags"))?;
    i += 2;
    if gflags & !G_PREDICT_UP != 0 {
        return Err(GifError::Malformed("unknown segment flag"));
    }
    let mut recs: Vec<FrameRec> = Vec::with_capacity(n_frames);
    for _ in 0..n_frames {
        let index_count =
            get_uv(payload, &mut i).ok_or(GifError::Malformed("truncated index count"))? as usize;
        if index_count > (64 << 20) {
            return Err(GifError::Malformed("index count beyond the block bound"));
        }
        let flags = *payload
            .get(i)
            .ok_or(GifError::Malformed("truncated flags"))?;
        let mcs = *payload
            .get(i + 1)
            .ok_or(GifError::Malformed("truncated code size"))?;
        let tail_byte = *payload
            .get(i + 2)
            .ok_or(GifError::Malformed("truncated tail"))?;
        let tail_used = *payload
            .get(i + 3)
            .ok_or(GifError::Malformed("truncated tail"))?;
        i += 4;
        if flags & !(F_CANON_SUBBLOCKS | F_CANON_CLEARS | F_EXTRA_TAIL) != 0 {
            return Err(GifError::Malformed("unknown frame flag"));
        }
        let mut subblocks = Vec::new();
        if flags & F_CANON_SUBBLOCKS == 0 {
            let n = get_uv(payload, &mut i).ok_or(GifError::Malformed("truncated sizes"))? as usize;
            if n > 1 << 22 {
                return Err(GifError::Malformed("absurd sub-block count"));
            }
            subblocks.extend_from_slice(
                payload
                    .get(i..i + n)
                    .ok_or(GifError::Malformed("truncated sub-block list"))?,
            );
            i += n;
        }
        let mut clears = Vec::new();
        if flags & F_CANON_CLEARS != 0 {
            clears.push(0);
        } else {
            let n =
                get_uv(payload, &mut i).ok_or(GifError::Malformed("truncated clears"))? as usize;
            if n > 1 << 22 {
                return Err(GifError::Malformed("absurd clear count"));
            }
            for _ in 0..n {
                clears.push(
                    get_uv(payload, &mut i).ok_or(GifError::Malformed("truncated clear list"))?
                        as u32,
                );
            }
        }
        let mut extra_tail = Vec::new();
        if flags & F_EXTRA_TAIL != 0 {
            let n =
                get_uv(payload, &mut i).ok_or(GifError::Malformed("truncated tail len"))? as usize;
            if n > 1 << 20 {
                return Err(GifError::Malformed("absurd LZW tail"));
            }
            extra_tail.extend_from_slice(
                payload
                    .get(i..i + n)
                    .ok_or(GifError::Malformed("truncated LZW tail"))?,
            );
            i += n;
        }
        recs.push(FrameRec {
            index_count,
            flags,
            mcs,
            tail_byte,
            tail_used,
            subblocks,
            clears,
            extra_tail,
        });
    }
    let skel = payload
        .get(i..i + skel_len)
        .ok_or(GifError::Malformed("truncated skeleton"))?;
    let indices_all = payload
        .get(i + skel_len..i + skel_len + index_len)
        .ok_or(GifError::Malformed("truncated index blob"))?;
    if i + skel_len + index_len != payload.len() {
        return Err(GifError::Malformed("payload has trailing bytes"));
    }
    // Walk the skeleton, inserting each frame's replayed chain where its chain used to be.
    let mut out: Vec<u8> = Vec::with_capacity(clen);
    let mut ip = 0usize;
    let mut p = 0usize;
    let magic = skel
        .get(p..p + 6)
        .ok_or(GifError::Malformed("truncated skeleton"))?;
    if !is_gif_magic(magic) {
        return Err(GifError::Malformed("skeleton is not a GIF"));
    }
    out.extend_from_slice(magic);
    p += 6;
    let lsd = skel
        .get(p..p + 7)
        .ok_or(GifError::Malformed("truncated skeleton"))?;
    let packed = lsd[4];
    out.extend_from_slice(lsd);
    p += 7;
    if packed & 0x80 != 0 {
        let n = 3usize << ((packed & 7) + 1);
        out.extend_from_slice(
            skel.get(p..p + n)
                .ok_or(GifError::Malformed("truncated GCT"))?,
        );
        p += n;
    }
    let mut fi = 0usize;
    loop {
        let intro = *skel
            .get(p)
            .ok_or(GifError::Malformed("truncated skeleton"))?;
        match intro {
            0x3b => {
                out.push(0x3b);
                p += 1;
                break;
            }
            0x21 => {
                let label = *skel
                    .get(p + 1)
                    .ok_or(GifError::Malformed("truncated ext"))?;
                if !EXT_LABELS.contains(&label) {
                    return Err(GifError::Malformed("unknown extension label"));
                }
                let (_, _, end) =
                    sub_block_chain(skel, p + 2).ok_or(GifError::Malformed("truncated ext"))?;
                out.extend_from_slice(&skel[p..end]);
                p = end;
            }
            0x2c => {
                let desc = skel
                    .get(p..p + 10)
                    .ok_or(GifError::Malformed("truncated desc"))?;
                let ipacked = desc[9];
                if ipacked & 0x40 != 0 {
                    return Err(GifError::Malformed("interlaced frame in the skeleton"));
                }
                let fw = u16::from_le_bytes([desc[5], desc[6]]) as usize;
                let fh = u16::from_le_bytes([desc[7], desc[8]]) as usize;
                out.extend_from_slice(desc);
                p += 10;
                if ipacked & 0x80 != 0 {
                    let n = 3usize << ((ipacked & 7) + 1);
                    out.extend_from_slice(
                        skel.get(p..p + n)
                            .ok_or(GifError::Malformed("truncated LCT"))?,
                    );
                    p += n;
                }
                let mcs = *skel
                    .get(p)
                    .ok_or(GifError::Malformed("truncated code size"))?;
                out.push(mcs);
                p += 1;
                let f = recs.get(fi).ok_or(GifError::Malformed(
                    "more frames than the segment table holds",
                ))?;
                fi += 1;
                if f.mcs != mcs {
                    return Err(GifError::Malformed(
                        "code size disagrees with the segment table",
                    ));
                }
                let end = ip
                    .checked_add(f.index_count)
                    .ok_or(GifError::Malformed("index blob overrun"))?;
                let raw = indices_all
                    .get(ip..end)
                    .ok_or(GifError::Malformed("truncated index blob"))?;
                ip = end;
                let unpredicted;
                let indices: &[u8] = if gflags & G_PREDICT_UP != 0 {
                    unpredicted = predict_up(raw, fw, fh, true);
                    &unpredicted[..]
                } else {
                    raw
                };
                let (mut codes, _w) = lzw_encode(indices, mcs, &f.clears);
                if codes.is_empty() {
                    return Err(GifError::Malformed("empty LZW replay"));
                }
                let last = codes.len() - 1;
                let keep: u8 = if f.tail_used >= 8 {
                    0xff
                } else {
                    (1u8 << f.tail_used) - 1
                };
                codes[last] = (codes[last] & keep) | (f.tail_byte & !keep);
                codes.extend_from_slice(&f.extra_tail);
                let sizes: Vec<u8> = if f.flags & F_CANON_SUBBLOCKS != 0 {
                    canonical_sizes(codes.len(), run)
                } else {
                    f.subblocks.clone()
                };
                let mut q = 0usize;
                for &s in &sizes {
                    let n = s as usize;
                    out.push(s);
                    if n == 0 {
                        break;
                    }
                    out.extend_from_slice(
                        codes
                            .get(q..q + n)
                            .ok_or(GifError::Malformed("sub-block overruns the replay"))?,
                    );
                    q += n;
                }
                if q != codes.len() {
                    return Err(GifError::Malformed(
                        "sub-block framing does not cover the replay",
                    ));
                }
            }
            _ => return Err(GifError::Malformed("unknown block introducer")),
        }
    }
    if fi != recs.len() {
        return Err(GifError::Malformed(
            "fewer frames than the segment table holds",
        ));
    }
    if p != skel.len() {
        return Err(GifError::Malformed("skeleton has trailing bytes"));
    }
    if ip != indices_all.len() {
        return Err(GifError::Malformed("index blob has trailing bytes"));
    }
    if out.len() != clen {
        return Err(GifError::RoundTrip(format!(
            "rebuilt {} bytes, segment declared {clen}",
            out.len()
        )));
    }
    Ok(out)
}

/// Every GIF in `data`, as (offset, length), parsed and verified. Used by the block-level probe
/// and by the composite's segment walker.
pub fn find_gifs(data: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 6 <= data.len() {
        if is_gif_magic(&data[i..]) {
            if let Ok(p) = parse_gif(data, i) {
                out.push((p.start, p.end - p.start));
                i = p.end;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// Bytes a segment payload costs beyond the pixels it carries (the table and the skeleton).
pub fn table_bytes(payload: &[u8], skel_len: usize, index_len: usize) -> usize {
    payload.len().saturating_sub(skel_len + index_len)
}

pub fn uv_len_of(n: u64) -> usize {
    uv_len(n)
}
