// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! Container replay: filter id **11** (`FILTER_REPLAY`).
//!
//! One walk over a file restates every deflate stream it contains - a zip member, a PNG's
//! IDAT runs, a gzip body - and every GIF's LZW code stream as its pixels, into a single
//! **container**; the inverse rebuilds the file from it byte for byte. The container is what
//! the codec codes, so a coder sees a deflate stream's symbols and a GIF's pixels instead of
//! the entropy-coded bytes those two stages had already spent.
//!
//! # Why one id and not two
//!
//! A block carries **one** filter id, and `media`'s pptx block holds the PNG's deflate stream
//! *and* the GIF's LZW stream. Two ids would fight over the same block and the vote would keep
//! one and discard the other, so what ships is one composite whose per-segment record carries
//! a type byte.
//!
//! # The container
//!
//! It is `deflate`'s `DFL1` container, byte for byte - same table, same varint lengths, same
//! literal blob and payload blob - with **one more `kind`**: 1 is raw deflate, 2 is a zlib
//! stream (PNG IDAT) and 3 is a GIF LZW stream ([`gif`]). Nothing about kinds 1 and 2 changed;
//! the GIF kind is a new value, not a renumbering, which is the same rule the archive format
//! applies to its ids.
//!
//! ```text
//! "DFL1" uvarint(original_size) uvarint(segment_count) uvarint(literal_len)
//! segment_count x { uvarint(lit_len) uvarint(compressed_len) u8 kind uvarint(payload_len)
//!                   kind==2: uvarint(n_lens) uvarint(len)... uvarint(n_skel)
//!                            uvarint(run_len)... uvarint(skel_blob_len) }
//! literal_blob
//! payload_blob
//! ```
//!
//! `original_size` is the block's `raw_len`, `literal_blob` is every byte the segments did not
//! cover, in file order, and each `payload` is self-describing, so the reader needs no field
//! beyond the record table.
//!
//! # The error discipline
//!
//! Two questions, two answers, and the difference is the whole of [`ReplayError`]: *no
//! container I understand* is [`ReplayError::NotApplicable`] - the block is not filtered, never
//! guessed at - while *a container I do understand and cannot reproduce* is
//! [`ReplayError::Refused`]. [`apply`] answers `None` for both, so the filter can only ever be
//! recorded where the inverse has already run and reproduced the block.
//!
//! # Memory
//!
//! [`apply`] holds the walk's payloads and the container it writes at the same time, then drops
//! the walk before the inverse allocates the rebuilt file: peak is about `1.16n + 1.0n` for a
//! block of `n` bytes, not the sum of all three. On `media`'s 10,678,530-byte pptx that is the
//! 12,402,057-byte container plus one 10.7 MB rebuild.

pub mod deflate;
pub mod gif;

pub use deflate::DError;

/// The container's magic. Four bytes, and the only place a container announces itself.
pub const MAGIC: &[u8; 4] = b"DFL1";

/// Raw deflate stream: a zip member (method 8), a gzip body.
pub const KIND_DEFLATE: u8 = 1;
/// zlib stream carried by PNG `IDAT` runs; the record's table names the chunk skeleton.
pub const KIND_ZLIB: u8 = 2;
/// GIF LZW code stream, restated as structure plus palette indices ([`gif`]).
pub const KIND_GIF: u8 = 3;

/// One segment of a replayable container: where it sits in the file, what it is, and the
/// payload that stands in for it.
pub struct Segment {
    /// Offset of the segment in the file.
    pub off: usize,
    /// Length of the bytes it replaces.
    pub clen: usize,
    /// [`KIND_DEFLATE`], [`KIND_ZLIB`] or [`KIND_GIF`].
    pub kind: u8,
    /// The restated stream, self-describing.
    pub payload: Vec<u8>,
    /// kind 2 only: the IDAT run lengths.
    pub lens: Vec<usize>,
    /// kind 2 only: the chunk skeleton between consecutive IDAT runs.
    pub skel: Vec<Vec<u8>>,
}

/// Why a container was not offered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayError {
    /// Nothing was found: this file is not a container this build understands. Not a failure -
    /// a block that carries no zip, no PNG IDAT and no GIF is left exactly as it lies.
    NotApplicable(&'static str),
    /// Something this build understands was found and cannot be reproduced. The filter must
    /// decline the block and the writer must not record the id.
    Refused(String),
}

impl std::fmt::Display for ReplayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReplayError::NotApplicable(why) => write!(f, "not applicable: {why}"),
            ReplayError::Refused(why) => write!(f, "refused: {why}"),
        }
    }
}

/// Which segment types to offer. The filter offers [`Only::Both`]; the probe uses the single
/// types to price each lane on its own.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Only {
    Both,
    Deflate,
    Gif,
}

/// The index-plane predictor. [`Predict::None`] is what ships: the vertical difference takes
/// the extracted index stream from 23,614 B to 20,385 under brotli -q 11 and *loses* 491 B in
/// the archive at the shipped geometry, so it stays available and refused
/// (the earlier notes §4).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Predict {
    None,
    Up,
}

/// What a walk offers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Options {
    pub only: Only,
    pub predict: Predict,
}

impl Default for Options {
    /// The shipping shape: both types, no predictor.
    fn default() -> Self {
        Options {
            only: Only::Both,
            predict: Predict::None,
        }
    }
}

/// What one walk found.
pub struct Walk {
    pub segments: Vec<Segment>,
    /// Candidates that were recognised and refused, with the reason. Not fatal.
    pub declined: Vec<String>,
    /// Which types were offered and answered "not applicable" for the whole file.
    pub absent: Vec<String>,
    pub gif_stats: Vec<gif::SegmentStats>,
}

/// Emit every segment of either type, in file order.
///
/// A type that does not recognise the file contributes nothing and says so in `absent`; a
/// candidate of a recognised type that cannot be replayed is refused and says so in
/// `declined`. Neither is an error. Only a container this build *does* understand and cannot
/// put back together is an error, and it comes back as [`ReplayError::Refused`].
pub fn walk(d: &[u8], opts: Options) -> Result<Walk, ReplayError> {
    let mut segments: Vec<Segment> = Vec::new();
    let mut declined: Vec<String> = Vec::new();
    let mut absent: Vec<String> = Vec::new();
    let mut gif_stats: Vec<gif::SegmentStats> = Vec::new();

    if opts.only != Only::Gif {
        match deflate::discover(d) {
            Ok(deflate::Discovered::Segments(v)) => {
                for s in v {
                    segments.push(Segment {
                        off: s.off,
                        clen: s.clen,
                        kind: s.kind,
                        payload: s.payload,
                        lens: s.lens,
                        skel: s.skel,
                    });
                }
            }
            Ok(deflate::Discovered::NotApplicable(w)) => {
                absent.push(format!("deflate: {w}"));
            }
            Err(e) => return Err(ReplayError::Refused(format!("deflate: {e}"))),
        }
    }
    if opts.only != Only::Deflate {
        for (off, len) in gif::find_gifs(d) {
            match gif::build_segment(d, off, opts.predict == Predict::Up) {
                Ok(Some((payload, stats))) => {
                    // A segment whose payload is *smaller* than the bytes it replaces is not
                    // a replay this build trusts: both restatements it knows expand - deflate
                    // symbols are 3x their coded bytes, the pptx GIF's indices are 4.6x its
                    // LZW (154,867 -> 712,114 B) - so a smaller one means the walk lost
                    // bytes. It is declined and the bytes are left literal. This is not the
                    // size decision: a filter is kept only when the *coded* payload is
                    // strictly smaller (`codec::encode_with_history`'s vote), so a segment
                    // that clears this test can still be refused by it.
                    if payload.len() < len {
                        declined.push(format!(
                            "gif at {off}: payload {} B is smaller than the {} B it replaces",
                            payload.len(),
                            len
                        ));
                        continue;
                    }
                    gif_stats.push(stats);
                    segments.push(Segment {
                        off,
                        clen: len,
                        kind: KIND_GIF,
                        payload,
                        lens: Vec::new(),
                        skel: Vec::new(),
                    });
                }
                Ok(None) => {}
                Err(e) => declined.push(format!("gif at {off}: {e}")),
            }
        }
        if segments.iter().all(|s| s.kind != KIND_GIF) && !declined.is_empty() {
            absent.push("gif: no replayable GIF".to_string());
        }
    }

    segments.sort_by_key(|s| s.off);
    for w in segments.windows(2) {
        if w[0].off + w[0].clen > w[1].off {
            return Err(ReplayError::Refused(format!(
                "overlapping segments: kind {} at {}..{} and kind {} at {}",
                w[0].kind,
                w[0].off,
                w[0].off + w[0].clen,
                w[1].kind,
                w[1].off
            )));
        }
    }
    Ok(Walk {
        segments,
        declined,
        absent,
        gif_stats,
    })
}

fn put_uv(o: &mut Vec<u8>, n: u64) {
    gif::put_uv(o, n);
}

/// Serialize the container: the `DFL1` table, the literal blob and the payload blob.
pub fn write_container(d: &[u8], segments: &[Segment]) -> Result<Vec<u8>, String> {
    let mut lit: Vec<u8> = Vec::new();
    let mut prev = 0usize;
    let mut litlens: Vec<usize> = Vec::with_capacity(segments.len());
    for s in segments {
        if s.off < prev || s.off + s.clen > d.len() {
            return Err("segment out of order or past the end of the file".into());
        }
        lit.extend_from_slice(&d[prev..s.off]);
        litlens.push(s.off - prev);
        prev = s.off + s.clen;
    }
    lit.extend_from_slice(&d[prev..]);

    let mut o: Vec<u8> = Vec::with_capacity(d.len() + d.len() / 4);
    o.extend_from_slice(MAGIC);
    put_uv(&mut o, d.len() as u64);
    put_uv(&mut o, segments.len() as u64);
    put_uv(&mut o, lit.len() as u64);
    for (k, s) in segments.iter().enumerate() {
        put_uv(&mut o, litlens[k] as u64);
        put_uv(&mut o, s.clen as u64);
        o.push(s.kind);
        put_uv(&mut o, s.payload.len() as u64);
        if s.kind == KIND_ZLIB {
            put_uv(&mut o, s.lens.len() as u64);
            for &l in &s.lens {
                put_uv(&mut o, l as u64);
            }
            put_uv(&mut o, s.skel.len() as u64);
            for r in &s.skel {
                put_uv(&mut o, r.len() as u64);
            }
            put_uv(&mut o, deflate::skeleton_len(&s.skel) as u64);
        }
    }
    o.extend_from_slice(&lit);
    for s in segments {
        o.extend_from_slice(&s.payload);
    }
    Ok(o)
}

/// Rebuild a file from the container: kinds 1 and 2 through the deflate deser, kind 3 through
/// the GIF segment's inverse.
///
/// `expected_len` is the block's own `raw_len`, and the container MUST declare exactly it. That
/// check is what bounds this function's one allocation to a length the caller already agreed to
/// (`format::MAX_BLOCK_RAW` on the read side), so a hostile container cannot ask for a buffer
/// it does not carry.
pub fn read_container(buf: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    if buf.len() < 4 || &buf[..4] != MAGIC {
        return Err("bad magic".into());
    }
    let mut i = 4usize;
    let orig_size = gif::get_uv(buf, &mut i).ok_or("truncated header")? as usize;
    let nseg = gif::get_uv(buf, &mut i).ok_or("truncated header")? as usize;
    let litlen = gif::get_uv(buf, &mut i).ok_or("truncated header")? as usize;
    if nseg > 1 << 20 {
        return Err("absurd segment count".into());
    }
    // The declaration is the block's own length: a container that disagrees is not this
    // block's container, and refusing before the allocation below is what keeps a hostile
    // `original_size` from sizing a buffer at all.
    if orig_size != expected_len {
        return Err(format!(
            "container declares {orig_size} bytes, the block has {expected_len}"
        ));
    }
    struct Tab {
        litlen: usize,
        clen: usize,
        kind: u8,
        pl: usize,
        lens: Vec<usize>,
        skel: Vec<usize>,
        skl: usize,
    }
    let mut tab: Vec<Tab> = Vec::with_capacity(nseg);
    for _ in 0..nseg {
        let ll = gif::get_uv(buf, &mut i).ok_or("truncated table")? as usize;
        let cl = gif::get_uv(buf, &mut i).ok_or("truncated table")? as usize;
        let kind = *buf.get(i).ok_or("truncated table")?;
        i += 1;
        let pl = gif::get_uv(buf, &mut i).ok_or("truncated table")? as usize;
        let mut lens = Vec::new();
        let mut skel = Vec::new();
        let mut skl = 0usize;
        if kind == KIND_ZLIB {
            let cnt = gif::get_uv(buf, &mut i).ok_or("truncated table")? as usize;
            if cnt > 1 << 20 {
                return Err("absurd IDAT run count".into());
            }
            for _ in 0..cnt {
                lens.push(gif::get_uv(buf, &mut i).ok_or("truncated table")? as usize);
            }
            let ns = gif::get_uv(buf, &mut i).ok_or("truncated table")? as usize;
            if ns > 1 << 20 {
                return Err("absurd chunk skeleton".into());
            }
            for _ in 0..ns {
                skel.push(gif::get_uv(buf, &mut i).ok_or("truncated table")? as usize);
            }
            skl = gif::get_uv(buf, &mut i).ok_or("truncated table")? as usize;
        } else if kind != KIND_DEFLATE && kind != KIND_GIF {
            return Err(format!("unknown segment kind {kind}"));
        }
        tab.push(Tab {
            litlen: ll,
            clen: cl,
            kind,
            pl,
            lens,
            skel,
            skl,
        });
    }
    let litblob = buf.get(i..i + litlen).ok_or("truncated literal blob")?;
    let mut paypos = i + litlen;
    let mut out: Vec<u8> = Vec::with_capacity(orig_size);
    let mut litpos = 0usize;
    for t in &tab {
        let lit = litblob
            .get(litpos..litpos + t.litlen)
            .ok_or("truncated literal run")?;
        out.extend_from_slice(lit);
        litpos += t.litlen;
        if t.pl < t.skl {
            return Err("payload shorter than its skeleton".into());
        }
        let pay_end = paypos.checked_add(t.pl).ok_or("payload end overflow")?;
        if pay_end > buf.len() {
            return Err("payload past end of container".into());
        }
        if out.len() > orig_size {
            return Err("output past its declared size".into());
        }
        let budget = orig_size.saturating_sub(out.len()) as u64;
        let payload = buf
            .get(paypos..pay_end)
            .ok_or("payload past end of container")?;
        match t.kind {
            KIND_DEFLATE => {
                let body = deflate::rebuild(KIND_DEFLATE, payload, 0, Some(budget))
                    .map_err(|e| format!("deflate segment: {e}"))?;
                if body.len() != t.clen {
                    return Err(format!(
                        "deflate segment rebuilt {} bytes, declared {}",
                        body.len(),
                        t.clen
                    ));
                }
                out.extend_from_slice(&body);
            }
            KIND_ZLIB => {
                let body = deflate::rebuild(KIND_ZLIB, payload, t.skl, Some(budget))
                    .map_err(|e| format!("zlib segment: {e}"))?;
                let skelblob = payload.get(..t.skl).ok_or("truncated chunk skeleton")?;
                let mut zp = 0usize;
                let mut sp = 0usize;
                let mut produced = 0usize;
                for (idx, &l) in t.lens.iter().enumerate() {
                    let piece = body.get(zp..zp + l).ok_or("IDAT run past the body")?;
                    out.extend_from_slice(piece);
                    zp += l;
                    produced += l;
                    if idx < t.skel.len() {
                        let n = t.skel[idx];
                        let run = skelblob.get(sp..sp + n).ok_or("truncated skeleton run")?;
                        out.extend_from_slice(run);
                        sp += n;
                        produced += n;
                    }
                }
                let tail = skelblob.get(sp..).ok_or("truncated skeleton tail")?;
                out.extend_from_slice(tail);
                produced += tail.len();
                if produced != t.clen {
                    return Err(format!(
                        "zlib segment rebuilt {produced} bytes, declared {}",
                        t.clen
                    ));
                }
            }
            KIND_GIF => {
                let body = gif::rebuild_segment(payload, t.clen)
                    .map_err(|e| format!("gif segment: {e}"))?;
                if body.len() != t.clen {
                    return Err(format!(
                        "gif segment rebuilt {} bytes, declared {}",
                        body.len(),
                        t.clen
                    ));
                }
                out.extend_from_slice(&body);
            }
            _ => unreachable!("kind was checked when the table was read"),
        }
        paypos = pay_end;
    }
    let tail = litblob.get(litpos..).ok_or("truncated literal tail")?;
    out.extend_from_slice(tail);
    if out.len() != orig_size {
        return Err(format!(
            "rebuilt {} bytes, container declared {orig_size}",
            out.len()
        ));
    }
    Ok(out)
}

/// The filter's forward transform: walk the block, write the container, and prove it by
/// running the inverse before answering.
///
/// `None` is "do not use filter 11 on this block", and it is the answer in two different
/// cases on purpose: the block carries no container ([`ReplayError::NotApplicable`], i.e. no
/// zip, no PNG IDAT and no GIF - never guessed at), or the container this build wrote does not
/// rebuild the block byte for byte. The second is the self-check every filter with a
/// non-trivial inverse runs at *encode* time (`the format specification` §5.2, "never partially applied"), and
/// it is what lets the writer record the id without a second thought.
///
/// The walk is dropped before the inverse allocates, so the peak is the container plus one
/// rebuild rather than the container, the walk and the rebuild.
pub fn apply(data: &[u8]) -> Option<Vec<u8>> {
    let w = walk(data, Options::default()).ok()?;
    if w.segments.is_empty() {
        return None;
    }
    let container = write_container(data, &w.segments).ok()?;
    drop(w);
    // The container is a block header field, and the header has limits: the declaration is
    // refused above `MAX_BLOCK_RAW` (the reader will not size a buffer from it) and
    // `stored_len` is refused above `MAX_BLOCK_STORED`. A filter that expanded past either
    // would write an archive this build could not read back, so the two are checked here,
    // where the expansion is known and before the caller records the id.
    if !declaration_fits(data.len(), container.len()) {
        return None;
    }
    let back = read_container(&container, data.len()).ok()?;
    if back != data {
        return None;
    }
    Some(container)
}

/// Does a block of `raw` bytes whose filtered payload is `container` bytes fit the two header
/// fields the archive has to declare it in?
///
/// Two limits, both from `the format specification` §8. The **declared** transformed length is refused by
/// [`crate::archive::reader`]'s `declared_transform_len` above `MAX_BLOCK_RAW`, because it is
/// the number a decoder sizes a buffer from. And `stored_len` - the varint plus the coded
/// payload - is refused above `MAX_BLOCK_STORED`; the encoder only ever keeps a coded payload
/// smaller than the block itself (`encode_with_history` falls back to a stored block
/// otherwise), so `raw + a varint` bounds it, and the varint of a legal declaration is at most
/// four bytes.
///
/// The margin is sixteen bytes rather than four so the rule reads as "comfortably inside"
/// instead of matching one arithmetic case exactly.
fn declaration_fits(raw: usize, container: usize) -> bool {
    use crate::archive::format::{MAX_BLOCK_RAW, MAX_BLOCK_STORED};
    container <= MAX_BLOCK_RAW as usize && raw + 16 <= MAX_BLOCK_STORED as usize
}

/// The filter's inverse: rebuild exactly the block the container came from.
///
/// `expected_len` is the block's `raw_len`; the reader has already bounded it, and
/// [`read_container`] refuses a container that declares anything else.
pub fn invert(payload: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    read_container(payload, expected_len)
}

/// Is there anything here for the walk to do?
///
/// A *necessary* condition and never a sufficient one: each test is the magic the corresponding
/// parser in [`deflate`]/[`gif`] requires, so a `false` here is a block those parsers would also
/// decline. It exists because the vote is one CM model pass per candidate and the walk is a
/// full parse: a block with no magic at all must cost neither.
pub fn looks_replayable(d: &[u8]) -> bool {
    deflate::looks_like_container(d) || contains_gif_magic(d)
}

/// Does `d` contain a GIF signature anywhere? [`gif::find_gifs`] is the authority; this is the
/// scan it starts with, without the LZW decode behind it.
fn contains_gif_magic(d: &[u8]) -> bool {
    d.windows(6).any(gif::is_gif_magic)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The header's two limits are what a filter may not expand past: a container above
    /// `MAX_BLOCK_RAW` cannot be declared at all, and a block within sixteen bytes of
    /// `MAX_BLOCK_STORED` cannot carry a declaration without risking the stored length.
    #[test]
    fn a_payload_the_header_cannot_describe_is_refused() {
        use crate::archive::format::{MAX_BLOCK_RAW, MAX_BLOCK_STORED};
        let raw = 10 << 20;
        assert!(declaration_fits(raw, raw + raw / 4));
        assert!(!declaration_fits(raw, MAX_BLOCK_RAW as usize + 1));
        assert!(declaration_fits(raw, MAX_BLOCK_RAW as usize));
        assert!(!declaration_fits(
            MAX_BLOCK_STORED as usize - 8,
            raw
        ));
        assert!(declaration_fits(MAX_BLOCK_STORED as usize - 16, raw));
        // 1.16x a 64 MiB block is 76 MiB: the shape this rule exists for.
        let big = 64 << 20;
        assert!(!declaration_fits(big, big + big / 6));
    }

    /// A block of plain text has no container: the filter answers *not applicable* and, in
    /// particular, `apply` answers `None` rather than writing a container around nothing.
    #[test]
    fn a_block_with_no_container_declines() {
        let text: Vec<u8> = (0..40_000u32)
            .map(|i| b"the quick brown fox jumps over the lazy dog\n"[(i % 44) as usize])
            .collect();
        assert!(!looks_replayable(&text));
        assert!(matches!(
            walk(&text, Options::default()),
            Ok(Walk { .. })
        ));
        let w = walk(&text, Options::default()).unwrap();
        assert!(w.segments.is_empty(), "text must yield no segments");
        assert!(apply(&text).is_none(), "and the filter must decline it");
    }

    /// A container that does not declare the block's length is refused before anything is
    /// allocated for it, and `invert` says so rather than returning a short buffer.
    #[test]
    fn a_container_that_declares_the_wrong_length_is_refused() {
        let mut c = Vec::new();
        c.extend_from_slice(MAGIC);
        put_uv(&mut c, 4); // original_size
        put_uv(&mut c, 0); // no segments
        put_uv(&mut c, 4); // four literal bytes
        c.extend_from_slice(b"abcd");
        assert_eq!(invert(&c, 4).unwrap(), b"abcd");
        let e = invert(&c, 5).unwrap_err();
        assert!(e.contains("declares 4"), "unexpected reason: {e}");
        // A container claiming a length its body does not carry cannot size the buffer: the
        // declaration is checked first, and the literal blob check comes after it.
        let mut big = Vec::new();
        big.extend_from_slice(MAGIC);
        put_uv(&mut big, 64 << 20);
        put_uv(&mut big, 0);
        put_uv(&mut big, 64);
        assert!(invert(&big, 64 << 20).is_err());
    }

    /// The round trip on a real container: a zip member that is a deflate stream, one file,
    /// written and read back byte for byte.
    #[test]
    fn a_synthetic_container_round_trips() {
        // A stored-compressed pair is not needed: one deflated member inside a minimal zip is
        // enough to make `discover` answer `Segments`, which is the branch that matters.
        let body = b"aaaa bbbb cccc dddd eeee ffff gggg hhhh ".repeat(64);
        let zip = tiny_zip(&body);
        let w = walk(&zip, Options::default()).expect("a zip is a container");
        assert!(!w.segments.is_empty(), "the member must be found");
        let c = write_container(&zip, &w.segments).unwrap();
        assert_eq!(&c[..4], MAGIC);
        assert_eq!(invert(&c, zip.len()).unwrap(), zip);
        // ... and the filter's own path runs the inverse too.
        let applied = apply(&zip).expect("a replayable zip is filtered");
        assert_eq!(applied, c, "apply must return exactly the container");
    }

    /// A minimal zip around `body` as one deflated member: local header, central directory,
    /// end of central directory. Only what `deflate::zip_members` reads.
    fn tiny_zip(body: &[u8]) -> Vec<u8> {
        let mut deflated = Vec::new();
        // Stored deflate blocks (BTYPE 00), the simplest stream that is still deflate.
        let mut p = 0usize;
        while p < body.len() {
            let n = (body.len() - p).min(0xfff0);
            deflated.push(if p + n == body.len() { 1u8 } else { 0u8 });
            deflated.extend_from_slice(&(n as u16).to_le_bytes());
            deflated.extend_from_slice(&(!(n as u16)).to_le_bytes());
            deflated.extend_from_slice(&body[p..p + n]);
            p += n;
        }
        let name = b"m.bin";
        let mut out = Vec::new();
        // Local file header. Its offset is what the central directory names, so it is
        // captured here rather than assumed to be zero.
        let lh = out.len();
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes()); // method 8, deflate
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // crc
        out.extend_from_slice(&(deflated.len() as u32).to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name);
        let ds = out.len();
        out.extend_from_slice(&deflated);
        let cd = out.len();
        out.extend_from_slice(b"PK\x01\x02");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(deflated.len() as u32).to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(lh as u32).to_le_bytes());
        out.extend_from_slice(name);
        let cd_len = out.len() - cd;
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&(cd_len as u32).to_le_bytes());
        out.extend_from_slice(&(cd as u32).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }
}
