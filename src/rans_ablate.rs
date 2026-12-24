// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
// ---------------------------------------------------------------------------
// Measurement only, NEVER a shipped build (`feature = "rans-ablate"`).
//
// The pair decoder is 59-63 % of a `fast` block (a measurement probe's stage table,
// the earlier notes §1), and its inner loop has three
// components a reader cannot price by looking: the per-symbol `Vec::push`, the
// `while state < RANS_L` renormalisation branch, and everything else. This module
// is that loop with the three split apart, so a probe can time them against each
// other in one process on one input, alternating.
//
// Variants 0, 1 and 8 must decode the same bytes (the probe asserts it). Variants
// 2 and 4 are **ablations**: they decode different bytes by design and exist only
// to price a component. None of them is reachable from a shipped build.
// ---------------------------------------------------------------------------
use super::*;

/// What a variant is allowed to do to the output, so a probe can skip the byte check
/// for the ablations without having to know which ones they are.
pub fn variant_is_faithful(v: u8) -> bool {
    v & 2 == 0 && v & 4 == 0
}

/// The pair decoder for method 14's rules, inner loop variant `v`.
///
/// * 0 - the shipped loop, byte for byte: a control in every run.
/// * 1 - four symbols land in a stack chunk and reach the `Vec` through one
///   `extend_from_slice` instead of four `push` calls. Byte-identical.
/// * 2 - the symbol is not written at all. **Ablation**; prices the append.
/// * 4 - the renormalisation branch is deleted. **Ablation**; prices it.
/// * 8 - renormalisation without the branch: up to two bytes are taken with two
///   conditional shifts instead of a loop. Byte-identical.
pub fn pair_variant(
    payload: &[u8],
    a: &mut Vec<u8>,
    b: &mut Vec<u8>,
    max_out: usize,
    v: u8,
) -> Result<()> {
    match *payload.first().ok_or(Error::Truncated)? as usize {
        CTX_PAIR_STATE => by_v::<StateCtx>(payload, a, b, max_out, v),
        CTX_PAIR_O2 => by_v::<Order2Ctx>(payload, a, b, max_out, v),
        _ => Err(Error::Corrupt("rans ablate: unsupported context count")),
    }
}

fn by_v<C: PairCtx>(
    payload: &[u8],
    a: &mut Vec<u8>,
    b: &mut Vec<u8>,
    max_out: usize,
    v: u8,
) -> Result<()> {
    match v {
        0 => decode_pair_v::<C, 0>(payload, a, b, max_out, ModelCoding::Coded),
        1 => decode_pair_v::<C, 1>(payload, a, b, max_out, ModelCoding::Coded),
        2 => decode_pair_v::<C, 2>(payload, a, b, max_out, ModelCoding::Coded),
        4 => decode_pair_v::<C, 4>(payload, a, b, max_out, ModelCoding::Coded),
        8 => decode_pair_nb::<C, false>(payload, a, b, max_out, ModelCoding::Coded),
        9 => decode_pair_nb::<C, true>(payload, a, b, max_out, ModelCoding::Coded),
        _ => Err(Error::Corrupt("rans ablate: unknown variant")),
    }
}

/// The header every variant shares: chain states, the four bodies, the decode table
/// and the two lengths. Split out so the variants differ only in the inner loop.
fn parse_pair<'a, C: PairCtx>(
    payload: &'a [u8],
    max_out: usize,
    coding: ModelCoding,
) -> Result<([u32; ILV], [&'a [u8]; ILV], Tables, usize, usize)> {
    let ctx = *payload.first().ok_or(Error::Truncated)? as usize;
    if ctx != C::N {
        return Err(Error::Corrupt("rans pair: unsupported context count"));
    }
    let mut at = 1usize;
    let mut states = [RANS_L; ILV];
    for state in states.iter_mut() {
        *state = read_u32(payload, at)?;
        at += 4;
    }
    let mut lens = [0usize; ILV];
    for len in lens.iter_mut() {
        *len = crate::varint::read_varint(payload, &mut at)? as usize;
    }
    let carried = match coding {
        ModelCoding::Legacy => read_model(payload, &mut at, C::N)?,
        ModelCoding::Coded => read_model_coded(payload, &mut at, C::N)?,
    };
    let tables = tables_from_freq(&carried);
    let split = crate::varint::read_varint(payload, &mut at)? as usize;
    let n = crate::varint::read_varint(payload, &mut at)? as usize;
    if n > max_out || split > n {
        return Err(Error::Corrupt("rans pair: declared length out of range"));
    }
    let mut bodies: [&[u8]; ILV] = [&[]; ILV];
    for (k, len) in lens.iter().enumerate() {
        let end = at.checked_add(*len).ok_or(Error::Truncated)?;
        bodies[k] = payload.get(at..end).ok_or(Error::Truncated)?;
        at = end;
    }
    if at != payload.len() {
        return Err(Error::Corrupt("rans pair: trailing bytes"));
    }
    Ok((states, bodies, tables, split, n))
}

#[inline]
fn decode_pair_v<C: PairCtx, const V: u8>(
    payload: &[u8],
    a: &mut Vec<u8>,
    b: &mut Vec<u8>,
    max_out: usize,
    coding: ModelCoding,
) -> Result<()> {
    let (states, bodies, tables, split, n) = parse_pair::<C>(payload, max_out, coding)?;
    let dec: &[u32] = &tables.dec;
    a.reserve_exact(split);
    b.reserve_exact(n - split);

    macro_rules! step {
        ($s:expr, $body:expr, $c:expr) => {{
            let slot = ($s & (TOT - 1)) as usize;
            let packed = dec[$c * TOT as usize + slot];
            let sym = (packed >> SLOT_SYM_SHIFT) as u8;
            let start = (packed >> SLOT_START_SHIFT) & SLOT_MASK;
            let f = packed & SLOT_MASK;
            let mut state = f * ($s >> PROB_BITS) + (slot as u32 - start);
            if V & 4 != 0 {
                state |= RANS_L;
            } else {
                while state < RANS_L {
                    match $body.split_first() {
                        Some((&byte, rest)) => {
                            $body = rest;
                            state = (state << 8) | byte as u32;
                        }
                        None => return Err(Error::Corrupt("rans pair: body underrun")),
                    }
                }
            }
            $s = state;
            sym
        }};
    }
    // One symbol: into the chunk when bit 0 is set, nowhere when bit 1 is, into the
    // `Vec` otherwise. `sink` keeps the ablated arm's dataflow alive.
    macro_rules! put {
        ($ch:expr, $k:expr, $out:expr, $sym:expr, $sink:expr) => {{
            if V & 1 != 0 {
                $ch[$k] = $sym;
            } else if V & 2 != 0 {
                $sink ^= $sym;
            } else {
                $out.push($sym);
            }
        }};
    }

    let mut s = states;
    let mut body = bodies;
    let mut prev = 0u8;
    let mut i = 0usize;
    let mut sink = 0u8;
    let mut ch = [0u8; ILV];
    while split - i >= ILV {
        let sym = step!(s[0], body[0], (prev >> 5) as usize);
        prev = sym;
        put!(ch, 0, a, sym, sink);
        let sym = step!(s[1], body[1], (prev >> 5) as usize);
        prev = sym;
        put!(ch, 1, a, sym, sink);
        let sym = step!(s[2], body[2], (prev >> 5) as usize);
        prev = sym;
        put!(ch, 2, a, sym, sink);
        let sym = step!(s[3], body[3], (prev >> 5) as usize);
        prev = sym;
        put!(ch, 3, a, sym, sink);
        if V & 1 != 0 {
            a.extend_from_slice(&ch);
        }
        i += ILV;
    }
    while i < split {
        let sym = match i % ILV {
            0 => step!(s[0], body[0], (prev >> 5) as usize),
            1 => step!(s[1], body[1], (prev >> 5) as usize),
            2 => step!(s[2], body[2], (prev >> 5) as usize),
            _ => step!(s[3], body[3], (prev >> 5) as usize),
        };
        prev = sym;
        if V & 2 != 0 {
            sink ^= sym;
        } else {
            a.push(sym);
        }
        i += 1;
    }

    // An ablation produces no structure stream to derive the map from, so it runs the
    // literal half with an all-zero run flag. Every faithful variant derives it exactly.
    let map = if V & 2 == 0 && C::LIT > 8 && n > split {
        let map = match C::prepare(&a[..], n - split) {
            Some(f) => f,
            None => return Err(Error::Corrupt("rans pair: literal state map malformed")),
        };
        if map.len() != n - split {
            return Err(Error::Corrupt("rans pair: literal state map length"));
        }
        map
    } else {
        Vec::new()
    };
    let mut first: &[u8] = &map;
    let rot = split % ILV;
    s.rotate_left(rot);
    body.rotate_left(rot);
    let mut p1 = if C::LIT_FROM_ST {
        a.last().copied().unwrap_or(0)
    } else {
        0
    };
    let mut p2 = 0u8;
    let mut m = 0usize;
    macro_rules! lit_step {
        ($k:expr) => {{
            let st = first.first().copied().unwrap_or(0);
            first = first.get(1..).unwrap_or(&[]);
            let sym = step!(s[$k], body[$k], C::lit_ctx(p1, p2, st));
            p2 = p1;
            p1 = sym;
            sym
        }};
    }
    while n - split - m >= ILV {
        let sym = lit_step!(0);
        put!(ch, 0, b, sym, sink);
        let sym = lit_step!(1);
        put!(ch, 1, b, sym, sink);
        let sym = lit_step!(2);
        put!(ch, 2, b, sym, sink);
        let sym = lit_step!(3);
        put!(ch, 3, b, sym, sink);
        if V & 1 != 0 {
            b.extend_from_slice(&ch);
        }
        m += ILV;
    }
    while m < n - split {
        let sym = match m % ILV {
            0 => lit_step!(0),
            1 => lit_step!(1),
            2 => lit_step!(2),
            _ => lit_step!(3),
        };
        if V & 2 != 0 {
            sink ^= sym;
        } else {
            b.push(sym);
        }
        m += 1;
    }
    std::hint::black_box(sink);
    Ok(())
}

/// One byte at `pos`, or 0 past the end: the renormalisation reads ahead of what it
/// consumes, so the read cannot be conditional and the length is checked after.
#[inline]
fn peek(body: &[u8], pos: usize) -> u32 {
    body.get(pos).copied().unwrap_or(0) as u32
}

/// Renormalise `state` from `body` at `pos`, without a branch.
///
/// The shipped loop is `while state < RANS_L { state = state << 8 | next byte }`. It
/// runs zero, one or two times and it is data-dependent, so it mispredicts on a large
/// share of symbols - the ablation (variant 4) reads the stage **108 % faster** with
/// the loop deleted, which is what this variant is for.
///
/// The number of iterations is bounded by arithmetic, not by a test: after a symbol,
/// `state = f * (s >> 11) + (slot - start)` with `s >= RANS_L`, so `state >= 2^12`
/// (every `f` is at least 1 and `slot >= start`); one shift takes it to `>= 2^20` and
/// two to `>= 2^28 > RANS_L`. Two conditional shifts therefore reach the same state the
/// loop reaches - and where a corrupt state makes two insufficient, the check below
/// refuses it, which is the loop's own error.
///
/// The caller must check `pos` against the body's length afterwards: a read past the end
/// yields 0 here, where the loop refuses.
#[inline]
fn renorm(state: u32, body: &[u8], pos: &mut usize) -> u32 {
    let n0 = (state < RANS_L) as u32;
    let m0 = 0u32.wrapping_sub(n0);
    let b0 = peek(body, *pos);
    let s1 = (state << (n0 * 8)) | (b0 & m0);
    let n1 = (s1 < RANS_L) as u32;
    let m1 = 0u32.wrapping_sub(n1);
    let b1 = peek(body, *pos + n0 as usize);
    let s2 = (s1 << (n1 * 8)) | (b1 & m1);
    *pos += (n0 + n1) as usize;
    s2
}

/// Variant 8: the shipped dispatch and the shipped appends, renormalisation without
/// the branch. Byte-identical to variant 0.
#[inline]
fn decode_pair_nb<C: PairCtx, const SLICE: bool>(
    payload: &[u8],
    a: &mut Vec<u8>,
    b: &mut Vec<u8>,
    max_out: usize,
    coding: ModelCoding,
) -> Result<()> {
    let (states, bodies, tables, split, n) = parse_pair::<C>(payload, max_out, coding)?;
    let dec: &[u32] = &tables.dec;
    a.reserve_exact(split);
    b.reserve_exact(n - split);

    macro_rules! step {
        ($s:expr, $pos:expr, $body:expr, $c:expr) => {{
            let slot = ($s & (TOT - 1)) as usize;
            let packed = dec[$c * TOT as usize + slot];
            let sym = (packed >> SLOT_SYM_SHIFT) as u8;
            let start = (packed >> SLOT_START_SHIFT) & SLOT_MASK;
            let f = packed & SLOT_MASK;
            let state = f * ($s >> PROB_BITS) + (slot as u32 - start);
            $s = renorm(state, $body, &mut $pos);
            sym
        }};
    }

    let mut s = states;
    let mut body = bodies;
    let mut pos = [0usize; ILV];
    // Variant 9 writes through a slice cursor and a register-held index instead of
    // `Vec::push`, which is what the append ablation (variant 2) says is worth 40 %.
    // The resize is one memset and the index's bound is one predictable compare.
    let (abase, bbase) = (a.len(), b.len());
    if SLICE {
        a.resize(abase + split, 0);
        b.resize(bbase + n - split, 0);
    } else {
        a.reserve_exact(split);
        b.reserve_exact(n - split);
    }
    let mut dp = 0usize;
    let mut dq = 0usize;
    let mut prev = 0u8;
    let mut i = 0usize;
    if SLICE {
        let dst = &mut a[abase..];
        while split - i >= ILV {
            let sym = step!(s[0], pos[0], body[0], (prev >> 5) as usize);
            prev = sym;
            dst[dp] = sym;
            dp += 1;
            let sym = step!(s[1], pos[1], body[1], (prev >> 5) as usize);
            prev = sym;
            dst[dp] = sym;
            dp += 1;
            let sym = step!(s[2], pos[2], body[2], (prev >> 5) as usize);
            prev = sym;
            dst[dp] = sym;
            dp += 1;
            let sym = step!(s[3], pos[3], body[3], (prev >> 5) as usize);
            prev = sym;
            dst[dp] = sym;
            dp += 1;
            i += ILV;
        }
        while i < split {
            let sym = match i % ILV {
                0 => step!(s[0], pos[0], body[0], (prev >> 5) as usize),
                1 => step!(s[1], pos[1], body[1], (prev >> 5) as usize),
                2 => step!(s[2], pos[2], body[2], (prev >> 5) as usize),
                _ => step!(s[3], pos[3], body[3], (prev >> 5) as usize),
            };
            prev = sym;
            dst[dp] = sym;
            dp += 1;
            i += 1;
        }
        std::hint::black_box(dp);
    } else {
        while split - i >= ILV {
            let sym = step!(s[0], pos[0], body[0], (prev >> 5) as usize);
            prev = sym;
            a.push(sym);
            let sym = step!(s[1], pos[1], body[1], (prev >> 5) as usize);
            prev = sym;
            a.push(sym);
            let sym = step!(s[2], pos[2], body[2], (prev >> 5) as usize);
            prev = sym;
            a.push(sym);
            let sym = step!(s[3], pos[3], body[3], (prev >> 5) as usize);
            prev = sym;
            a.push(sym);
            i += ILV;
        }
        while i < split {
            let sym = match i % ILV {
                0 => step!(s[0], pos[0], body[0], (prev >> 5) as usize),
                1 => step!(s[1], pos[1], body[1], (prev >> 5) as usize),
                2 => step!(s[2], pos[2], body[2], (prev >> 5) as usize),
                _ => step!(s[3], pos[3], body[3], (prev >> 5) as usize),
            };
            prev = sym;
            a.push(sym);
            i += 1;
        }
    }
    if pos.iter().enumerate().any(|(k, &p)| p > body[k].len()) {
        return Err(Error::Corrupt("rans pair: body underrun"));
    }

    let map = if C::LIT > 8 && n > split {
        let map = match C::prepare(&a[..], n - split) {
            Some(f) => f,
            None => return Err(Error::Corrupt("rans pair: literal state map malformed")),
        };
        if map.len() != n - split {
            return Err(Error::Corrupt("rans pair: literal state map length"));
        }
        map
    } else {
        Vec::new()
    };
    let mut first: &[u8] = &map;
    let rot = split % ILV;
    s.rotate_left(rot);
    body.rotate_left(rot);
    pos.rotate_left(rot);
    let mut p1 = if C::LIT_FROM_ST {
        a.last().copied().unwrap_or(0)
    } else {
        0
    };
    let mut p2 = 0u8;
    let mut m = 0usize;
    macro_rules! lit_step {
        ($k:expr) => {{
            let st = first.first().copied().unwrap_or(0);
            first = first.get(1..).unwrap_or(&[]);
            let sym = step!(s[$k], pos[$k], body[$k], C::lit_ctx(p1, p2, st));
            p2 = p1;
            p1 = sym;
            sym
        }};
    }
    if SLICE {
        let dst = &mut b[bbase..];
        while n - split - m >= ILV {
            let sym = lit_step!(0);
            dst[dq] = sym;
            dq += 1;
            let sym = lit_step!(1);
            dst[dq] = sym;
            dq += 1;
            let sym = lit_step!(2);
            dst[dq] = sym;
            dq += 1;
            let sym = lit_step!(3);
            dst[dq] = sym;
            dq += 1;
            m += ILV;
        }
        while m < n - split {
            let sym = match m % ILV {
                0 => lit_step!(0),
                1 => lit_step!(1),
                2 => lit_step!(2),
                _ => lit_step!(3),
            };
            dst[dq] = sym;
            dq += 1;
            m += 1;
        }
        std::hint::black_box(dq);
    } else {
        while n - split - m >= ILV {
            let sym = lit_step!(0);
            b.push(sym);
            let sym = lit_step!(1);
            b.push(sym);
            let sym = lit_step!(2);
            b.push(sym);
            let sym = lit_step!(3);
            b.push(sym);
            m += ILV;
        }
        while m < n - split {
            let sym = match m % ILV {
                0 => lit_step!(0),
                1 => lit_step!(1),
                2 => lit_step!(2),
                _ => lit_step!(3),
            };
            b.push(sym);
            m += 1;
        }
    }
    if pos.iter().enumerate().any(|(k, &p)| p > body[k].len()) {
        return Err(Error::Corrupt("rans pair: body underrun"));
    }
    Ok(())
}
