//! Order-1 rANS over a byte stream, for the `fast` lane's token stream.
//!
//! The `fast` lane is an LZ4-class token stream with no entropy stage, which is
//! where its ratio goes: it hands back literal bytes and 16-bit offsets at face
//! value. This module is the missing stage. It codes a whole block's byte stream
//! with a static order-1 model, keyed on the previous byte's high nibble (16
//! contexts), at 12-bit precision, so the decoder is one table lookup per byte -
//! no search, no per-symbol arithmetic beyond two shifts and a mask.
//!
//! Static, not adaptive, on purpose: rANS encodes backwards and decodes forwards,
//! so the model has to be known before the first symbol. The table is therefore
//! carried in the payload, sparsely - only the symbols a context actually used -
//! which costs a few hundred bytes on a real block and is skipped entirely for
//! blocks too small to pay for it.
//!
//! The caller keeps the LZ4 token decoder: this only replaces the *bytes* the
//! decoder reads, so `fast`'s decode path is unchanged apart from an expansion
//! step in front of it.

use crate::error::{Error, Result};

/// Lower bound of the rANS state. 1<<23 leaves 8 bits of renormalisation room at
/// 12-bit precision, so a `put` never has to shift more than one byte.
const RANS_L: u32 = 1 << 23;
/// Frequency totals are a power of two so the decoder can index a table directly.
const PROB_BITS: u32 = 11;
const TOT: u32 = 1 << PROB_BITS;
/// Contexts: the previous byte's high nibble. Sixteen tables is the trade between
/// model cost (carried per block) and the ratio an order-1 model can reach.
pub const CTX: usize = 8;
/// Below this many bytes the table costs more than the model can save.
const MIN_INPUT: usize = 1 << 14;

fn ctx_of(prev: u8) -> usize {
    (prev >> 5) as usize
}

/// Normalise counts to a total of `TOT`, keeping every used symbol at least one
/// slot. Symbols with zero count stay at zero: the encoder never emits them.
fn normalise(counts: &[u32; 256]) -> [u32; 256] {
    let mut out = [0u32; 256];
    let used: u32 = counts.iter().filter(|&&c| c > 0).count() as u32;
    if used == 0 {
        return out;
    }
    let sum: u32 = counts.iter().sum();
    if sum == 0 {
        return out;
    }
    // Every used symbol gets one slot first, so no symbol the encoder may emit is
    // left uncodable, then the rest is shared out in proportion.
    let spare = TOT - used;
    let mut assigned = used;
    let mut best = (0usize, 0u32);
    for (i, &c) in counts.iter().enumerate() {
        if c == 0 {
            continue;
        }
        let share = ((c as u64 * spare as u64) / sum as u64) as u32;
        out[i] = 1 + share;
        assigned += share;
        if c > best.1 {
            best = (i, c);
        }
    }
    // Rounding leaves a few slots; give them to the most frequent symbol so the
    // total lands exactly on TOT.
    if assigned < TOT {
        out[best.0] += TOT - assigned;
    }
    out
}

/// One decode slot, packed into a single 32-bit word: symbol in the top 8 bits,
/// the symbol's cumulative start in the next 12, its frequency in the low 12.
///
/// The three fields together are 32 bits exactly, which matters more than it looks:
/// as a `(u8, u32, u32)` tuple a slot is 12 bytes, so the four tables (8 contexts x
/// 2048 slots) are 192 KiB and every symbol misses L2. Packed, they are 64 KiB and
/// fit, and the inner loop becomes one 4-byte load plus three shifts instead of a
/// load and a struct unpack.
const SLOT_SYM_SHIFT: u32 = 24;
const SLOT_START_SHIFT: u32 = 12;
const SLOT_MASK: u32 = (1 << 12) - 1;

#[inline]
fn slot_pack(sym: u8, start: u32, freq: u32) -> u32 {
    ((sym as u32) << SLOT_SYM_SHIFT) | (start << SLOT_START_SHIFT) | freq
}

/// Exact `n / f` and `n % f` from one 64-bit multiply, for the encoder's inner loop.
///
/// `state / f` is on the encoder's serial `state -> state` chain, once per symbol, and
/// on x86-64 a 32-bit divide is ~20-26 cycles that no other work can overlap. `f` is a
/// table entry (1..=2048, `PROB_BITS = 11`) fixed for the whole block, so the division
/// can be replaced by a reciprocal computed once per (context, symbol).
///
/// `m = floor(2^32 / f) + 1` and `q = mulhi(n, m)`. Writing `m = (2^32 + e) / f` with
/// `1 <= e <= f`, `n * m / 2^32 = n/f + n*e/(f*2^32)` and the correction term is below
/// 1 for every `n < 2^32`, so `q` is `n/f` or one more; a remainder that wrapped is the
/// tell, and subtracting `f` from it once fixes both. Exact - not approximate - and
/// tests::reciprocal_matches_exact_division pins it against `/` and `%` for every
/// frequency the model can emit.
#[inline]
fn div_mod_exact(n: u32, f: u32, m: u64) -> (u32, u32) {
    let q = ((n as u64 * m) >> 32) as u32;
    let r = n.wrapping_sub(q.wrapping_mul(f));
    // `over` is 0 or all-ones: a remainder with the sign bit set means `q` overshot.
    let over = ((r as i32) >> 31) as u32;
    (q.wrapping_sub(over & 1), r.wrapping_add(over & f))
}

/// The reciprocal of one frequency: `floor(2^32 / f) + 1`, or 0 for a symbol the
/// context never emits. The largest product `n * m` is `(2^32-1) * (2^32+1) = 2^64-1`,
/// so the multiply cannot overflow for any state the coder can hold.
#[inline]
fn recip_of(f: u32) -> u64 {
    if f == 0 {
        0
    } else {
        (1u64 << 32) / f as u64 + 1
    }
}

/// One reciprocal per (context, symbol), encoder-side only: the decoder never divides.
fn div_table(freq: &[[u32; 256]]) -> Vec<[u64; 256]> {
    freq.iter()
        .map(|row| {
            let mut out = [0u64; 256];
            for (s, &f) in row.iter().enumerate() {
                out[s] = recip_of(f);
            }
            out
        })
        .collect()
}

struct Tables {
    /// `TOT`-sized packed decode table per context, see [`slot_pack`].
    dec: Vec<u32>,
    freq: Vec<[u32; 256]>,
    cum: Vec<[u32; 256]>,
}

fn build_tables<const C: usize>(counts: &[[u32; 256]; C]) -> Tables {
    let mut freq = Vec::with_capacity(C);
    for count in counts.iter() {
        freq.push(normalise(count));
    }
    tables_from_freq(&freq)
}

/// Tables for frequencies that already sum to `TOT`. The decoder must use the
/// table exactly as it was carried, so normalising a second time is a bug: it
/// would redistribute the frequencies and decode something else.
fn tables_from_freq(freq: &[[u32; 256]]) -> Tables {
    let mut cum = Vec::with_capacity(freq.len());
    let mut dec = vec![0u32; freq.len() * TOT as usize];
    for (c, f) in freq.iter().enumerate() {
        let f = *f;
        let mut start = 0u32;
        let mut slots = [0u32; 256];
        for (s, &fi) in f.iter().enumerate() {
            slots[s] = start;
            for slot in start..start + fi {
                dec[c * TOT as usize + slot as usize] = slot_pack(s as u8, start, fi);
            }
            start += fi;
        }
        cum.push(slots);
    }
    Tables { dec, freq: freq.to_vec(), cum }
}

fn write_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn read_u32(data: &[u8], at: usize) -> Result<u32> {
    if at + 4 > data.len() {
        return Err(Error::Corrupt("rans: truncated state"));
    }
    Ok(u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]))
}

/// Serialise the model sparsely: per context, how many symbols, then (symbol,
/// frequency) pairs as varints.
fn write_model(out: &mut Vec<u8>, freq: &[[u32; 256]]) {
    for table in freq.iter() {
        let used: Vec<(usize, u32)> = table.iter().enumerate().filter(|(_, &f)| f > 0)
            .map(|(s, &f)| (s, f)).collect();
        crate::varint::write_varint(out, used.len() as u64);
        for (s, f) in used {
            out.push(s as u8);
            crate::varint::write_varint(out, f as u64);
        }
    }
}

/// Read the sparse model a payload carries, and prove it is a model.
///
/// The decoder indexes a `TOT`-slot table per context straight from these
/// frequencies, so a context whose frequencies sum to more than `TOT` writes past
/// the end of its own row (a panic on the last context, silent corruption of the
/// next one's row on any other) — all from a payload of a few dozen bytes. The
/// invariant the encoder maintains is exact: every context it emits is either empty
/// (no symbol it can produce) or sums to `TOT`, so the reader can check it.
fn read_model<const C: usize>(data: &[u8], at: &mut usize) -> Result<[[u32; 256]; C]> {
    let mut counts = [[0u32; 256]; C];
    for c in 0..C {
        let n = crate::varint::read_varint(data, at)? as usize;
        if n > 256 {
            return Err(Error::Corrupt("rans: model too wide"));
        }
        let mut total: u64 = 0;
        for _ in 0..n {
            if *at >= data.len() {
                return Err(Error::Corrupt("rans: truncated model"));
            }
            let s = data[*at] as usize;
            *at += 1;
            let f = crate::varint::read_varint(data, at)?;
            if f == 0 || f > TOT as u64 {
                return Err(Error::Corrupt("rans: impossible frequency"));
            }
            if counts[c][s] != 0 {
                return Err(Error::Corrupt("rans: symbol listed twice"));
            }
            counts[c][s] = f as u32;
            total += f;
        }
        // Empty is legal (a context no symbol fell into); anything else has to be
        // exactly one table's worth, which is also what makes `PROB_BITS` a checked
        // parameter rather than a shared constant: change it and every payload
        // fails here instead of decoding to something else.
        if total != 0 && total != TOT as u64 {
            return Err(Error::Corrupt("rans: model does not sum to its total"));
        }
    }
    Ok(counts)
}

/// Entropy-code `data`. Returns `None` when the model cannot pay for itself, so
/// the caller can keep the plain token stream.
pub fn encode(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < MIN_INPUT {
        return None;
    }
    let mut counts = [[0u32; 256]; CTX];
    let mut prev = 0u8;
    for &b in data {
        counts[ctx_of(prev)][b as usize] += 1;
        prev = b;
    }
    let tables = build_tables(&counts);
    let div = div_table(&tables.freq);
    let mut body = Vec::with_capacity(data.len());
    let mut state: u32 = RANS_L;
    // rANS is a stack: the decoder pops symbols in the order the encoder pushed
    // them, so the encoder walks the data backwards. The context of a byte is the
    // byte before it in the data, which the decoder has already produced when it
    // reaches it - so both sides agree on the table without storing a context
    // stream. Two interleaved streams were tried for decode ILP and measured worse
    // on both ratio and extract speed, so this stays a single chain.
    for i in (0..data.len()).rev() {
        let b = data[i];
        let prev = if i == 0 { 0u8 } else { data[i - 1] };
        let c = ctx_of(prev);
        let f = tables.freq[c][b as usize];
        let start = tables.cum[c][b as usize];
        if f == 0 {
            return None;
        }
        let x_max = ((RANS_L >> PROB_BITS) << 8) * f;
        while state >= x_max {
            body.push((state & 0xff) as u8);
            state >>= 8;
        }
        let (q, r) = div_mod_exact(state, f, div[c][b as usize]);
        state = (q << PROB_BITS) + r + start;
    }
    let mut out = Vec::with_capacity(body.len() + 4096);
    write_u32(&mut out, state);
    write_model(&mut out, &tables.freq);
    // The header carries the number of symbols (the expanded length), not the body
    // length: the body is whatever follows, and the decoder needs to know how many
    // bytes to pop off the stack.
    crate::varint::write_varint(&mut out, data.len() as u64);
    // Stored in reverse production order, so the byte pushed last is the one the
    // decoder needs first.
    out.extend(body.iter().rev());
    if out.len() >= data.len() {
        return None;
    }
    Some(out)
}

/// `max_out` bounds what this body may produce: the wrapped token stream is never
/// longer than the block it came from, so the declared symbol count can be checked
/// against a real limit instead of reserving up to 256 MiB on a 20-byte payload.
pub fn decode(payload: &[u8], out: &mut Vec<u8>, max_out: usize) -> Result<usize> {
    let mut state = read_u32(payload, 0)?;
    let mut at = 4;
    let carried = read_model::<CTX>(payload, &mut at)?;
    let tables = tables_from_freq(&carried);
    let symbols = crate::varint::read_varint(payload, &mut at)? as usize;
    if symbols > max_out {
        return Err(Error::Corrupt("rans: declared length out of range"));
    }
    let body = &payload[at..];
    let start_len = out.len();
    // Sized once. Writing by index instead of pushing was measured *slower*
    // (96.4 ms against 90.2 on enwik8): `resize` zero-fills the buffer and then the
    // loop overwrites it, which costs more than the push it replaces. The crate
    // forbids `unsafe`, so `spare_capacity_mut` is not an option either.
    out.reserve_exact(symbols);
    let mut prev = 0u8;
    let mut pulled = 0usize;
    for _ in 0..symbols {
        let c = ctx_of(prev);
        let slot = (state & (TOT - 1)) as usize;
        let packed = tables.dec[c * TOT as usize + slot];
        let sym = (packed >> SLOT_SYM_SHIFT) as u8;
        let start = (packed >> SLOT_START_SHIFT) & SLOT_MASK;
        let f = packed & SLOT_MASK;
        state = f * (state >> PROB_BITS) + slot as u32 - start;
        while state < RANS_L {
            let byte = match body.get(pulled) {
                Some(&b) => b,
                None => return Err(Error::Corrupt("rans: body underrun")),
            };
            pulled += 1;
            state = (state << 8) | byte as u32;
        }
        out.push(sym);
        prev = sym;
    }
    if pulled != body.len() {
        return Err(Error::Corrupt("rans: body left over"));
    }
    Ok(out.len() - start_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The encoder replaced `state / f` with a reciprocal, so the reciprocal has to be
    /// exact for every frequency the model can emit and every state the coder can hold
    /// - not "usually right": one wrong quotient moves a byte and the payload stops
    /// being the same archive.
    ///
    /// The proof is in `div_mod_exact`'s doc comment (`q` overshoots by at most one, and
    /// a wrapped remainder is the tell); this test is the machine check. For each `f` it
    /// sweeps every small `n`, every multiple of `f` and its neighbours (the only places
    /// a reciprocal can disagree), the top of the range, and a spread of random states.
    #[test]
    fn reciprocal_matches_exact_division() {
        let mut s = 0x2545_F491_4F6C_DD1Du64;
        let mut rnd = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        for f in 1..=TOT {
            let m = recip_of(f);
            // The widest product the coder can present must not wrap the u64 multiply.
            assert!(
                (u32::MAX as u64).checked_mul(m).is_some(),
                "reciprocal for f={f} overflows the multiply"
            );
            let check = |n: u32| {
                assert_eq!(
                    div_mod_exact(n, f, m),
                    (n / f, n % f),
                    "reciprocal disagrees with / and % at f={f} n={n}"
                );
            };
            for n in 0..2_000u32 {
                check(n);
            }
            let mut k = 1u64;
            while k * f as u64 <= u32::MAX as u64 && k < 5_000 {
                let base = k * f as u64;
                for d in [-1i64, 0, 1] {
                    let n = base as i64 + d;
                    if (0..=u32::MAX as i64).contains(&n) {
                        check(n as u32);
                    }
                }
                k += 1;
            }
            for n in [
                u32::MAX,
                u32::MAX - 1,
                u32::MAX - 2,
                1 << 31,
                (1 << 31) - 1,
                (1 << 31) + 1,
                0,
                1,
            ] {
                check(n);
            }
            for _ in 0..200 {
                check(rnd() as u32);
            }
        }
    }

    /// The decode table is indexed straight from the payload's frequencies, so a
    /// model whose context sums past `TOT` used to write into the next context's row
    /// (or past the end of the table on the last one) - a panic from a payload of a
    /// few dozen bytes. It has to be a refusal.
    #[test]
    fn a_model_that_overfills_its_table_is_refused() {
        // [state][ctx0: one symbol (0) with frequency TOT+1][symbols][body]
        let mut p = Vec::new();
        p.extend_from_slice(&RANS_L.to_le_bytes());
        crate::varint::write_varint(&mut p, 1);
        p.push(0);
        crate::varint::write_varint(&mut p, (TOT + 1) as u64);
        for _ in 1..CTX {
            crate::varint::write_varint(&mut p, 0);
        }
        crate::varint::write_varint(&mut p, 1);
        let mut out = Vec::new();
        let res = decode(&p, &mut out, 1024);
        assert!(res.is_err(), "an impossible model must be refused: {res:?}");
    }

    /// A context that is short of `TOT` is equally impossible, and just as dangerous
    /// to accept: the table would decode slots the encoder never assigned.
    #[test]
    fn a_model_that_underfills_its_table_is_refused() {
        let mut p = Vec::new();
        p.extend_from_slice(&RANS_L.to_le_bytes());
        crate::varint::write_varint(&mut p, 1);
        p.push(0);
        crate::varint::write_varint(&mut p, (TOT / 2) as u64);
        for _ in 1..CTX {
            crate::varint::write_varint(&mut p, 0);
        }
        crate::varint::write_varint(&mut p, 1);
        let mut out = Vec::new();
        assert!(decode(&p, &mut out, 1024).is_err(), "a half model must be refused");
    }

    /// A declared symbol count larger than the block the stream came from used to
    /// reserve up to 256 MiB from a 20-byte payload.
    #[test]
    fn a_declared_length_past_the_callers_bound_is_refused() {
        let data = vec![b'a'; 40_000];
        let coded = encode4(&data).expect("should code");
        let mut out = Vec::new();
        assert!(decode4(&coded, &mut out, 16).is_err(), "bound must be enforced");
        // ... and the real bound still decodes it.
        let mut ok = Vec::new();
        decode4(&coded, &mut ok, data.len()).expect("decode");
        assert_eq!(ok, data);
    }

    fn roundtrip4(data: &[u8]) {
        match encode4(data) {
            Some(coded) => {
                let mut back = Vec::new();
                decode4(&coded, &mut back, data.len()).expect("decode4");
                assert_eq!(back.len(), data.len(), "rans4 round-trip changed the length");
                if let Some(i) = back.iter().zip(data.iter()).position(|(a, b)| a != b) {
                    panic!("rans4 round-trip differs at byte {i}");
                }
            }
            None => {
                // Refusing is allowed; producing something that does not round-trip
                // is not.
                assert!(encode4(data).is_none());
            }
        }
    }

    #[test]
    fn roundtrip4_various() {
        // Sizes on both sides of every four-symbol boundary in the loop.
        for n in [0usize, 1, 2, 3, 4, 5, 7, 8, 9, 16383, 16384, 16385, 20000] {
            let data: Vec<u8> = (0..n).map(|i| ((i * 37) % 251) as u8).collect();
            roundtrip4(&data);
        }
        let text = b"the quick brown fox jumps over the lazy dog. ".repeat(2000);
        roundtrip4(&text);
        let mut x = 0xCAFE_F00Du32;
        let rnd: Vec<u8> = (0..40_000).map(|_| {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (x >> 24) as u8
        }).collect();
        roundtrip4(&rnd);
    }

    #[test]
    fn interleaved_costs_about_the_same_as_single() {
        // Four states carry four tails instead of one, so allow a little slack but
        // catch a real regression: the whole point is that ratio does not move.
        let text = b"the quick brown fox jumps over the lazy dog. ".repeat(4000);
        let one = encode(&text).expect("single");
        let four = encode4(&text).expect("interleaved");
        let delta = four.len() as i64 - one.len() as i64;
        assert!(delta.abs() <= one.len() as i64 / 1000,
                "rans4 {} vs rans1 {} bytes", four.len(), one.len());
    }

    fn roundtrip(data: &[u8]) {
        match encode(data) {
            Some(coded) => {
                let mut back = Vec::new();
                decode(&coded, &mut back, data.len()).expect("decode");
                assert_eq!(back.len(), data.len(), "rANS round-trip changed the length");
                if let Some(i) = back.iter().zip(data.iter()).position(|(a, b)| a != b) {
                    panic!("rANS round-trip differs at byte {i}: {:?} vs {:?}", back[i], data[i]);
                }
            }
            None => {}
        }
    }

    #[test]
    fn roundtrips_text_like_data() {
        let mut data = Vec::new();
        for i in 0..40000 {
            data.extend_from_slice(format!("entry-{}-value-{}\n", i % 977, i % 13).as_bytes());
        }
        roundtrip(&data);
    }

    #[test]
    fn roundtrips_token_like_bytes() {
        // What a real block's token stream looks like: small tokens, offsets, literals.
        let mut data = Vec::new();
        let mut x = 0x12345678u32;
        for _ in 0..60000 {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            data.push((x >> 24) as u8);
            data.push((x >> 16) as u8);
        }
        roundtrip(&data);
    }

    #[test]
    fn roundtrips_low_entropy() {
        roundtrip(&vec![b'a'; 50000]);
        let mut skew = Vec::new();
        for i in 0..50000 {
            skew.push(if i % 97 == 0 { b'z' } else { b'a' });
        }
        roundtrip(&skew);
    }

    #[test]
    fn shrinks_a_skewed_stream() {
        let mut data = Vec::new();
        for i in 0..200000 {
            data.push(if i % 5 == 0 { b'b' } else { b'a' });
        }
        let coded = encode(&data).expect("should code");
        assert!(coded.len() * 4 < data.len(), "skewed stream should shrink 4x, got {}", coded.len());
    }

    #[test]
    fn refuses_tiny_blocks() {
        assert!(encode(&vec![7u8; 100]).is_none());
    }
}

// ---------------------------------------------------------------------------
// Four interleaved states.
//
// The single-state coder above has one dependency chain per byte: `state` depends
// on the previous `state`, so the CPU can overlap almost nothing and a block decodes
// at one symbol per few cycles no matter how wide the core is. Splitting the symbols
// round-robin over four states gives four independent chains; the only cross-symbol
// dependency left is the *context* (the previous byte), which is a shift and a table
// index rather than a multiply.
//
// The model is the same table, built the same way and carried the same way, so the
// ratio moves by whatever the four renormalisation streams' tail bytes differ by
// (a handful of bytes a block, either direction), and the payload stays
// self-describing: method `10`, with the four states and the four stream lengths in
// its header. Method `7` keeps decoding the single-state form.
// ---------------------------------------------------------------------------

/// Interleaving width. Four is where the decode loop is still one cache line of
/// table per state and the state registers fit in a register file.
pub const ILV: usize = 4;

/// Entropy-code `data` over [`ILV`] interleaved states.
pub fn encode4(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < MIN_INPUT {
        return None;
    }
    let mut counts = [[0u32; 256]; CTX];
    let mut prev = 0u8;
    for &b in data {
        counts[ctx_of(prev)][b as usize] += 1;
        prev = b;
    }
    let tables = build_tables(&counts);
    let div = div_table(&tables.freq);
    let mut states = [RANS_L; ILV];
    let mut bodies: [Vec<u8>; ILV] = std::array::from_fn(|_| Vec::with_capacity(data.len() / ILV + 16));
    for i in (0..data.len()).rev() {
        let b = data[i];
        let prev = if i == 0 { 0u8 } else { data[i - 1] };
        let c = ctx_of(prev);
        let f = tables.freq[c][b as usize];
        if f == 0 {
            return None;
        }
        let start = tables.cum[c][b as usize];
        let k = i % ILV;
        let mut state = states[k];
        let x_max = ((RANS_L >> PROB_BITS) << 8) * f;
        while state >= x_max {
            bodies[k].push((state & 0xff) as u8);
            state >>= 8;
        }
        let (q, r) = div_mod_exact(state, f, div[c][b as usize]);
        states[k] = (q << PROB_BITS) + r + start;
    }
    for body in bodies.iter_mut() {
        body.reverse();
    }
    let mut out = Vec::with_capacity(data.len() + 4096);
    out.push(CTX as u8);
    for state in states {
        write_u32(&mut out, state);
    }
    for body in &bodies {
        crate::varint::write_varint(&mut out, body.len() as u64);
    }
    write_model(&mut out, &tables.freq);
    crate::varint::write_varint(&mut out, data.len() as u64);
    for body in &bodies {
        out.extend_from_slice(body);
    }
    if out.len() >= data.len() {
        return None;
    }
    Some(out)
}

pub fn decode4(payload: &[u8], out: &mut Vec<u8>, max_out: usize) -> Result<usize> {
    // The context count is written down rather than assumed. It used to be a
    // compile-time constant on both sides, which meant changing `CTX` silently
    // redefined every existing payload: the same bytes decode to different symbols,
    // and the only thing that catches it is the block's XXH64 - reported as
    // corruption, with no way to tell an old archive from a damaged one.
    let ctx = *payload.first().ok_or(Error::Truncated)? as usize;
    if ctx != CTX {
        return Err(Error::Corrupt("rans4: unsupported context count"));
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
    let carried = read_model::<CTX>(payload, &mut at)?;
    let tables = tables_from_freq(&carried);
    let symbols = crate::varint::read_varint(payload, &mut at)? as usize;
    if symbols > max_out {
        return Err(Error::Corrupt("rans4: declared length out of range"));
    }
    let mut bodies: [&[u8]; ILV] = [&[]; ILV];
    for (k, len) in lens.iter().enumerate() {
        let end = at.checked_add(*len).ok_or(Error::Truncated)?;
        bodies[k] = payload.get(at..end).ok_or(Error::Truncated)?;
        at = end;
    }
    if at != payload.len() {
        return Err(Error::Corrupt("rans4: trailing bytes"));
    }
    let mut pulled = [0usize; ILV];
    let start_len = out.len();
    out.reserve_exact(symbols);
    let mut prev = 0u8;
    /// One symbol from state `$k`: the same arithmetic the single-state coder does,
    /// written four times so the four chains overlap in the scheduler.
    macro_rules! step {
        ($k:expr) => {{
            let c = ctx_of(prev);
            let slot = (states[$k] & (TOT - 1)) as usize;
            let packed = tables.dec[c * TOT as usize + slot];
            let sym = (packed >> SLOT_SYM_SHIFT) as u8;
            let start = (packed >> SLOT_START_SHIFT) & SLOT_MASK;
            let f = packed & SLOT_MASK;
            states[$k] = f * (states[$k] >> PROB_BITS) + slot as u32 - start;
            while states[$k] < RANS_L {
                let byte = match bodies[$k].get(pulled[$k]) {
                    Some(&b) => b,
                    None => return Err(Error::Corrupt("rans4: body underrun")),
                };
                pulled[$k] += 1;
                states[$k] = (states[$k] << 8) | byte as u32;
            }
            out.push(sym);
            prev = sym;
        }};
    }
    let mut left = symbols;
    while left >= ILV {
        step!(0);
        step!(1);
        step!(2);
        step!(3);
        left -= ILV;
    }
    // The tail still has to name the right state: symbol `symbols - left + n` uses
    // state `(symbols - left + n) % ILV`.
    let first = symbols - left;
    for n in 0..left {
        match (first + n) % ILV {
            0 => step!(0),
            1 => step!(1),
            2 => step!(2),
            _ => step!(3),
        }
    }
    Ok(out.len() - start_len)
}

/// Context count for the paired coder: eight for each of the two streams.
pub const CTX_PAIR: usize = 16;

/// Two streams, one model: context `(stream << 3) | (previous byte >> 5)`.
///
/// A token stream carries two alphabets at once - literal bytes, and the structure
/// bytes (token nibbles, length extensions, offsets) - and an order-1 model over the
/// interleaved sequence learns both in the same eight tables, so each pollutes the
/// other's statistics. Measured on the nine tuning corpora, a *finer* context on the
/// interleaved stream is worth 0.066 % (the work log item 6); separating the alphabets
/// is the part that matters, and it needs no second model header: one table set, split
/// by the class bit, so a 1 MiB block pays what it paid before.
///
/// The encoder walks the concatenation `a ++ b` backwards (rANS is a stack), and the
/// decoder walks it forwards, switching class at `a.len()`, which the header states.
pub fn encode4_pair(a: &[u8], b: &[u8]) -> Option<Vec<u8>> {
    let split = a.len();
    let n = split + b.len();
    if n < MIN_INPUT {
        return None;
    }
    let byte = |i: usize| -> u8 {
        if i < split {
            a[i]
        } else {
            b[i - split]
        }
    };
    let ctx = |i: usize| -> usize {
        let prev = if i == 0 { 0 } else { byte(i - 1) };
        (if i >= split { 8 } else { 0 }) | (prev >> 5) as usize
    };
    let mut counts = [[0u32; 256]; CTX_PAIR];
    for i in 0..n {
        counts[ctx(i)][byte(i) as usize] += 1;
    }
    let tables = build_tables(&counts);
    let div = div_table(&tables.freq);
    let mut states = [RANS_L; ILV];
    let mut bodies: [Vec<u8>; ILV] = std::array::from_fn(|_| Vec::with_capacity(n / ILV + 16));
    for i in (0..n).rev() {
        let sym = byte(i);
        let c = ctx(i);
        let f = tables.freq[c][sym as usize];
        if f == 0 {
            return None;
        }
        let start = tables.cum[c][sym as usize];
        let k = i % ILV;
        let mut state = states[k];
        let x_max = ((RANS_L >> PROB_BITS) << 8) * f;
        while state >= x_max {
            bodies[k].push((state & 0xff) as u8);
            state >>= 8;
        }
        let (q, r) = div_mod_exact(state, f, div[c][sym as usize]);
        states[k] = (q << PROB_BITS) + r + start;
    }
    for body in bodies.iter_mut() {
        body.reverse();
    }
    let mut out = Vec::with_capacity(n + 8192);
    out.push(CTX_PAIR as u8);
    for state in states {
        write_u32(&mut out, state);
    }
    for body in &bodies {
        crate::varint::write_varint(&mut out, body.len() as u64);
    }
    write_model(&mut out, &tables.freq);
    crate::varint::write_varint(&mut out, split as u64);
    crate::varint::write_varint(&mut out, n as u64);
    for body in &bodies {
        out.extend_from_slice(body);
    }
    if out.len() >= n {
        return None;
    }
    Some(out)
}

/// Decoder counterpart of [`encode4_pair`]: fills `a` with the first `split` symbols
/// and `b` with the rest.
pub fn decode4_pair(
    payload: &[u8],
    a: &mut Vec<u8>,
    b: &mut Vec<u8>,
    max_out: usize,
) -> Result<()> {
    let ctx = *payload.first().ok_or(Error::Truncated)? as usize;
    if ctx != CTX_PAIR {
        return Err(Error::Corrupt("rans4_pair: unsupported context count"));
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
    let carried = read_model::<CTX_PAIR>(payload, &mut at)?;
    let tables = tables_from_freq(&carried);
    let split = crate::varint::read_varint(payload, &mut at)? as usize;
    let n = crate::varint::read_varint(payload, &mut at)? as usize;
    if n > max_out || split > n {
        return Err(Error::Corrupt("rans4_pair: declared length out of range"));
    }
    let mut bodies: [&[u8]; ILV] = [&[]; ILV];
    for (k, len) in lens.iter().enumerate() {
        let end = at.checked_add(*len).ok_or(Error::Truncated)?;
        bodies[k] = payload.get(at..end).ok_or(Error::Truncated)?;
        at = end;
    }
    if at != payload.len() {
        return Err(Error::Corrupt("rans4_pair: trailing bytes"));
    }
    let mut pulled = [0usize; ILV];
    a.reserve_exact(split);
    b.reserve_exact(n - split);
    let mut prev = 0u8;
    macro_rules! step {
        ($k:expr, $i:expr) => {{
            let c = (if $i >= split { 8 } else { 0 }) | (prev >> 5) as usize;
            let slot = (states[$k] & (TOT - 1)) as usize;
            let packed = tables.dec[c * TOT as usize + slot];
            let sym = (packed >> SLOT_SYM_SHIFT) as u8;
            let start = (packed >> SLOT_START_SHIFT) & SLOT_MASK;
            let f = packed & SLOT_MASK;
            states[$k] = f * (states[$k] >> PROB_BITS) + slot as u32 - start;
            while states[$k] < RANS_L {
                let byte = match bodies[$k].get(pulled[$k]) {
                    Some(&b) => b,
                    None => return Err(Error::Corrupt("rans4_pair: body underrun")),
                };
                pulled[$k] += 1;
                states[$k] = (states[$k] << 8) | byte as u32;
            }
            if $i < split {
                a.push(sym);
            } else {
                b.push(sym);
            }
            prev = sym;
        }};
    }
    let mut i = 0usize;
    while i + ILV <= n {
        step!(0, i);
        step!(1, i + 1);
        step!(2, i + 2);
        step!(3, i + 3);
        i += ILV;
    }
    while i < n {
        match i % ILV {
            0 => step!(0, i),
            1 => step!(1, i),
            2 => step!(2, i),
            _ => step!(3, i),
        }
        i += 1;
    }
    Ok(())
}
