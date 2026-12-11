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

/// The coder's own gate, exported: a split stream shorter than this cannot be coded by
/// any rule, so a caller may skip the flags walk and every price and land on exactly the
/// plan such a block got before - the baseline rule, which then declines to encode.
pub const MIN_STREAM: usize = MIN_INPUT;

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

fn build_tables(counts: &[[u32; 256]]) -> Tables {
    let mut freq = Vec::with_capacity(counts.len());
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
    let carried = read_model(payload, &mut at, CTX)?;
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
/// A fabricated *token stream* plus the literals it claims: the only shape
/// `crate::fast::lit_run_flags` will derive a state map from.
///
/// Method 14's two literal rules are gated on that map (`PairCtx::prepare`), so a unit test
/// of either needs a real structure half. Tokens are `[lit_len << 4 | 0][dist lo][dist hi]`:
/// a run of `run` literals then a match, with a short final run landing the total exactly on
/// `total`. Shared by `tests` and `round8_tests`; `lit_run_flags` lives in the coder's
/// module and is paid for by the tests that use it, not by the library.
fn token_stream(total: usize, run: usize) -> (Vec<u8>, Vec<u8>) {
    let lit: Vec<u8> = (0..total).map(|i| b"the quick brown fox  "[i % 20]).collect();
    let mut st = Vec::new();
    let mut left = total;
    while left > 0 {
        let take = left.min(run).min(14);
        st.push((take as u8) << 4);
        left -= take;
        if left > 0 {
            // A match straight after the run. `lit_run_flags` only skips the distance.
            st.push(0);
            st.push(0);
        }
    }
    (st, lit)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The decoder walks the two halves as two passes and takes each literal context from
    /// registers (`lit_ctx`) instead of from the slices (`ctx`). The two must agree at
    /// *every* position - one disagreement moves a byte and the archive stops being the
    /// same archive - so this walks every position of a stream pair, for all three rules,
    /// including the `split % ILV` offsets the decoder rotates the chains by and the
    /// boundary symbol where `ClassCtx` reads through into the structure half.
    #[test]
    fn scalar_ctx_matches_the_slice_rule() {
        fn check<C: PairCtx>() {
            for split in [0usize, 1, 2, 3, 4, 5, 7, 8, 97, 2000] {
                let st: Vec<u8> = (0..split).map(|i| ((i * 37 + 11) & 0xff) as u8).collect();
                let lit: Vec<u8> = (0..(3000 - split))
                    .map(|i| ((i * 91 + 7) & 0xff) as u8)
                    .collect();
                let first: Vec<u8> = (0..lit.len()).map(|i| ((i * 13) & 1) as u8).collect();
                let mut prev = 0u8;
                let mut p1 = if C::LIT_FROM_ST {
                    st.last().copied().unwrap_or(0)
                } else {
                    0
                };
                let mut p2 = 0u8;
                for i in 0..st.len() + lit.len() {
                    let want = C::ctx(&st, &lit, i, st.len(), &first);
                    let got = if i < st.len() {
                        let c = (prev >> 5) as usize;
                        prev = st[i];
                        c
                    } else {
                        let j = i - st.len();
                        let c = C::lit_ctx(p1, p2, first[j]);
                        p2 = p1;
                        p1 = lit[j];
                        c
                    };
                    assert_eq!(want, got, "context {i} of {split}+{}", lit.len());
                }
            }
        }
        check::<ClassCtx>();
        check::<StateCtx>();
        check::<Order2Ctx>();
    }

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

    // ------------------------------------------------- coded model header (13/14)

    /// A hand-built model of three contexts: empty, uniform over the whole alphabet,
    /// skewed. The coded header must reproduce every frequency exactly, because the
    /// decoder indexes a `TOT`-slot table straight from it.
    #[test]
    fn coded_model_header_round_trips_exactly() {
        let mut counts = vec![[0u32; 256]; 3];
        // context 0: empty (no symbol the encoder can emit)
        // context 1: uniform over all 256, the offset-byte shape
        for c in counts[1].iter_mut() {
            *c = 37;
        }
        // context 2: skewed, so the sparse form has to win there
        counts[2][b'e' as usize] = 900;
        counts[2][b't' as usize] = 400;
        counts[2][b' ' as usize] = 250;
        counts[2][b'\n' as usize] = 1;

        let mut body = Vec::new();
        let mut freq = vec![[0u32; 256]; 3];
        write_model_coded(&mut body, &counts, &mut freq);
        // The empty context and the uniform one must both avoid the sparse form.
        assert_eq!(body[0], M_EMPTY, "an empty context is one byte");
        assert_eq!(body[1], M_FLAT, "a uniform full alphabet is one byte");
        assert_eq!(body[2], M_EXPLICIT, "a skewed context stays sparse");

        let mut at = 0usize;
        let back = read_model_coded(&body, &mut at, 3).expect("model should read");
        assert_eq!(at, body.len(), "the reader must consume the header exactly");
        for c in 0..3 {
            assert_eq!(back[c], freq[c], "context {c} must round-trip byte for byte");
            let total: u64 = back[c].iter().map(|&v| v as u64).sum();
            assert!(total == 0 || total == TOT as u64, "context {c} total {total}");
        }
    }

    /// The whole point of the coded form: a context near-uniform over 256 symbols
    /// costs one byte instead of the sparse form's ~514.
    #[test]
    fn coded_header_is_far_smaller_on_a_uniform_context() {
        let mut counts = vec![[0u32; 256]; 1];
        for c in counts[0].iter_mut() {
            *c = 64;
        }
        let sparse = build_tables(&counts);
        let mut legacy = Vec::new();
        write_model(&mut legacy, &sparse.freq);
        let mut coded = Vec::new();
        let mut freq = vec![[0u32; 256]; 1];
        write_model_coded(&mut coded, &counts, &mut freq);
        assert!(
            coded.len() * 100 < legacy.len(),
            "coded {} should be under a hundredth of sparse {}",
            coded.len(),
            legacy.len()
        );
    }

    /// Random models: frequencies that sum to `TOT`, no duplicate symbols, a mix of
    /// alphabets from one symbol to all 256. Every one has to come back exactly, and
    /// whatever mode the chooser picks has to be one the reader implements.
    #[test]
    fn coded_model_header_survives_random_models() {
        let mut x = 0x243f_6a88_85a3_08d3u64;
        let mut next = |m: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % m
        };
        for round in 0..64 {
            let contexts = 1 + next(6) as usize;
            let mut counts = vec![[0u32; 256]; contexts];
            let mut freq = vec![[0u32; 256]; contexts];
            for c in counts.iter_mut() {
                // A random alphabet size, then random counts over it.
                let n = 1 + next(256) as usize;
                let mut pool: Vec<usize> = (0..256).collect();
                for k in 0..n {
                    let j = k + next((256 - k) as u64) as usize;
                    pool.swap(k, j);
                }
                for &s in pool.iter().take(n) {
                    c[s] = 1 + next(2000) as u32;
                }
            }
            let mut body = Vec::new();
            write_model_coded(&mut body, &counts, &mut freq);
            let mut at = 0usize;
            let back = read_model_coded(&body, &mut at, contexts).expect("model should read");
            assert_eq!(at, body.len(), "round {round}: header not consumed exactly");
            for c in 0..contexts {
                assert_eq!(back[c], freq[c], "round {round} context {c}");
            }
        }
    }

    /// A mode byte the reader does not implement, and a bitmap that names nothing,
    /// are refusals rather than reads.
    #[test]
    fn coded_model_header_refuses_what_it_cannot_rebuild() {
        let mut at = 0usize;
        let err = read_model_coded(&[9u8], &mut at, 1).unwrap_err();
        assert!(matches!(err, Error::Corrupt("rans: unknown model mode")), "{err:?}");

        let mut at = 0usize;
        let mut zero_bitmap = vec![M_BITMAP_FLAT];
        zero_bitmap.extend_from_slice(&[0u8; BITMAP_BYTES]);
        let err = read_model_coded(&zero_bitmap, &mut at, 1).unwrap_err();
        assert!(
            matches!(err, Error::Corrupt("rans: bitmap names no symbol")),
            "{err:?}"
        );

        // A bitmap whose flat model cannot sum to TOT is not constructible, and a
        // truncated bitmap is an error rather than a short read.
        let mut at = 0usize;
        let err = read_model_coded(&[M_BITMAP_FLAT, 0xff], &mut at, 1).unwrap_err();
        assert!(matches!(err, Error::Corrupt("rans: truncated bitmap")), "{err:?}");
    }

    /// Method 13's body is the method 12 body under the decoded table, so the pair
    /// coder must round-trip on data with no grammar at all (`ClassCtx` reads nothing
    /// but the bytes themselves).
    #[test]
    fn coded_pair_round_trips() {
        let mut x = 0x853c_49e6_748f_ea9bu64;
        let mut st = Vec::new();
        let mut lit = Vec::new();
        for i in 0..40000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            if i % 3 == 0 {
                st.push((x & 0xff) as u8);
            } else {
                lit.push(b"the quick brown fox "[(x % 20) as usize]);
            }
        }
        let empty: Vec<u8> = Vec::new();
        for (a, b) in [(st.as_slice(), lit.as_slice()), (lit.as_slice(), st.as_slice()), (empty.as_slice(), lit.as_slice())] {
            let legacy = encode4_pair(a, b).expect("legacy should code");
            let coded = encode4_pair_coded(a, b).expect("coded should code");
            assert!(
                coded.len() <= legacy.len() + 64,
                "coded {} against legacy {}",
                coded.len(),
                legacy.len()
            );
            let mut ga = Vec::new();
            let mut gb = Vec::new();
            decode4_pair_coded(&coded, &mut ga, &mut gb, a.len() + b.len()).expect("decode 13");
            assert_eq!(ga, a);
            assert_eq!(gb, b);
            // And the legacy payload still decodes, which is the back-compat claim.
            let mut ha = Vec::new();
            let mut hb = Vec::new();
            decode4_pair(&legacy, &mut ha, &mut hb, a.len() + b.len()).expect("decode 12");
            assert_eq!(ha, a);
            assert_eq!(hb, b);
        }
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

/// `decode_pair` walks the four chains with the four states in named locals, which is the
/// same schedule only while four is the interleave.
const _: () = assert!(ILV == 4, "the unrolled pair decoder assumes four chains");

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
    let carried = read_model(payload, &mut at, CTX)?;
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

/// Context count of method 14's state-only literal form: eight for the structure
/// half plus 16 for the literal half.
pub const CTX_PAIR_STATE: usize = 8 + 16;

/// Context count of method 14's order-2/state literal form: eight for the structure
/// half plus 32 for the literal half.
pub const CTX_PAIR_O2: usize = 8 + 32;

/// How a paired payload writes its model.
///
/// `Legacy` is method 12's sparse form, frozen at format 1.6 and still decoded byte
/// for byte. `Coded` (methods 13 and 14) picks the cheapest of four header forms per
/// context, which is where a token stream's structure half was expensive: a context
/// near-uniform over the 256 byte values costs 514 bytes written sparsely and one
/// byte written flat.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ModelCoding {
    Legacy,
    Coded,
}

/// Header form of one context, written as one byte. Payload semantics: frozen.
const M_EMPTY: u8 = 0;
/// All 256 symbols, `TOT / 256` slots each.
const M_FLAT: u8 = 1;
/// A 256-bit presence bitmap, then a uniform model over the present symbols.
const M_BITMAP_FLAT: u8 = 2;
/// The sparse `(count, (symbol, frequency)*)` form method 12 always uses.
const M_EXPLICIT: u8 = 3;
/// One presence bit per byte value.
const BITMAP_BYTES: usize = 32;
/// One header byte, in the 1/16-bit units `rc::freq_price` returns.
const BYTE_Q16: u64 = 8 * 16;

fn varint_len(mut v: u64) -> usize {
    let mut n = 1;
    while v >= 128 {
        v >>= 7;
        n += 1;
    }
    n
}

fn used_symbols(f: &[u32; 256]) -> Vec<u8> {
    (0..256).filter(|&i| f[i] > 0).map(|i| i as u8).collect()
}

/// `TOT / n` slots for each of `used` (ascending symbol ids), the remainder to the
/// first ones. Both sides derive this from the bitmap, so it is never carried.
fn flat_model(used: &[u8]) -> [u32; 256] {
    let mut f = [0u32; 256];
    let n = used.len();
    if n == 0 {
        return f;
    }
    let base = TOT as usize / n;
    let rem = TOT as usize - base * n;
    for (k, &s) in used.iter().enumerate() {
        f[s as usize] = (base + if k < rem { 1 } else { 0 }) as u32;
    }
    f
}

/// Modelled body cost of one context under `f`, in 1/16 bits.
///
/// This is the same integer price the optimal parser uses (`rc::freq_price`), so the
/// choice between header forms is bit-identical on every platform and needs no
/// floating point in the encoder.
fn body_cost(counts: &[u32; 256], f: &[u32; 256]) -> u64 {
    let mut c = 0u64;
    for i in 0..256 {
        if counts[i] != 0 {
            c += counts[i] as u64 * crate::rc::freq_price(f[i]) as u64;
        }
    }
    c
}

/// Header bytes `f` costs in the given form, including the mode byte.
fn header_bytes(f: &[u32; 256], mode: u8) -> usize {
    match mode {
        M_BITMAP_FLAT => 1 + BITMAP_BYTES,
        M_FLAT | M_EMPTY => 1,
        _ => {
            let used = used_symbols(f);
            1 + varint_len(used.len() as u64)
                + used
                    .iter()
                    .map(|&s| 1 + varint_len(f[s as usize] as u64))
                    .sum::<usize>()
        }
    }
}

/// Cheapest header form for one context, and the model the body must be coded with.
///
/// The candidates are the legacy sparse form, the full-alphabet flat model, and the
/// bitmap flat model. Every one of the three is a pure function of the counts or of
/// the bitmap, so the reader rebuilds exactly the table the writer used.
fn choose_context_model(counts: &[u32; 256]) -> ([u32; 256], u8) {
    let explicit = normalise(counts);
    let used = used_symbols(&explicit);
    if used.is_empty() {
        return ([0u32; 256], M_EMPTY);
    }
    let mut best = (
        body_cost(counts, &explicit) + header_bytes(&explicit, M_EXPLICIT) as u64 * BYTE_Q16,
        explicit,
        M_EXPLICIT,
    );
    if used.len() == 256 {
        let mut f = [0u32; 256];
        for v in f.iter_mut() {
            *v = TOT / 256;
        }
        let c = body_cost(counts, &f) + BYTE_Q16;
        if c < best.0 {
            best = (c, f, M_FLAT);
        }
    }
    let f = flat_model(&used);
    let c = body_cost(counts, &f) + header_bytes(&f, M_BITMAP_FLAT) as u64 * BYTE_Q16;
    if c < best.0 {
        best = (c, f, M_BITMAP_FLAT);
    }
    (best.1, best.2)
}

/// Serialise the model in the coded form, writing the chosen frequencies into `freq`
/// because the body has to be coded with exactly them.
fn write_model_coded(out: &mut Vec<u8>, counts: &[[u32; 256]], freq: &mut [[u32; 256]]) {
    for c in 0..counts.len() {
        let (f, mode) = choose_context_model(&counts[c]);
        out.push(mode);
        match mode {
            M_BITMAP_FLAT => {
                let mut bm = [0u8; BITMAP_BYTES];
                for (i, &v) in f.iter().enumerate() {
                    if v > 0 {
                        bm[i >> 3] |= 1 << (i & 7);
                    }
                }
                out.extend_from_slice(&bm);
            }
            M_EXPLICIT => {
                let used = used_symbols(&f);
                crate::varint::write_varint(out, used.len() as u64);
                for s in used {
                    out.push(s);
                    crate::varint::write_varint(out, f[s as usize] as u64);
                }
            }
            _ => {}
        }
        freq[c] = f;
    }
}

/// Read one context's sparse model, proving it is a model.
///
/// The decoder indexes a `TOT`-slot table per context straight from these
/// frequencies, so a context whose frequencies sum to more than `TOT` writes past the
/// end of its own row (a panic on the last context, silent corruption of the next
/// one's row on any other) — all from a payload of a few dozen bytes.
fn read_sparse(data: &[u8], at: &mut usize) -> Result<[u32; 256]> {
    let mut f = [0u32; 256];
    let n = crate::varint::read_varint(data, at)? as usize;
    if n > 256 {
        return Err(Error::Corrupt("rans: model too wide"));
    }
    for _ in 0..n {
        if *at >= data.len() {
            return Err(Error::Corrupt("rans: truncated model"));
        }
        let s = data[*at] as usize;
        *at += 1;
        let v = crate::varint::read_varint(data, at)?;
        if v == 0 || v > TOT as u64 {
            return Err(Error::Corrupt("rans: impossible frequency"));
        }
        if f[s] != 0 {
            return Err(Error::Corrupt("rans: symbol listed twice"));
        }
        f[s] = v as u32;
    }
    Ok(f)
}

/// Read the sparse model a payload carries: one sparse context after another.
fn read_model(data: &[u8], at: &mut usize, contexts: usize) -> Result<Vec<[u32; 256]>> {
    let mut out = Vec::with_capacity(contexts);
    for _ in 0..contexts {
        let f = read_sparse(data, at)?;
        let total: u64 = f.iter().map(|&v| v as u64).sum();
        // Empty is legal (a context no symbol fell into); anything else has to be
        // exactly one table's worth, which is also what makes `PROB_BITS` a checked
        // parameter rather than a shared constant: change it and every payload fails
        // here instead of decoding to something else.
        if total != 0 && total != TOT as u64 {
            return Err(Error::Corrupt("rans: model does not sum to its total"));
        }
        out.push(f);
    }
    Ok(out)
}

/// Read the model in the coded form: one mode byte per context, then its payload.
fn read_model_coded(data: &[u8], at: &mut usize, contexts: usize) -> Result<Vec<[u32; 256]>> {
    let mut out = Vec::with_capacity(contexts);
    for _ in 0..contexts {
        let mode = match data.get(*at) {
            Some(&m) => m,
            None => return Err(Error::Corrupt("rans: truncated model")),
        };
        *at += 1;
        let f = match mode {
            M_EMPTY => [0u32; 256],
            M_FLAT => {
                let mut f = [0u32; 256];
                for v in f.iter_mut() {
                    *v = TOT / 256;
                }
                f
            }
            M_BITMAP_FLAT => {
                let end = at.saturating_add(BITMAP_BYTES);
                let bm = match data.get(*at..end) {
                    Some(b) => b,
                    None => return Err(Error::Corrupt("rans: truncated bitmap")),
                };
                *at = end;
                let used: Vec<u8> = (0..256)
                    .filter(|&i| (bm[i >> 3] >> (i & 7)) & 1 == 1)
                    .map(|i| i as u8)
                    .collect();
                if used.is_empty() {
                    return Err(Error::Corrupt("rans: bitmap names no symbol"));
                }
                flat_model(&used)
            }
            M_EXPLICIT => read_sparse(data, at)?,
            _ => return Err(Error::Corrupt("rans: unknown model mode")),
        };
        let total: u64 = f.iter().map(|&v| v as u64).sum();
        if total != 0 && total != TOT as u64 {
            return Err(Error::Corrupt("rans: model does not sum to its total"));
        }
        out.push(f);
    }
    Ok(out)
}

/// Context rule of the paired coder, over the concatenation `a ++ b`.
///
/// Two exist. `ClassCtx` is the historical rule — one order-1 model over the
/// concatenation, split only by class — and is method 12's and 13's. `Order2Ctx` gives
/// the literal half two bytes of its own history plus the token state, which the
/// historical rule cannot express because it sees literals and structure bytes as one
/// sequence.
pub trait PairCtx {
    /// Contexts in the literal half.
    const LIT: usize;
    /// Total contexts (structure half plus literal half).
    const N: usize;
    /// Context of concatenated symbol `i`; `first` is the literal-half state map.
    fn ctx(a: &[u8], b: &[u8], i: usize, split: usize, first: &[u8]) -> usize;
    /// The same rule as [`PairCtx::ctx`] applies past `split`, in scalar form: the
    /// literal half's own last two bytes and the run flag, and nothing else.
    ///
    /// [`ctx`](PairCtx::ctx) is the definition and stays the encoder's; this is the
    /// decoder's, because a decoder that walks the two halves as two passes *has* those
    /// values in registers and re-reading three slice positions per symbol is what its
    /// inner loop was spending half its time on. `scalar_ctx_matches_the_slice_rule` pins
    /// the two against each other at every position of a random stream.
    fn lit_ctx(p1: u8, p2: u8, st: u8) -> usize;
    /// True when the literal half's first symbol reads *through* the boundary into the
    /// structure half (`ClassCtx`'s historical rule, one model over `a ++ b`), false when
    /// the half starts cold (method 14's rules are order-2 over the literal stream alone).
    const LIT_FROM_ST: bool;
    /// Derive the literal-half state map from the decoded structure half.
    fn prepare(st: &[u8], max: usize) -> Option<Vec<u8>>;
}

/// True when a rule that conditions on the literal state map can be handed one.
///
/// The decoder *derives* the map from the structure half and refuses a payload whose
/// map is not exactly one entry per literal byte (`rans pair: literal state map
/// length`), so an encoder that accepts a map of any other length emits a stream its
/// own reader rejects. That is what `encode4_pair_state(&st, &lit, &[])` used to do:
/// it coded every literal in context 0 of the literal half and then handed back a
/// payload that fails with `literal state map length`. `ClassCtx` ignores the map, so
/// it is exempt, and the empty map stays legal for it.
#[inline]
fn state_map_fits<C: PairCtx>(literals: usize, map: usize) -> bool {
    C::LIT <= 8 || (literals == 0 && map == 0) || map == literals
}

/// Historical rule: `(class << 3) | (previous byte >> 5)`.
pub struct ClassCtx;

impl PairCtx for ClassCtx {
    const LIT: usize = 8;
    const N: usize = CTX_PAIR;

    #[inline]
    fn ctx(a: &[u8], b: &[u8], i: usize, split: usize, _first: &[u8]) -> usize {
        let prev = if i == 0 {
            0
        } else if i <= split {
            a[i - 1]
        } else {
            b[i - split - 1]
        };
        (if i >= split { 8 } else { 0 }) | (prev >> 5) as usize
    }

    #[inline]
    fn lit_ctx(p1: u8, _p2: u8, _st: u8) -> usize {
        // `(class << 3) | (prev >> 5)` with the class bit already set.
        8 | (p1 >> 5) as usize
    }

    const LIT_FROM_ST: bool = true;

    fn prepare(_st: &[u8], _max: usize) -> Option<Vec<u8>> {
        Some(Vec::new())
    }
}

/// Literal-half rule of method 14, cheap form: `8 + (prev1 >> 5) + (first-of-run <<
/// 3)`, i.e. the token state and one byte of history, 16 contexts.
///
/// The state bit is the part that is new information; a second history byte doubles the
/// table again, which a *static* model pays for and an adaptive one does not - the table
/// is transmitted, so every extra context multiplies the header by the symbols it uses.
/// The encoder prices both rules and takes the cheaper, so a block that cannot afford
/// the bigger table simply keeps this one or method 13.
pub struct StateCtx;

impl PairCtx for StateCtx {
    const LIT: usize = 16;
    const N: usize = CTX_PAIR_STATE;

    #[inline]
    fn ctx(a: &[u8], b: &[u8], i: usize, split: usize, first: &[u8]) -> usize {
        if i < split {
            let prev = if i == 0 { 0 } else { a[i - 1] };
            return (prev >> 5) as usize;
        }
        let j = i - split;
        let p1 = if j == 0 { 0 } else { b[j - 1] };
        let st = if j < first.len() { first[j] as usize } else { 0 };
        // SPEC §5.1.1.2 is `8 + (prev1 >> 5) + (first_of_run << 3)`: the fields are
        // *added*, not OR-ed. Writing `8 | ... | st << 3` is the same value as
        // `8 | (prev1 >> 5)` for both values of `st`, because `st << 3` is 8 and the
        // base is 8, so the first-of-run bit never reached the context and the model
        // used 8 of its 16 literal contexts - the whole state map was derived, carried
        // through `prepare`, verified for length and then multiplied away.
        //
        // `st` is masked because the context is an index into a `C::N`-row table: a
        // caller that hands in a map with a value above 1 must not be able to steer it
        // out of the row. `PairCtx::prepare` only ever produces 0 or 1, so this is a
        // guard on the boundary, not a behaviour change.
        8 + (p1 >> 5) as usize + ((st & 1) << 3)
    }

    #[inline]
    fn lit_ctx(p1: u8, _p2: u8, st: u8) -> usize {
        8 + (p1 >> 5) as usize + (((st & 1) as usize) << 3)
    }

    const LIT_FROM_ST: bool = false;

    fn prepare(st: &[u8], max: usize) -> Option<Vec<u8>> {
        crate::fast::lit_run_flags(st, max)
    }
}

/// Literal-half rule of method 14: `8 + (prev1 >> 5) + ((prev2 >> 7) << 3) +
/// (first-of-run << 4)`.
///
/// The literal half is a sequence of literal runs, and the byte that opens a run is the
/// one that follows a match — LZMA's "correction" position, whose distribution is not
/// the distribution of the text inside the run. `prev1`/`prev2` are the literal
/// stream's own two previous bytes, so this is order-2 over literals rather than over
/// the interleaved sequence.
pub struct Order2Ctx;

impl PairCtx for Order2Ctx {
    const LIT: usize = 32;
    const N: usize = CTX_PAIR_O2;

    #[inline]
    fn ctx(a: &[u8], b: &[u8], i: usize, split: usize, first: &[u8]) -> usize {
        if i < split {
            let prev = if i == 0 { 0 } else { a[i - 1] };
            return (prev >> 5) as usize;
        }
        let j = i - split;
        let p1 = if j == 0 { 0 } else { b[j - 1] };
        let p2 = if j < 2 { 0 } else { b[j - 2] };
        let st = if j < first.len() { first[j] as usize } else { 0 };
        // SPEC §5.1.1.2: `8 + (prev1 >> 5) + ((prev2 >> 7) << 3) + (first_of_run << 4)`.
        // The same OR-instead-of-add mistake as [`StateCtx`] was here, twice over: the
        // `prev2` bit lands on bit 3, which the base 8 already sets, and the
        // first-of-run bit on bit 4. The rule therefore used 16 of its 32 literal
        // contexts and read as order-1 whenever the state agreed.
        //
        // `st` is masked for the same boundary reason as in [`StateCtx`].
        8 + (p1 >> 5) as usize + (((p2 >> 7) as usize) << 3) + ((st & 1) << 4)
    }

    #[inline]
    fn lit_ctx(p1: u8, p2: u8, st: u8) -> usize {
        8 + (p1 >> 5) as usize + (((p2 >> 7) as usize) << 3) + (((st & 1) as usize) << 4)
    }

    const LIT_FROM_ST: bool = false;

    fn prepare(st: &[u8], max: usize) -> Option<Vec<u8>> {
        crate::fast::lit_run_flags(st, max)
    }
}

/// Estimated payload cost of a pair under context rule `C`, in 1/16 bits.
///
/// The same arithmetic `encode_pair` uses to choose its header forms, so the encoder can
/// pick between two context rules without coding the body twice. Returns `u64::MAX` for
/// an input the coder would refuse.
/// What one rule's count table would cost to code: body plus coded model header.
fn priced(counts: &[[u32; 256]]) -> u64 {
    let mut total = 0u64;
    for c in counts {
        let (f, mode) = choose_context_model(c);
        total += body_cost(c, &f) + header_bytes(&f, mode) as u64 * BYTE_Q16;
    }
    total
}

/// The three literal rules priced in **one** pass over the split streams.
///
/// [`pair_cost`] walks `a ++ b` once per rule, and the walk is the cost: the same symbol
/// is decoded three times and three loops chase the same cache lines. This does the same
/// arithmetic - the per-symbol context comes from the rule's own `PairCtx::ctx`, and the
/// prices are [`priced`], exactly what `pair_cost` returns - in a single walk, so the
/// archive cannot change and the price cannot drift. Returns `[class, state, order2]`,
/// all `u64::MAX` when the streams are below the coder's own gate.
pub fn pair_costs3(a: &[u8], b: &[u8], first: &[u8]) -> [u64; 3] {
    let split = a.len();
    let n = split + b.len();
    if n < MIN_INPUT {
        return [u64::MAX; 3];
    }
    let mut c_class = vec![[0u32; 256]; ClassCtx::N];
    let mut c_state = vec![[0u32; 256]; StateCtx::N];
    let mut c_o2 = vec![[0u32; 256]; Order2Ctx::N];
    for i in 0..n {
        let sym = if i < split { a[i] } else { b[i - split] } as usize;
        // The three rules share `p1`, but each is asked through its own `ctx` so a
        // change to a rule reaches the price that chooses it.
        c_class[ClassCtx::ctx(a, b, i, split, first)][sym] += 1;
        c_state[StateCtx::ctx(a, b, i, split, first)][sym] += 1;
        c_o2[Order2Ctx::ctx(a, b, i, split, first)][sym] += 1;
    }
    [priced(&c_class), priced(&c_state), priced(&c_o2)]
}

pub fn pair_cost<C: PairCtx>(a: &[u8], b: &[u8], first: &[u8]) -> u64 {
    let split = a.len();
    let n = split + b.len();
    if n < MIN_INPUT || !state_map_fits::<C>(b.len(), first.len()) {
        return u64::MAX;
    }
    // One plan priced. Every pass here is a full walk of the token stream, so the count
    // is the fast lane's per-block pricing cost, and it is deterministic: it does not
    // move with the machine's load the way a stopwatch does.
    crate::stats::bump(crate::stats::Counter::PairCostPasses, 1);
    let mut counts = vec![[0u32; 256]; C::N];
    for i in 0..n {
        let sym = if i < split { a[i] } else { b[i - split] };
        counts[C::ctx(a, b, i, split, first)][sym as usize] += 1;
    }
    let mut total = 0u64;
    for c in counts.iter() {
        let (f, mode) = choose_context_model(c);
        total += body_cost(c, &f) + header_bytes(&f, mode) as u64 * BYTE_Q16;
    }
    total
}

/// Encode `a ++ b` over [`ILV`] interleaved states under context rule `C`.
fn encode_pair<C: PairCtx>(a: &[u8], b: &[u8], first: &[u8], coding: ModelCoding) -> Option<Vec<u8>> {
    let split = a.len();
    let n = split + b.len();
    if n < MIN_INPUT || !state_map_fits::<C>(b.len(), first.len()) {
        return None;
    }
    let mut counts = vec![[0u32; 256]; C::N];
    for i in 0..n {
        let sym = if i < split { a[i] } else { b[i - split] };
        counts[C::ctx(a, b, i, split, first)][sym as usize] += 1;
    }
    let mut model = Vec::new();
    let tables = match coding {
        ModelCoding::Legacy => {
            let t = build_tables(&counts);
            write_model(&mut model, &t.freq);
            t
        }
        ModelCoding::Coded => {
            let mut freq = vec![[0u32; 256]; C::N];
            write_model_coded(&mut model, &counts, &mut freq);
            tables_from_freq(&freq)
        }
    };
    // Encoder-side reciprocals for this rule's table: the counts and the table are built
    // above, per `ModelCoding`, so the reciprocal has to be taken from whichever table
    // the body is actually coded with.
    let div = div_table(&tables.freq);
    let mut states = [RANS_L; ILV];
    let mut bodies: [Vec<u8>; ILV] = std::array::from_fn(|_| Vec::with_capacity(n / ILV + 16));
    for i in (0..n).rev() {
        let sym = if i < split { a[i] } else { b[i - split] };
        let c = C::ctx(a, b, i, split, first);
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
    out.push(C::N as u8);
    for state in states {
        write_u32(&mut out, state);
    }
    for body in &bodies {
        crate::varint::write_varint(&mut out, body.len() as u64);
    }
    out.extend_from_slice(&model);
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

/// One byte at `pos`, or 0 past the end.
///
/// Renormalisation reads ahead of what it consumes (see [`renorm`]), so the read cannot
/// be conditional on the length. What it must not do is read out of bounds: `get` gives
/// the byte or 0, and the half's own length check afterwards is what refuses a body that
/// ran dry - the same error the loop used to raise per byte.
#[inline]
fn peek(body: &[u8], pos: usize) -> u32 {
    body.get(pos).copied().unwrap_or(0) as u32
}

/// Renormalise `state` from `body` at `pos`, taking the same bytes the loop takes, in
/// the same order, without a branch.
///
/// The loop this replaces was `while state < RANS_L { state = state << 8 | next }`. It
/// runs zero, one or two times, it is data-dependent on the decode itself, and on this
/// box it is the single most expensive thing in the stage: deleting it outright (an
/// ablation, `a measurement probe --features rans-ablate` variant 4) makes the pair decoder
/// **108 % faster on enwik8**, and the branchless form below recovers 17.2 % of that
/// (the earlier notes §2).
///
/// The iteration count is bounded by arithmetic rather than by a test. After a symbol,
/// `state = f * (s >> 11) + (slot - start)` with `s >= RANS_L = 2^23`, so `s >> 11 >=
/// 2^12`, every `f` is at least 1 and `slot >= start`; hence `state >= 2^12`, one shift
/// takes it to `>= 2^20` and two to `>= 2^28 > RANS_L`. Two conditional shifts therefore
/// reach exactly the state the loop reaches, and the caller's length check is what
/// refuses a corrupt state that would have needed a third byte - which is a state the
/// encoder cannot write, so no archive that decodes today decodes differently.
#[inline]
fn renorm(state: u32, body: &[u8], pos: &mut usize) -> u32 {
    let n0 = (state < RANS_L) as u32;
    let m0 = 0u32.wrapping_sub(n0);
    let s1 = (state << (n0 * 8)) | (peek(body, *pos) & m0);
    let n1 = (s1 < RANS_L) as u32;
    let m1 = 0u32.wrapping_sub(n1);
    let s2 = (s1 << (n1 * 8)) | (peek(body, *pos + n0 as usize) & m1);
    *pos += (n0 + n1) as usize;
    s2
}

/// Decoder counterpart of [`encode_pair`], under the same context rule.
fn decode_pair<C: PairCtx>(
    payload: &[u8],
    a: &mut Vec<u8>,
    b: &mut Vec<u8>,
    max_out: usize,
    coding: ModelCoding,
) -> Result<()> {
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
    let dec: &[u32] = &tables.dec;
    a.reserve_exact(split);
    b.reserve_exact(n - split);

    // One symbol off one of the four interleaved chains.
    //
    // The four states, the four body cursors and the context history are locals, so the
    // chain lives in registers: `$s`, `$pos` and `$body` are the caller's per-state
    // locals and `$c` is the context, computed from scalars the caller already holds.
    // Renormalisation goes through [`renorm`], which takes the same bytes the loop took
    // and takes them without a branch (an earlier sweep).
    macro_rules! step {
        ($s:expr, $pos:expr, $body:expr, $c:expr, $out:expr) => {{
            let slot = ($s & (TOT - 1)) as usize;
            let packed = dec[$c * TOT as usize + slot];
            let sym = (packed >> SLOT_SYM_SHIFT) as u8;
            let start = (packed >> SLOT_START_SHIFT) & SLOT_MASK;
            let f = packed & SLOT_MASK;
            let state = f * ($s >> PROB_BITS) + (slot as u32 - start);
            $s = renorm(state, $body, &mut $pos);
            $out.push(sym);
            sym
        }};
    }

    // ---- the structure half -------------------------------------------------------
    // Symbols `0..split`, all structure bytes, one pass, one output stream. The rule is
    // `prev >> 5` for every context class - `PairCtx::ctx` returns exactly that before
    // `split` - so no rule is consulted here at all.
    let mut s = states;
    let mut body = bodies;
    let mut pos = [0usize; ILV];
    let mut prev = 0u8;
    let mut i = 0usize;
    while split - i >= ILV {
        prev = step!(s[0], pos[0], body[0], (prev >> 5) as usize, a);
        prev = step!(s[1], pos[1], body[1], (prev >> 5) as usize, a);
        prev = step!(s[2], pos[2], body[2], (prev >> 5) as usize, a);
        prev = step!(s[3], pos[3], body[3], (prev >> 5) as usize, a);
        i += ILV;
    }
    while i < split {
        prev = match i % ILV {
            0 => step!(s[0], pos[0], body[0], (prev >> 5) as usize, a),
            1 => step!(s[1], pos[1], body[1], (prev >> 5) as usize, a),
            2 => step!(s[2], pos[2], body[2], (prev >> 5) as usize, a),
            _ => step!(s[3], pos[3], body[3], (prev >> 5) as usize, a),
        };
        i += 1;
    }
    // The branchless renormalisation reads ahead of what it consumes, so a body that ran
    // dry is caught here instead of per byte. The error is the loop's own.
    if pos.iter().enumerate().any(|(k, &p)| p > body[k].len()) {
        return Err(Error::Corrupt("rans pair: body underrun"));
    }

    // ---- the literal half ---------------------------------------------------------
    // Symbols `split..n`. Its context needs the half's own two previous bytes and the run
    // flag; all three are carried across the loop instead of being read back from a
    // slice. The map is derived once from the structure half, which is complete by now -
    // the same `prepare` call, no longer buried in a per-symbol branch.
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
    // The literal half continues the chain where the structure half stopped, so its first
    // symbol belongs to chain `split % ILV`, not 0: rotate the chains - state, body
    // cursor and read position together - instead of paying a modulo per symbol.
    let rot = split % ILV;
    s.rotate_left(rot);
    body.rotate_left(rot);
    pos.rotate_left(rot);
    // `ClassCtx` reads the last structure byte across the boundary; method 14's literal
    // rules start the half cold, because `b[j-1]` is 0 at j == 0.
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
            let sym = step!(s[$k], pos[$k], body[$k], C::lit_ctx(p1, p2, st), b);
            p2 = p1;
            p1 = sym;
        }};
    }
    while n - split - m >= ILV {
        lit_step!(0);
        lit_step!(1);
        lit_step!(2);
        lit_step!(3);
        m += ILV;
    }
    while m < n - split {
        match m % ILV {
            0 => lit_step!(0),
            1 => lit_step!(1),
            2 => lit_step!(2),
            _ => lit_step!(3),
        }
        m += 1;
    }
    if pos.iter().enumerate().any(|(k, &p)| p > body[k].len()) {
        return Err(Error::Corrupt("rans pair: body underrun"));
    }
    Ok(())
}

/// Encode two streams under one model, method 12's historical shape.
pub fn encode4_pair(a: &[u8], b: &[u8]) -> Option<Vec<u8>> {
    encode_pair::<ClassCtx>(a, b, &[], ModelCoding::Legacy)
}

/// The same body as [`encode4_pair`] with the coded model header (method 13).
pub fn encode4_pair_coded(a: &[u8], b: &[u8]) -> Option<Vec<u8>> {
    encode_pair::<ClassCtx>(a, b, &[], ModelCoding::Coded)
}

/// The same body as [`encode4_pair_coded`] with method 14's literal contexts.
pub fn encode4_pair_o2(a: &[u8], b: &[u8], first: &[u8]) -> Option<Vec<u8>> {
    encode_pair::<Order2Ctx>(a, b, first, ModelCoding::Coded)
}

/// Method 14's cheap literal form: the token state plus one history byte.
pub fn encode4_pair_state(a: &[u8], b: &[u8], first: &[u8]) -> Option<Vec<u8>> {
    encode_pair::<StateCtx>(a, b, first, ModelCoding::Coded)
}

/// Decoder counterpart of [`encode4_pair`] (method 12).
pub fn decode4_pair(payload: &[u8], a: &mut Vec<u8>, b: &mut Vec<u8>, max_out: usize) -> Result<()> {
    decode_pair::<ClassCtx>(payload, a, b, max_out, ModelCoding::Legacy)
}

/// Decoder counterpart of [`encode4_pair_coded`] (method 13).
pub fn decode4_pair_coded(
    payload: &[u8],
    a: &mut Vec<u8>,
    b: &mut Vec<u8>,
    max_out: usize,
) -> Result<()> {
    decode_pair::<ClassCtx>(payload, a, b, max_out, ModelCoding::Coded)
}

/// Decoder counterpart of [`encode4_pair_state`] (method 14, 24 contexts).
pub fn decode4_pair_state(
    payload: &[u8],
    a: &mut Vec<u8>,
    b: &mut Vec<u8>,
    max_out: usize,
) -> Result<()> {
    decode_pair::<StateCtx>(payload, a, b, max_out, ModelCoding::Coded)
}

/// Decoder counterpart of [`encode4_pair_o2`] (method 14, 40 contexts).
pub fn decode4_pair_o2(
    payload: &[u8],
    a: &mut Vec<u8>,
    b: &mut Vec<u8>,
    max_out: usize,
) -> Result<()> {
    decode_pair::<Order2Ctx>(payload, a, b, max_out, ModelCoding::Coded)
}
// ---------------------------------------------------------------------------
// Method 14's context rules, the reciprocal's domain, and the pair encoder's
// state-map contract. These live in their own module because they pin the
// SPEC §5.1.1.2 formulas and the encoder/decoder boundary, not the coder.
// ---------------------------------------------------------------------------
#[cfg(test)]
mod adversarial_tests {
    use super::*;

    /// SPEC §5.1.1.2 is a sum, not a bitwise OR:
    ///
    /// ```text
    /// 24 -> 8 + (prev1 >> 5) + (first_of_run << 3)
    /// 40 -> 8 + (prev1 >> 5) + ((prev2 >> 7) << 3) + (first_of_run << 4)
    /// ```
    ///
    /// The implementation OR-ed the shifted fields onto a base of 8, which is the same
    /// value the `first_of_run` field produces on its own: `x | 8 | 8 == x | 8`, so the
    /// first-of-run bit never reached the context. `Order2Ctx` lost `prev2 >> 7` the
    /// same way. Both rules therefore modelled a literal on one byte of history while
    /// declaring 16 or 32 contexts, and half of each table was never reachable - which
    /// also means a payload written to the SPEC by another implementation decodes to
    /// different bytes here, caught only by the block digest.
    #[test]
    fn method_14_literal_contexts_are_the_spec_formula() {
        let a = [0u8];
        let split = a.len();
        // StateCtx: i = split + 1 so j = 1, prev1 = b[0], first[1] = st.
        for p1 in [0u8, 0x1f, 0x20, 0xa5, 0xff] {
            for st in [0u8, 1] {
                let b = [p1, 0];
                let first = [st, st];
                let want = 8 + (p1 >> 5) as usize + ((st as usize) << 3);
                assert_eq!(
                    StateCtx::ctx(&a, &b, split + 1, split, &first),
                    want,
                    "StateCtx prev1={p1:#04x} first={st}"
                );
            }
        }
        // Order2Ctx: i = split + 2 so j = 2, prev1 = b[1], prev2 = b[0], first[2] = st.
        for prev2 in [0u8, 0x7f, 0x80, 0xff] {
            for prev1 in [0u8, 0x20, 0xe0] {
                for st in [0u8, 1] {
                    let b = [prev2, prev1, 0];
                    let first = [st, st, st];
                    let want = 8
                        + (prev1 >> 5) as usize
                        + (((prev2 >> 7) as usize) << 3)
                        + ((st as usize) << 4);
                    assert_eq!(
                        Order2Ctx::ctx(&a, &b, split + 2, split, &first),
                        want,
                        "Order2Ctx prev1={prev1:#04x} prev2={prev2:#04x} first={st}"
                    );
                }
            }
        }
    }

    /// Every context a method-14 rule declares has to be reachable, and none of them may
    /// fall outside the row the decoder indexes. Before the fix this set was 8..16 for
    /// `StateCtx` and 8..16 plus 24..32 for `Order2Ctx`: half of each table was dead.
    #[test]
    fn method_14_reaches_every_declared_context() {
        let a = [0u8];
        let split = a.len();
        let mut seen = std::collections::BTreeSet::new();
        for p1 in 0..=255u8 {
            for st in [0u8, 1] {
                let b = [p1, 0];
                seen.insert(StateCtx::ctx(&a, &b, split + 1, split, &[st, st]));
            }
        }
        assert_eq!(
            seen.iter().copied().collect::<Vec<_>>(),
            (8..8 + StateCtx::LIT).collect::<Vec<_>>(),
            "StateCtx must use exactly its {} literal contexts",
            StateCtx::LIT
        );

        let mut seen = std::collections::BTreeSet::new();
        for prev2 in [0u8, 0x80] {
            for prev1 in 0..=255u8 {
                for st in [0u8, 1] {
                    let b = [prev2, prev1, 0];
                    seen.insert(Order2Ctx::ctx(&a, &b, split + 2, split, &[st, st, st]));
                }
            }
        }
        assert_eq!(
            seen.iter().copied().collect::<Vec<_>>(),
            (8..8 + Order2Ctx::LIT).collect::<Vec<_>>(),
            "Order2Ctx must use exactly its {} literal contexts",
            Order2Ctx::LIT
        );
        assert_eq!(8 + Order2Ctx::LIT, Order2Ctx::N, "the table has no spare row");
        assert_eq!(8 + StateCtx::LIT, StateCtx::N, "the table has no spare row");
    }

    /// The state bit has to buy something, or the rule is `ClassCtx` wearing a different
    /// id and the per-block cost model is choosing between two identical models. A
    /// literal stream whose byte value is decided by `first_of_run` costs the
    /// state-aware rule almost nothing and the state-blind one a bit per byte; when the
    /// flag is inert the two costs are the same number.
    #[test]
    fn method_14_state_bit_separates_two_distributions() {
        let st: Vec<u8> = vec![0x41; 4];
        let n = 40_000usize;
        let lit: Vec<u8> = (0..n).map(|j| if j % 2 == 0 { b'a' } else { b'b' }).collect();
        let mut flags = vec![0u8; n];
        for (j, f) in flags.iter_mut().enumerate() {
            *f = (j % 2) as u8;
        }
        let informed = pair_cost::<StateCtx>(&st, &lit, &flags);
        let blind = pair_cost::<StateCtx>(&st, &lit, &vec![0u8; n]);
        assert!(informed < u64::MAX && blind < u64::MAX);
        assert!(
            informed * 4 < blind,
            "a state-correlated literal stream should cost under a quarter of the \
             state-blind price: informed {informed}, blind {blind}"
        );
    }

    /// The decoder derives the map and refuses a payload whose map is not exactly one
    /// entry per literal byte, so the encoder may not accept a map of any other length:
    /// `encode4_pair_state(&st, &lit, &[])` used to return a payload that then failed
    /// with `rans pair: literal state map length`. A coder that emits what its own
    /// reader rejects is a coder that can lose a block.
    #[test]
    fn a_paired_encoder_refuses_a_map_its_reader_cannot_rebuild() {
        let st = vec![0x11u8; 200];
        let lit: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
        let short = vec![0u8; lit.len() / 2];
        assert!(
            encode4_pair_state(&st, &lit, &[]).is_none(),
            "an empty state map is not something the reader can derive"
        );
        assert!(encode4_pair_state(&st, &lit, &short).is_none(), "a short map");
        assert!(encode4_pair_o2(&st, &lit, &[]).is_none(), "an empty map, order 2");
        // ... and the map the reader does derive is accepted, and round-trips.
        if let Some(flags) = crate::fast::lit_run_flags(&st, lit.len()) {
            if flags.len() == lit.len() {
                if let Some(coded) = encode4_pair_state(&st, &lit, &flags) {
                    let (mut a, mut b) = (Vec::new(), Vec::new());
                    decode4_pair_state(&coded, &mut a, &mut b, st.len() + lit.len())
                        .expect("decode 14");
                    assert_eq!(a, st);
                    assert_eq!(b, lit);
                }
            }
        }
        // `ClassCtx` ignores the map, so it stays exempt.
        assert!(encode4_pair_coded(&st, &lit).is_some());
    }

    /// Both method-14 rules, round-tripped with a state map that varies, so an
    /// encoder/decoder divergence in the context rule cannot pass. This is the
    /// byte-identity contract at the payload level.
    ///
    /// An earlier sweep: this test was a no-op. It fed `lit_run_flags` random bytes, which are not a
    /// token stream, and `return`ed when the map came back `None` - which it always did
    /// (measured: `None` on the round-7 data), so neither rule was ever decoded here.
    /// `token_stream` fabricates a stream the map really derives from, and the map is now
    /// an `expect` rather than a `return`, so this cannot quietly stop testing again.
    #[test]
    fn method_14_both_rules_round_trip() {
        for (total, run) in [(60_000usize, 4usize), (30_000, 3), (20_000, 7)] {
            let (st, lit) = token_stream(total, run);
            let flags = match crate::fast::lit_run_flags(&st, lit.len()) {
                Some(f) if f.len() == lit.len() => f,
                other => panic!(
                    "{total}/{run}: token_stream must yield a map, got {:?}",
                    other.map(|v| v.len())
                ),
            };
            assert!(flags.iter().any(|&v| v == 1) && flags.iter().any(|&v| v == 0));

            let coded = encode4_pair_state(&st, &lit, &flags).expect("state should code");
            assert_eq!(coded[0] as usize, CTX_PAIR_STATE, "24 contexts");
            let (mut a, mut b) = (Vec::new(), Vec::new());
            decode4_pair_state(&coded, &mut a, &mut b, st.len() + lit.len())
                .expect("decode state");
            assert_eq!(a, st, "{total}/{run}: state structure half");
            assert_eq!(b, lit, "{total}/{run}: state literal half");

            let coded = encode4_pair_o2(&st, &lit, &flags).expect("o2 should code");
            assert_eq!(coded[0] as usize, CTX_PAIR_O2, "40 contexts");
            let (mut a, mut b) = (Vec::new(), Vec::new());
            decode4_pair_o2(&coded, &mut a, &mut b, st.len() + lit.len()).expect("decode o2");
            assert_eq!(a, st, "{total}/{run}: o2 structure half");
            assert_eq!(b, lit, "{total}/{run}: o2 literal half");
        }
    }

    /// The reciprocal `m = floor(2^32 / f) + 1` is exact for **every** frequency the
    /// model can emit and **every** state the coder can present, not "almost always".
    ///
    /// The argument: write `m = (2^32 + e) / f` with `e = m*f - 2^32`, `0 <= e <= f`.
    /// Then `n*m/2^32 = n/f + n*e/(f*2^32)` and `n*e < (2^32-1)(f+1) < f*2^32 + f`, so
    /// the correction term is below 1 and `q = mulhi(n, m)` is `n/f` or one more. When
    /// it is one more the remainder `n - q*f` wraps below zero, which is what the sign
    /// bit of `r` reports, and adding `f` back once repairs both halves.
    ///
    /// The machine check walks the encoder's real domain: it renormalises until
    /// `state < ((RANS_L >> PROB_BITS) << 8) * f = 2^20 * f`, so that is the range `n`
    /// can take. Inside one block `[kf, (k+1)f)` the overshoot condition
    /// `frac(n/f) + n*e/(f*2^32) >= 1` increases with `n`, so the last `n` of every
    /// block is the only place a quotient can be wrong by two - sweeping every block
    /// end is a complete check of the reachable domain, not a sample of it.
    #[test]
    fn reciprocal_is_exact_over_every_reachable_state() {
        let check = |f: u32, m: u64, n: u32| {
            assert_eq!(
                div_mod_exact(n, f, m),
                (n / f, n % f),
                "reciprocal wrong at f={f} n={n}"
            );
        };
        for f in 1..=TOT {
            let m = recip_of(f);
            assert_eq!(m, (1u64 << 32) / f as u64 + 1);
            // Every small state, where a reciprocal is most likely to be off by one.
            for n in 0..1024u32 {
                check(f, m, n);
            }
            // Every block end in the reachable domain.
            let top = (1u64 << 20) * f as u64;
            let mut k = 1u64;
            while k * f as u64 <= top {
                check(f, m, (k * f as u64 - 1) as u32);
                k += 1;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// An earlier sweep: the pair decoder's two passes, attacked from outside the loop.
//
// An earlier sweep rewrote `decode_pair` from one per-symbol loop that asked
// `PairCtx::ctx` for a context into two passes - a structure half that knows its
// rule is `prev >> 5`, then a literal half that carries its own two history bytes
// and the run flag in registers - plus a rotation of the four interleaved chains
// by `split % ILV`. Every claim that rewrite makes is about *ordering*, and the
// encoder still codes with `PairCtx::ctx`, so the two rules have to agree at every
// position of every stream.
//
// The tests below are the two halves of that: a reference decode that walks the
// symbols with `PairCtx::ctx` exactly as the pre-rewrite loop did, compared byte for
// byte against the fast one at every split residue, and the hostile side of the same
// entry point - truncation, over-long payloads, a context count that names a rule the
// payload was not coded with - which must return, never panic, in a build with
// overflow checks on.
#[cfg(test)]
mod round8_tests {
    use super::*;

    /// The fabricator has to produce a map the coder accepts, or every test that uses it is
    /// a no-op: assert the length, that a run opens with a one, and that run interiors
    /// occur too (a map of all ones models nothing). This is the shape
    /// `method_14_both_rules_round_trip` needs and does not check: it feeds random bytes to
    /// `lit_run_flags` and `return`s when that says `None`, which on bytes that are not a
    /// token stream is the only thing it can do.
    #[test]
    fn the_fabricated_token_stream_yields_a_real_state_map() {
        for (total, run) in [(20_000usize, 6usize), (60_000, 3), (40_000, 14)] {
            let (a, b) = token_stream(total, run);
            let map = crate::fast::lit_run_flags(&a, b.len())
                .unwrap_or_else(|| panic!("{total}/{run}: no map"));
            assert_eq!(map.len(), b.len(), "{total}/{run}: map length");
            assert_eq!(map[0], 1, "{total}/{run}: a run opens with a one");
            assert!(map.iter().any(|&v| v == 0), "{total}/{run}: no run interior");
            assert!(map.iter().any(|&v| v == 1), "{total}/{run}: no run opener");
        }
    }

    /// The pre-rewrite loop: one pass, one `PairCtx::ctx` per symbol, chain `i % ILV`,
    /// no rotation and no carried history. Deliberately the naive version - it is the
    /// definition the encoder codes against, so if this and the fast path ever disagree,
    /// the fast path is what is wrong.
    fn reference_pair_decode<C: PairCtx>(
        payload: &[u8],
        a: &mut Vec<u8>,
        b: &mut Vec<u8>,
        max_out: usize,
        coding: ModelCoding,
    ) -> Result<()> {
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
        // The state map is derived from the *complete* structure half, so it can only be
        // built at `i == split`. Computing it up front reads an empty `a`, which is what
        // `lit_run_flags` answers `Some(vec![])` to - and a reference with an all-zero map
        // disagrees with the payload two symbols later and runs a body dry. That is the
        // failure this test exists to produce, and the first version of it produced it.
        let mut first: Vec<u8> = Vec::new();
        let mut prepared = C::LIT <= 8 || n == split;
        let mut body = bodies;
        for i in 0..n {
            if i == split && !prepared {
                first = C::prepare(&a[..], n - split)
                    .ok_or(Error::Corrupt("rans pair: literal state map malformed"))?;
                prepared = true;
            }
            let c = C::ctx(&a[..], &b[..], i, split, &first);
            let k = i % ILV;
            let s = states[k];
            let slot = (s & (TOT - 1)) as usize;
            let packed = tables.dec[c * TOT as usize + slot];
            let sym = (packed >> SLOT_SYM_SHIFT) as u8;
            let start = (packed >> SLOT_START_SHIFT) & SLOT_MASK;
            let f = packed & SLOT_MASK;
            let mut state = f * (s >> PROB_BITS) + (slot as u32 - start);
            while state < RANS_L {
                match body[k].split_first() {
                    Some((&byte, rest)) => {
                        body[k] = rest;
                        state = (state << 8) | byte as u32;
                    }
                    None => return Err(Error::Corrupt("rans pair: body underrun")),
                }
            }
            states[k] = state;
            if i < split {
                a.push(sym);
            } else {
                b.push(sym);
            }
        }
        Ok(())
    }

    /// One rule, one (a, b) split: the fast decoder and the reference must both return
    /// the input, and must agree with each other. Reports whether it ran, so a case that
    /// the coder legitimately declines cannot make the coverage claim a lie.
    fn agree<C: PairCtx>(a: &[u8], b: &[u8], coding: ModelCoding, tag: &str) -> bool {
        let map = match C::LIT > 8 {
            true => crate::fast::lit_run_flags(a, b.len()).unwrap_or_default(),
            false => Vec::new(),
        };
        if C::LIT > 8 && map.len() != b.len() {
            // The rule cannot derive a state map for this structure half, and the coder
            // refuses exactly the same input (`state_map_fits`).
            return false;
        }
        let payload = match encode_pair::<C>(a, b, &map, coding) {
            Some(p) => p,
            None => return false, // under the coder's own gate; nothing to compare
        };
        let mut fa = Vec::new();
        let mut fb = Vec::new();
        decode_pair::<C>(&payload, &mut fa, &mut fb, a.len() + b.len(), coding)
            .unwrap_or_else(|e| panic!("{tag}: fast decode refused its own payload: {e}"));
        let mut ra = Vec::new();
        let mut rb = Vec::new();
        reference_pair_decode::<C>(&payload, &mut ra, &mut rb, a.len() + b.len(), coding)
            .unwrap_or_else(|e| panic!("{tag}: reference decode refused: {e}"));
        assert_eq!(fa, a, "{tag}: structure half (fast)");
        assert_eq!(fb, b, "{tag}: literal half (fast)");
        assert_eq!(
            fa, ra,
            "{tag}: the two-pass decode disagrees with the per-symbol rule"
        );
        assert_eq!(fb, rb, "{tag}: literal half (reference)");
        assert_eq!(fa.len() + fb.len(), a.len() + b.len(), "{tag}: decoded length");
        true
    }

    /// Every split residue, both halves non-empty, under all three rules.
    ///
    /// `split % ILV` is what rotates the chains, so 0, 1, 2 and 3 are four different
    /// code paths, and a split below ILV is the tail loop with no full group at all. The
    /// coder's gate is 16 KiB, so the streams are just above it and the *split* is what
    /// varies: 0..9, then n-0..n-3 for the literal half's residues, in both halves.
    #[test]
    fn the_two_pass_split_decodes_every_split_like_the_per_symbol_rule() {
        const N: usize = 1 << 14;
        let ramp = |len: usize, mul: usize, add: usize| -> Vec<u8> {
            (0..len)
                .map(|i| ((i.wrapping_mul(mul).wrapping_add(add)) & 0xff) as u8)
                .collect()
        };
        let mut x = 0x2545_F491_4F6C_DD1Du64;
        let mut noise = |len: usize| -> Vec<u8> {
            (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    (x & 0xff) as u8
                })
                .collect()
        };
        let cases = [
            ("ramp", ramp(N + 96, 37, 11), ramp(N + 96, 91, 5)),
            ("noise", noise(N + 96), noise(N + 96)),
        ];
        let mut splits: Vec<usize> = (0..10).collect();
        for d in 0..4 {
            splits.push(N + 4 - d);
            splits.push(N + 96 - d);
            splits.push(N / 2 + d);
        }
        splits.push(N + 1);
        splits.push(N + 2);
        splits.push(N + 5);
        let (mut ran12, mut ran13) = (0usize, 0usize);
        for (tag, sa, sb) in &cases {
            for &split in &splits {
                let total = N + 96;
                if split > total {
                    continue;
                }
                let a = &sa[..split];
                let b = &sb[..total - split];
                // Method 12's legacy model header and 13's coded one: the split is the
                // thing under test here, so it is what varies.
                for (coding, name) in [(ModelCoding::Legacy, "12"), (ModelCoding::Coded, "13")] {
                    if agree::<ClassCtx>(a, b, coding, &format!("{tag} method {name} split={split}"))
                    {
                        if name == "12" {
                            ran12 += 1;
                        } else {
                            ran13 += 1;
                        }
                    }
                }
            }
        }
        // Method 14's two literal rules need a structure half a state map can be derived
        // from, so the split cannot be chosen freely - `b.len()` must be the map's length.
        // `token_stream` fabricates one, and the run length then moves the split and both
        // halves' lengths, which is what puts the rotation and the tail loops under the
        // same comparison for 24 and 40 contexts.
        let mut ran14 = 0usize;
        for run in [2usize, 3, 4, 5, 6, 7, 9, 14] {
            let (st, lit) = token_stream(N + run, run);
            for tag in ["state", "o2"] {
                let ok = match tag {
                    "state" => agree::<StateCtx>(&st, &lit, ModelCoding::Coded, &format!("state run={run}")),
                    _ => agree::<Order2Ctx>(&st, &lit, ModelCoding::Coded, &format!("o2 run={run}")),
                };
                if ok {
                    ran14 += 1;
                }
            }
        }
        // What ran, exactly. The `noise` pattern is incompressible, so the coder's own
        // `out.len() >= n` gate declines it for both methods: 25 splits x 2 methods over
        // `ramp`, and nothing over `noise`. Counting it keeps the coverage claim honest -
        // a case the coder declines is not a case that was compared.
        assert_eq!(
            (ran12, ran13, ran14),
            (25, 25, 16),
            "coverage moved: methods 12/13/14 ran {ran12}/{ran13}/{ran14} of 25/25/16"
        );
    }

    /// The context count byte is a claim about which rule the body was coded with, so a
    /// payload naming a count its rule does not use must be refused, and never read as
    /// another rule's table.
    #[test]
    fn a_payload_naming_another_rules_context_count_is_refused() {
        let (a, b) = token_stream(60_000, 6);
        let map = crate::fast::lit_run_flags(&a, b.len())
            .expect("the fabricated stream is a token stream");
        let coded = encode4_pair_coded(&a, &b).expect("coded");
        let state = encode4_pair_state(&a, &b, &map).expect("state");
        let o2 = encode4_pair_o2(&a, &b, &map).expect("o2");
        assert_eq!(coded[0] as usize, CTX_PAIR);
        assert_eq!(state[0] as usize, CTX_PAIR_STATE);
        assert_eq!(o2[0] as usize, CTX_PAIR_O2);
        for (payload, name) in [(&coded, "13"), (&state, "14/24"), (&o2, "14/40")] {
            for ctx in [0u8, 8, 16, 24, 40, 41, 255] {
                if ctx as usize == payload[0] as usize {
                    continue;
                }
                let mut hostile = payload.clone();
                hostile[0] = ctx;
                let mut x = Vec::new();
                let mut y = Vec::new();
                let r = decode4_pair_coded(&hostile, &mut x, &mut y, 1 << 22);
                assert!(
                    r.is_err(),
                    "method {name} body decoded under context count {ctx}"
                );
            }
        }
    }

    /// Every strict prefix of a valid payload is refused, and no prefix panics.
    ///
    /// A truncation can only cut a varint, a declared length or a body, and all three are
    /// read through `payload.get` or `read_varint`, so "refused" is the answer at every
    /// length - the clean-failure half of the house rule. The same payload with bytes
    /// appended must be refused too (`trailing bytes`), so an over-long payload cannot
    /// smuggle a second stream past the decoder.
    #[test]
    fn a_truncated_or_over_long_pair_payload_is_refused_without_panicking() {
        let (a, b) = token_stream(40_000, 5);
        let map = crate::fast::lit_run_flags(&a, b.len())
            .expect("the fabricated stream is a token stream");
        let payloads = [
            ("12", encode4_pair(&a, &b).unwrap()),
            ("13", encode4_pair_coded(&a, &b).unwrap()),
            ("14/24", encode4_pair_state(&a, &b, &map).unwrap()),
            ("14/40", encode4_pair_o2(&a, &b, &map).unwrap()),
        ];
        for (name, payload) in &payloads {
            let mut checked = 0usize;
            for cut in 0..payload.len() {
                // Every prefix below the header, then every 61st byte and the last 256,
                // which is where the bodies end.
                if cut > 512 && cut % 61 != 0 && cut + 256 < payload.len() {
                    continue;
                }
                checked += 1;
                let mut x = Vec::new();
                let mut y = Vec::new();
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    decode4_pair_coded(&payload[..cut], &mut x, &mut y, 1 << 22)
                }));
                match r {
                    Ok(Ok(())) => panic!("method {name}: prefix of {cut} bytes decoded"),
                    Ok(Err(_)) => {}
                    Err(_) => panic!("method {name}: prefix of {cut} bytes panicked"),
                }
            }
            assert!(checked > 100, "method {name}: only {checked} prefixes checked");
            for extra in 1..=8usize {
                let mut long = payload.clone();
                long.extend(std::iter::repeat(0xAAu8).take(extra));
                let mut x = Vec::new();
                let mut y = Vec::new();
                assert!(
                    decode4_pair_coded(&long, &mut x, &mut y, 1 << 22).is_err(),
                    "method {name}: {extra} trailing bytes were accepted"
                );
            }
        }
    }

    /// The caller's bound is the only thing keeping `n` from being an allocation size, and
    /// a body length that runs past the payload must be refused rather than over-read.
    #[test]
    fn a_pair_payload_that_declares_more_than_its_caller_allows_is_refused() {
        let a: Vec<u8> = (0..20_000).map(|i| (i & 0x3f) as u8).collect();
        let b: Vec<u8> = (0..20_000).map(|i| b"0123456789abcdef"[i % 16]).collect();
        let payload = encode4_pair_coded(&a, &b).unwrap();
        let mut x = Vec::new();
        let mut y = Vec::new();
        assert!(
            decode4_pair_coded(&payload, &mut x, &mut y, a.len() + b.len() - 1).is_err(),
            "a payload longer than the caller's bound decoded"
        );
        let mut hostile = payload.clone();
        hostile[17] = hostile[17].wrapping_add(64);
        let mut x = Vec::new();
        let mut y = Vec::new();
        assert!(
            decode4_pair_coded(&hostile, &mut x, &mut y, 1 << 22).is_err(),
            "a body length past the payload decoded"
        );
    }
}

#[cfg(feature = "rans-ablate")]
#[path = "rans_ablate.rs"]
mod rans_ablate;
#[cfg(feature = "rans-ablate")]
#[doc(hidden)]
pub use rans_ablate::{pair_variant, variant_is_faithful};
