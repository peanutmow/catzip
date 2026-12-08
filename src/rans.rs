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

struct Tables {
    /// `TOT`-sized decode table per context: (symbol, cumulative, frequency).
    /// The frequency rides in the slot so the inner loop needs one table read, not
    /// two: at a table lookup per byte, the second indexed load is a measurable
    /// slice of decode time.
    dec: Vec<(u8, u32, u32)>,
    freq: Vec<[u32; 256]>,
    cum: Vec<[u32; 256]>,
}

fn build_tables(counts: &[[u32; 256]; CTX]) -> Tables {
    let mut freq = Vec::with_capacity(CTX);
    for count in counts.iter() {
        freq.push(normalise(count));
    }
    tables_from_freq(&freq)
}

/// Tables for frequencies that already sum to `TOT`. The decoder must use the
/// table exactly as it was carried, so normalising a second time is a bug: it
/// would redistribute the frequencies and decode something else.
fn tables_from_freq(freq: &[[u32; 256]]) -> Tables {
    let mut cum = Vec::with_capacity(CTX);
    let mut dec = vec![(0u8, 0u32, 0u32); CTX * TOT as usize];
    for (c, f) in freq.iter().take(CTX).enumerate() {
        let f = *f;
        let mut start = 0u32;
        let mut slots = [0u32; 256];
        for (s, &fi) in f.iter().enumerate() {
            slots[s] = start;
            for slot in start..start + fi {
                dec[c * TOT as usize + slot as usize] = (s as u8, start, fi);
            }
            start += fi;
        }
        cum.push(slots);
    }
    Tables { dec, freq: freq.iter().take(CTX).cloned().collect(), cum }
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
    for table in freq.iter().take(CTX) {
        let used: Vec<(usize, u32)> = table.iter().enumerate().filter(|(_, &f)| f > 0)
            .map(|(s, &f)| (s, f)).collect();
        crate::varint::write_varint(out, used.len() as u64);
        for (s, f) in used {
            out.push(s as u8);
            crate::varint::write_varint(out, f as u64);
        }
    }
}

fn read_model(data: &[u8], at: &mut usize) -> Result<[[u32; 256]; CTX]> {
    let mut counts = [[0u32; 256]; CTX];
    for c in 0..CTX {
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
            counts[c][s] = crate::varint::read_varint(data, at)? as u32;
            if counts[c][s] == 0 {
                return Err(Error::Corrupt("rans: zero frequency"));
            }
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
        state = ((state / f) << PROB_BITS) + (state % f) + start;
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

pub fn decode(payload: &[u8], out: &mut Vec<u8>) -> Result<usize> {
    let mut state = read_u32(payload, 0)?;
    let mut at = 4;
    let carried = read_model(payload, &mut at)?;
    let tables = tables_from_freq(&carried);
    let symbols = crate::varint::read_varint(payload, &mut at)? as usize;
    if symbols > (1 << 28) {
        return Err(Error::Corrupt("rans: declared length out of range"));
    }
    let body = &payload[at..];
    let start_len = out.len();
    out.reserve_exact(symbols);
    let mut prev = 0u8;
    let mut pulled = 0usize;
    for _ in 0..symbols {
        let c = ctx_of(prev);
        let slot = (state & (TOT - 1)) as usize;
        let (sym, start, f) = tables.dec[c * TOT as usize + slot];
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

    fn roundtrip(data: &[u8]) {
        match encode(data) {
            Some(coded) => {
                let mut back = Vec::new();
                decode(&coded, &mut back).expect("decode");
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
