//! `the fast token codec` — LZ4-class block codec (id 1).
//!
//! Token stream in the LZ4 block format (Y. Collet, "LZ4 Frame Format
//! Description", 2013; the sequence encoding is documented in the LZ4 source as
//! `LZ4_compress_generic`): a token byte splits into literal-count and
//! match-length nibbles, each followed by 0xFF-extension bytes, then the
//! literals, then a 16-bit little-endian offset. The last sequence carries only
//! literals and ends the block.
//!
//! Differences from LZ4's default compressor, both measured in `the measurement log`:
//!  * a small hash *chain* (depth 8) instead of a single-probe hash table, which
//!    buys a few percent ratio for a modest speed loss;
//!  * no "offset 1 repeated byte" shortcut, because the chain already finds it.
//!
//! Decode is a straight copy loop: no entropy stage, no per-block allocation
//! beyond the caller's output buffer, which is what keeps extraction well above
//! the 200 MB/s floor in the contract §7.

use crate::error::{Error, Result};

pub const METHOD_STORED: u8 = 0;
pub const METHOD_TOKENS: u8 = 1;
/// Token stream with an explicit pre-filter: `[2][filter_id][tokens]`.
pub const METHOD_TOKENS_FILTERED: u8 = 2;
/// Token stream that declares its decoder memory requirement:
/// `[3][uvar decoder_mem][tokens]`, or `[4][filter_id][uvar decoder_mem][tokens]`
/// when filtered. Methods 1/2 (no declaration) still decode; the encoder emits 3/4
/// so every block carries the figure. Cost: two bytes per block.
pub const METHOD_TOKENS_MEM: u8 = 3;
pub const METHOD_TOKENS_MEM_FILTERED: u8 = 4;
/// Token stream over a *word-tokenised* block (Milestone B):
/// `[5][uvar mem][uvar tokenised_len][tokens]`.
///
/// The word transform is expanding, so the token stream's length is not the
/// block's length: `tokenised_len` says how many bytes the tokens decode to, and
/// that region is then expanded by `filters::words_decode`, which must land on
/// exactly `expected_len` or the block is rejected. Measured on 1 MiB blocks:
/// −2.4% (enwik8 text), −4.9% (XML), −3.7% (prose), −3.2% (source), −2.6%
/// (database dump), +0.08% on 16-bit imaging — which is why the encoder only
/// tokenises text and structured data (see `api::the fast token codec`).
pub const METHOD_TOKENS_WORDS: u8 = 5;

/// Declared decoder memory for one block: the window the decoder may need to look
/// back into (bounded by the match offset limit and by the block itself), plus
/// the token state. The output buffer is the caller's and is already known from
/// `expected_len`.
pub fn decoder_mem_bytes(block_len: usize) -> u64 {
    (block_len.min(MAX_OFFSET + 1) as u64) + 64 * 1024 + 4096
}

pub const MIN_MATCH: usize = 4;
pub const MAX_OFFSET: usize = 0xFFFF;
const HASH_BITS: u32 = 16;

/// Encoder effort knob: chain depth. `Fast` uses the LZ4-like default.
#[derive(Debug, Clone, Copy)]
pub struct FastParams {
    pub depth: u32,
    pub max_offset: usize,
}

impl FastParams {
    pub fn fast() -> Self {
        Self {
            // Depth 32 measured +3.8 % on the source tree, +5.4 % on small files,
            // +3.4 % on Silesia and +3.3 % on enwik8 against depth 8. Depth 64
            // adds another 0.7-1.5 % but costs 5-15 % pack speed, so the fast lane
            // stops here; 256 buys 1-2 % more for another 10-15 %.
            depth: 32,
            max_offset: MAX_OFFSET,
        }
    }
    pub fn balanced() -> Self {
        Self {
            depth: 32,
            max_offset: MAX_OFFSET,
        }
    }
}

#[inline]
fn hash4(data: &[u8], pos: usize) -> usize {
    let v = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
    (v.wrapping_mul(0x9E37_79B1) >> (32 - HASH_BITS)) as usize
}

pub fn encode_block(data: &[u8], p: &FastParams) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() / 2 + 32);
    if data.len() < 13 {
        out.push(METHOD_STORED);
        out.extend_from_slice(data);
        return out;
    }
    out.push(METHOD_TOKENS_MEM);
    crate::varint::write_varint(&mut out, decoder_mem_bytes(data.len()));
    encode_tokens(data, p, &mut out);
    if out.len() >= data.len() + 2 {
        let mut stored = Vec::with_capacity(data.len() + 1);
        stored.push(METHOD_STORED);
        stored.extend_from_slice(data);
        return stored;
    }
    out
}

/// Encode a block that was first tokenised by `filters::words_encode`.
pub fn encode_block_words(data: &[u8], p: &FastParams) -> Vec<u8> {
    if data.len() < 64 {
        return encode_block(data, p);
    }
    let tokenised = crate::filters::words_encode(data);
    if tokenised.len() >= data.len() {
        return encode_block(data, p);
    }
    let mut out = Vec::with_capacity(tokenised.len() / 2 + 32);
    out.push(METHOD_TOKENS_WORDS);
    crate::varint::write_varint(&mut out, decoder_mem_bytes(data.len()));
    crate::varint::write_varint(&mut out, tokenised.len() as u64);
    let body_start = out.len();
    encode_tokens(&tokenised, p, &mut out);
    if out.len() - body_start + 6 >= data.len() {
        let mut stored = Vec::with_capacity(data.len() + 1);
        stored.push(METHOD_STORED);
        stored.extend_from_slice(data);
        return stored;
    }
    out
}

/// The LZ4-class token stream itself, appended to `out`.
fn encode_tokens(data: &[u8], p: &FastParams, out: &mut Vec<u8>) {
    let mut head = vec![usize::MAX; 1 << HASH_BITS];
    let mut prev = vec![usize::MAX; data.len()];
    let mut anchor = 0usize;
    let mut pos = 0usize;
    let limit = data.len();

    while pos + MIN_MATCH <= limit {
        let h = hash4(data, pos);
        // Chain walk: nearest candidate first.
        let mut cand = head[h];
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        let mut steps = p.depth;
        while cand != usize::MAX && steps > 0 {
            let d = pos - cand;
            if d > p.max_offset {
                break;
            }
            if data[cand + best_len.min(limit - pos - 1)]
                == data[pos + best_len.min(limit - pos - 1)]
            {
                let max = (limit - pos).min(0xFFFF);
                let mut l = 0;
                while l < max && data[cand + l] == data[pos + l] {
                    l += 1;
                }
                if l > best_len {
                    best_len = l;
                    best_dist = d;
                    if l >= 0x1000 {
                        break;
                    }
                }
            }
            cand = prev[cand];
            steps -= 1;
        }

        // Insert this position for future searches.
        prev[pos] = head[h];
        head[h] = pos;

        if best_len < MIN_MATCH {
            pos += 1;
            continue;
        }

        // Emit: literals [anchor, pos), then the match.
        let lit_len = pos - anchor;
        let match_code = best_len - MIN_MATCH;
        let lit_nibble = lit_len.min(15) as u8;
        let match_nibble = match_code.min(15) as u8;
        out.push((lit_nibble << 4) | match_nibble);
        if lit_len >= 15 {
            let mut rem = lit_len - 15;
            while rem >= 255 {
                out.push(255);
                rem -= 255;
            }
            out.push(rem as u8);
        }
        out.extend_from_slice(&data[anchor..pos]);
        out.extend_from_slice(&(best_dist as u16).to_le_bytes());
        if match_code >= 15 {
            let mut rem = match_code - 15;
            while rem >= 255 {
                out.push(255);
                rem -= 255;
            }
            out.push(rem as u8);
        }

        // Insert the covered positions so later searches can use them.
        let end = pos + best_len;
        let mut i = pos + 1;
        while i < end && i + MIN_MATCH <= limit {
            let hh = hash4(data, i);
            prev[i] = head[hh];
            head[hh] = i;
            i += 1;
        }
        pos = end;
        anchor = pos;
    }

    // Trailing literals.
    let lit_len = limit - anchor;
    out.push((lit_len.min(15) as u8) << 4);
    if lit_len >= 15 {
        let mut rem = lit_len - 15;
        while rem >= 255 {
            out.push(255);
            rem -= 255;
        }
        out.push(rem as u8);
    }
    out.extend_from_slice(&data[anchor..limit]);
}

/// Encode with a pre-filter applied (BCJ on code, delta on 16-bit media).
pub fn encode_filtered_block(data: &[u8], p: &FastParams, filter: u8) -> Vec<u8> {
    if filter == crate::filters::FILTER_NONE {
        return encode_block(data, p);
    }
    let filtered = crate::filters::encode(filter, data);
    let mut out = encode_block(&filtered, p);
    if out.first() == Some(&METHOD_STORED) {
        // The filtered bytes did not compress; store the *original* instead and
        // keep the payload a plain stored block.
        let mut stored = Vec::with_capacity(data.len() + 1);
        stored.push(METHOD_STORED);
        stored.extend_from_slice(data);
        return stored;
    }
    // Rewrite the leading method byte and splice in the filter id; the declared
    // memory stays right behind it.
    out[0] = METHOD_TOKENS_MEM_FILTERED;
    out.insert(1, filter);
    out
}

pub fn decode_block(payload: &[u8], out: &mut Vec<u8>, expected_len: usize) -> Result<()> {
    let start = out.len();
    let res = decode_inner(payload, out, expected_len);
    if res.is_err() {
        out.truncate(start);
    }
    res
}

fn decode_inner(payload: &[u8], out: &mut Vec<u8>, expected_len: usize) -> Result<()> {
    let start = out.len();
    let method = *payload.first().ok_or(Error::Truncated)?;
    let mut body = &payload[1..];
    if method == METHOD_STORED {
        if body.len() != expected_len {
            return Err(Error::LengthMismatch {
                expected: expected_len,
                actual: body.len(),
            });
        }
        out.extend_from_slice(body);
        return Ok(());
    }
    let mut words_len: Option<usize> = None;
    let filter = if method == METHOD_TOKENS_WORDS {
        crate::filters::FILTER_NONE
    } else if method == METHOD_TOKENS_FILTERED || method == METHOD_TOKENS_MEM_FILTERED {
        let f = *body.first().ok_or(Error::Truncated)?;
        body = &body[1..];
        if !crate::filters::is_known(f) {
            return Err(Error::Corrupt("unknown filter id"));
        }
        f
    } else if method == METHOD_TOKENS || method == METHOD_TOKENS_MEM {
        crate::filters::FILTER_NONE
    } else {
        return Err(Error::Corrupt("unknown fast method byte"));
    };
    if method == METHOD_TOKENS_MEM
        || method == METHOD_TOKENS_MEM_FILTERED
        || method == METHOD_TOKENS_WORDS
    {
        // Declared decoder memory: the decoder allocates from `expected_len`, so
        // the value is informational here; it is still validated as a varint so a
        // malformed stream is rejected as truncated rather than half-parsed.
        let mut hpos = 0usize;
        crate::varint::read_varint(body, &mut hpos)?;
        body = &body[hpos..];
    }
    if method == METHOD_TOKENS_WORDS {
        let mut hpos = 0usize;
        let n = crate::varint::read_varint(body, &mut hpos)?;
        if n > usize::MAX as u64 {
            return Err(Error::Corrupt("tokenised length out of range"));
        }
        if n > (expected_len as u64 * 2 + 64) {
            return Err(Error::LengthMismatch {
                expected: expected_len,
                actual: n as usize,
            });
        }
        words_len = Some(n as usize);
        body = &body[hpos..];
    }
    // With the word transform the token stream describes `tokenised_len` bytes,
    // which `words_decode` then expands back to `expected_len`. All bounds below
    // are against the tokenised length; the expansion is checked separately.
    let token_len = words_len.unwrap_or(expected_len);
    out.reserve_exact(expected_len.min(64 << 20));
    if expected_len > 0 {
        let mut ip = 0usize;
        loop {
            let token = *body.get(ip).ok_or(Error::Truncated)?;
            ip += 1;
            let mut lit_len = (token >> 4) as usize;
            if lit_len == 15 {
                loop {
                    let b = *body.get(ip).ok_or(Error::Truncated)?;
                    ip += 1;
                    lit_len += b as usize;
                    if b != 255 {
                        break;
                    }
                }
            }
            if ip + lit_len > body.len() {
                return Err(Error::Truncated);
            }
            if out.len() - start + lit_len > token_len {
                return Err(Error::OutputOverrun {
                    expected: token_len,
                    actual: out.len() - start + lit_len,
                });
            }
            out.extend_from_slice(&body[ip..ip + lit_len]);
            ip += lit_len;
            // A token with no following offset ends the block (LZ4 convention).
            if ip >= body.len() {
                break;
            }
            let lo = *body.get(ip).ok_or(Error::Truncated)? as usize;
            let hi = *body.get(ip + 1).ok_or(Error::Truncated)? as usize;
            ip += 2;
            let offset = lo | (hi << 8);
            if offset == 0 || offset > out.len() - start {
                return Err(Error::Corrupt("fast codec offset out of range"));
            }
            let mut match_len = (token & 0x0F) as usize;
            if match_len == 15 {
                loop {
                    let b = *body.get(ip).ok_or(Error::Truncated)?;
                    ip += 1;
                    match_len += b as usize;
                    if b != 255 {
                        break;
                    }
                }
            }
            let len = match_len + MIN_MATCH;
            if out.len() - start + len > token_len {
                return Err(Error::OutputOverrun {
                    expected: token_len,
                    actual: out.len() - start + len,
                });
            }
            let from = out.len() - offset;
            for i in 0..len {
                let b = out[from + i];
                out.push(b);
            }
        }
        if out.len() - start != token_len {
            return Err(Error::LengthMismatch {
                expected: token_len,
                actual: out.len() - start,
            });
        }
        if filter != crate::filters::FILTER_NONE {
            crate::filters::decode(filter, &mut out[start..]);
        }
        if words_len.is_some() {
            let plain = match crate::filters::words_decode(&out[start..]) {
                Some(p) => p,
                None => {
                    out.truncate(start);
                    return Err(Error::Corrupt("fast word token stream malformed"));
                }
            };
            if plain.len() != expected_len {
                out.truncate(start);
                return Err(Error::LengthMismatch {
                    expected: expected_len,
                    actual: plain.len(),
                });
            }
            out.truncate(start);
            out.extend_from_slice(&plain);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(data: &[u8]) {
        for p in [FastParams::fast(), FastParams::balanced()] {
            let enc = encode_block(data, &p);
            let mut out = Vec::new();
            decode_block(&enc, &mut out, data.len()).expect("decode");
            assert_eq!(out, data, "roundtrip mismatch, {} bytes", data.len());
        }
    }

    #[test]
    fn roundtrip_tiny_and_random() {
        for n in 0..40 {
            let data: Vec<u8> = (0..n).map(|i| (i * 31 % 253) as u8).collect();
            roundtrip(&data);
        }
        let mut rnd = Vec::new();
        let mut x = 0xDEAD_BEEFu32;
        for _ in 0..30_000 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            rnd.push((x >> 24) as u8);
        }
        roundtrip(&rnd);
    }

    #[test]
    fn roundtrip_runs_and_repeats() {
        roundtrip(&vec![b'a'; 100_000]);
        roundtrip(&b"abcdabcdabcdabcd".repeat(5_000));
        let mut v = Vec::new();
        for i in 0..5000 {
            v.extend_from_slice(format!("entry {i} = {}", i % 7).as_bytes());
        }
        roundtrip(&v);
    }

    #[test]
    fn compresses_repetitive_data_well() {
        let data = b"the quick brown fox jumps over the lazy dog. ".repeat(2000);
        let enc = encode_block(&data, &FastParams::fast());
        assert!(
            enc.len() < data.len() / 10,
            "{} -> {}",
            data.len(),
            enc.len()
        );
    }

    #[test]
    fn corrupt_and_truncated_inputs_are_errors_not_panics() {
        let data = b"abcabcabcabcabcabcabcabcabcabc".repeat(50);
        let enc = encode_block(&data, &FastParams::fast());
        for cut in 0..enc.len() {
            let mut out = Vec::new();
            let r = decode_block(&enc[..cut], &mut out, data.len());
            assert!(r.is_err() || out.len() == data.len());
        }
        for seed in 0..64u32 {
            let mut c = enc.clone();
            let idx = (seed as usize * 31) % c.len();
            c[idx] = c[idx].wrapping_add(17);
            let mut out = Vec::new();
            let _ = decode_block(&c, &mut out, data.len());
            assert!(out.len() <= data.len());
        }
    }

    #[test]
    fn filtered_roundtrip() {
        // Real call/jmp density so BCJ actually transforms something.
        let mut code = Vec::new();
        for i in 0..3000u32 {
            code.push(0xE8);
            code.extend_from_slice(&(0x2000u32 + i * 3).to_le_bytes());
            code.extend_from_slice(&[0x90, 0xC3]);
        }
        for filter in [crate::filters::FILTER_X86, crate::filters::FILTER_DELTA2] {
            let enc = encode_filtered_block(&code, &FastParams::fast(), filter);
            let mut out = Vec::new();
            decode_block(&enc, &mut out, code.len()).expect("decode");
            assert_eq!(
                out, code,
                "filter {filter} must roundtrip through the fast lane"
            );
        }
    }

    #[test]
    fn expected_len_is_enforced() {
        let data = b"xyzxyzxyzxyz".repeat(100);
        let enc = encode_block(&data, &FastParams::fast());
        let mut out = Vec::new();
        assert!(decode_block(&enc, &mut out, 5).is_err());
        assert!(out.is_empty());
    }
}

#[cfg(test)]
mod mem_tests {
    use super::*;

    fn corpus() -> Vec<u8> {
        let mut v = Vec::new();
        for i in 0..500 {
            v.extend_from_slice(format!("token {i} x{} ", i % 7).as_bytes());
        }
        v
    }

    #[test]
    fn declares_decoder_memory_and_keeps_old_methods_decodable() {
        let data = corpus();
        let p = FastParams::fast();
        let enc = encode_block(&data, &p);
        assert_eq!(enc[0], METHOD_TOKENS_MEM, "encoder must declare its memory");
        let mut hpos = 1usize;
        let declared = crate::varint::read_varint(&enc, &mut hpos).expect("declared memory");
        assert!(
            declared >= MAX_OFFSET as u64 / 2,
            "declared {declared} too small"
        );
        assert!(
            declared < 1 << 20,
            "declared {declared} should be a 64 KiB-class window"
        );
        let mut out = Vec::new();
        decode_block(&enc, &mut out, data.len()).unwrap();
        assert_eq!(out, data);

        // An old payload (method 1, no declaration) must still decode: rebuild it
        // by dropping the varint.
        let mut old = Vec::with_capacity(enc.len());
        old.push(METHOD_TOKENS);
        old.extend_from_slice(&enc[hpos..]);
        let mut out = Vec::new();
        decode_block(&old, &mut out, data.len()).unwrap();
        assert_eq!(out, data, "method 1 payloads must stay readable");
    }

    #[test]
    fn filtered_payloads_declare_memory_behind_the_filter_id() {
        let data = corpus();
        let p = FastParams::fast();
        let enc = encode_filtered_block(&data, &p, crate::filters::FILTER_X86);
        assert_eq!(enc[0], METHOD_TOKENS_MEM_FILTERED);
        assert_eq!(enc[1], crate::filters::FILTER_X86);
        let mut hpos = 2usize;
        crate::varint::read_varint(&enc, &mut hpos).expect("declared memory");
        let mut out = Vec::new();
        decode_block(&enc, &mut out, data.len()).unwrap();
        assert_eq!(out, data);
    }

    #[test]
    fn truncated_declaration_is_rejected_not_guessed() {
        let data = corpus();
        let enc = encode_block(&data, &FastParams::fast());
        // Keep the method byte and cut inside the varint: must be an error.
        for cut in [1usize, 2] {
            let mut out = Vec::new();
            assert!(decode_block(&enc[..cut.min(enc.len())], &mut out, data.len()).is_err());
            assert!(out.is_empty());
        }
    }
}
