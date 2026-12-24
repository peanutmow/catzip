// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! The fast token codec — LZ4-class block codec (id 1).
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
//! the 200 MB/s target.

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
/// tokenises text and structured data.
pub const METHOD_TOKENS_WORDS: u8 = 5;
/// Token stream behind the order-1 rANS stage: `[7][rans payload]`, where the
/// payload expands to a complete inner stream (any method above, including a
/// stored block). Appended rather than renumbered so every older reader still
/// refuses it as an unknown method instead of misreading the bytes.
pub const METHOD_TOKENS_RANS: u8 = 7;
/// In a block's payload, the token stream behind the Huffman stage:
/// `[8][huff payload]`, which expands to a complete inner stream.
pub const METHOD_TOKENS_HUFF: u8 = 8;

/// The same token stream as [`METHOD_TOKENS_MEM`], but with a distance escape:
/// an offset field of `0` means the next three bytes hold `distance - 0x10000`
/// little-endian, so matches can reach [`WIDE_MAX_OFFSET`] instead of
/// [`MAX_OFFSET`]. A reader that does not know this byte refuses the payload
/// rather than misreading it, and every stream that fits in 16 bits encodes
/// exactly as before, so this only costs the far matches three bytes each.
pub const METHOD_TOKENS_WIDE_MEM: u8 = 9;

/// The token stream behind the four-state interleaved rANS stage. Same model, same
/// ratio, four independent chains instead of the one serial chain per symbol that
/// [`METHOD_TOKENS_RANS`] has. Measured on enwik8 at 24 threads: pack 118 -> 210 MB/s
/// and in-memory decode 1020 -> 1226 MB/s, for 2,257 bytes on 37.9 MB. A reader that
/// does not know it refuses the payload rather than misreading it, and method 7 keeps
/// decoding old archives.
pub const METHOD_TOKENS_RANS4: u8 = 10;

/// The token stream with its two alphabets separated - one stream of structure bytes
/// (token nibbles, length extensions, offsets) and one of literal bytes - packed by the
/// paired rANS coder ([`crate::rans::encode4_pair`]) under one model with a class bit.
///
/// An order-1 model over the interleaved sequence learns literals and structure in the
/// same eight tables, so each pollutes the other's statistics; separating them keeps the
/// literal statistics clean at no extra model cost. The payload keeps the inner method's
/// prefix verbatim and states its length.
pub const METHOD_TOKENS_SPLIT_RANS4: u8 = 12;

/// Method 12's payload with the model header coded instead of written sparsely
/// ([`crate::rans::encode4_pair_coded`]).
///
/// The body is byte-identical to method 12's for the same model; only the table's own
/// serialisation changes, and the table is where a token stream's structure half was
/// expensive: a context near-uniform over the 256 byte values cost 514 bytes written
/// sparsely and costs one byte written flat. A reader that does not know the id
/// refuses the payload rather than misreading it.
pub const METHOD_TOKENS_SPLIT_RANS4_CODED: u8 = 13;

/// The same coded header with method 14's literal contexts: the literal stream's own
/// history plus the token state ([`crate::rans::encode4_pair_state`],
/// [`crate::rans::encode4_pair_o2`]).
///
/// The literal half is a sequence of runs, and the byte that opens a run follows a
/// match, so its distribution is not the distribution of the text inside the run. The
/// historical rule cannot express that: it keys on the previous byte of *either*
/// stream, so a literal that follows an offset byte is modelled as if the offset were
/// text. Chosen by size like every other candidate, so a block that does not pay keeps
/// method 13.
pub const METHOD_TOKENS_SPLIT_RANS4_O2: u8 = 14;

/// Longest match distance the wide escape names: just under 1 MiB, so the chain
/// ring that has to hold it stays a power of two (the escape itself could address
/// 16 MiB, but the ring is memory every worker pays for).
pub const WIDE_MAX_OFFSET: usize = 0xF_FFFF;

/// The same container over a token stream whose codes are one byte each
/// ([`crate::filters::words_encode_1b`]): `[6][uvar mem][uvar tokenised_len][tokens]`.
///
/// Same shape as [`METHOD_TOKENS_WORDS`], a different expansion, so an old reader
/// refuses the byte instead of misreading the stream.
pub const METHOD_TOKENS_WORDS_1B: u8 = 6;

/// Declared decoder memory for one block: the window the decoder may need to look
/// back into (bounded by the match offset limit and by the block itself), plus
/// the token state. The output buffer is the caller's and is already known from
/// `expected_len`.
pub fn decoder_mem_bytes(block_len: usize) -> u64 {
    decoder_mem_bytes_for(block_len, MAX_OFFSET)
}

/// The same figure for a stream that may name distances up to `window`.
pub fn decoder_mem_bytes_for(block_len: usize, window: usize) -> u64 {
    (block_len.min(window + 1) as u64) + 64 * 1024 + 4096
}

pub const MIN_MATCH: usize = 4;
/// What a distance escape costs in the token stream: the narrow field is two bytes,
/// the escaped one five. A far match therefore has to beat the best near match by
/// more than this many bytes to leave the output smaller.
pub const FAR_ESCAPE_COST: usize = 3;
pub const MAX_OFFSET: usize = 0xFFFF;
/// Default hash table size for the chain, as a power of two. Blocks are up to 4 MiB
/// by default, so 2^16 buckets put ~64 positions in every bucket and a 32-step
/// walk spends most of its budget on collisions rather than on candidates. The
/// figure is per worker (4 bytes a bucket), so the encoder picks it from the block
/// size instead of fixing it in the format - the decoder never reads it.
pub const DEFAULT_HASH_BITS: u32 = 16;

/// Encoder effort knob: chain depth. `Fast` uses the LZ4-like default.
#[derive(Debug, Clone, Copy)]
pub struct FastParams {
    pub depth: u32,
    pub max_offset: usize,
    /// Put the token stream through the canonical Huffman stage ([`crate::huff`]):
    /// one table lookup per symbol and no state chain, which is the only entropy
    /// stage so far that decodes fast enough to keep.
    pub huff: bool,
    /// Put the token stream through the order-1 rANS stage ([`crate::rans`]).
    /// On for `fast`, where the lane has speed to spend on ratio; off elsewhere.
    pub rans: bool,
    /// Hash bucket count as a power of two. Encoder-only: it changes which matches
    /// are found, never how a payload decodes.
    pub hash_bits: u32,
    /// Reach past 64 KiB: encode far distances through the escape that
    /// [`METHOD_TOKENS_WIDE_MEM`] describes. The window, the chain ring and the
    /// offset field all widen together; decoding a wide stream costs one compare
    /// per match and nothing else.
    ///
    /// Off by default, and measured not to be worth switching on: on the nine
    /// tuning corpora at 24 threads a 1 MiB window is worth +0.3 % of ratio on top
    /// of the Huffman stage (3.450 -> 3.461) and -0.6 % without it, against the
    /// +7.3 % the `fast` target still needs. The ratio that is missing there is
    /// entropy coding of literals and distances, not reach.
    pub wide: bool,
    /// Separate the token stream's two alphabets and pack the pair with one model
    /// (`METHOD_TOKENS_SPLIT_RANS4`). Encoder-side choice: a reader follows the id.
    pub split: bool,
    /// Emit the LZ4-class token stream, method 15 (§5.1.1.3), instead of this lane's
    /// token form. One hash probe, a nibble token byte, 2-byte offsets and wide copies:
    /// 7.0x the pack speed and 2.9x the decode of the payload `fast` carries, at 2.056
    /// against 2.890. The `fastest` profile is the only caller; a payload says in its
    /// method byte what a reader must do, and the archive declares `FAST_LZ4` because of
    /// it, so nothing here can change how an existing archive decodes.
    pub lz4: bool,
}

impl FastParams {
    pub fn fast() -> Self {
        Self {
            // Depth 32 measured +3.8 % on the source tree, +5.4 % on small files,
            // +3.4 % on Silesia and +3.3 % on enwik8 against depth 8. Depth 64 was
            // measured again with the lazy parse in place and the trade does not hold for
            // this lane: 64 against 32 buys 0.55 % (logs 1,484,060 -> 1,492,186 B), 0.32 %
            // (tree) and 0.40 % (smallfiles), and costs a clear share of pack speed.
            // `fast` is the speed lane, so it stops at 32; the measurement log §2.119.
            depth: 32,
            max_offset: MAX_OFFSET,
            // Off by default: the stage is worth +12 to +17 % of ratio, but
            // `catzip test` (decode in memory, no file writes) measures it at 21-31 %
            // of decode throughput, and the objective forbids decompression
            // regressing. Measured numbers are in the work log; the codec stays so
            // the method id is reserved and the decoder can be made cheap enough
            // to switch on.
            rans: false,
            // Off by default: +11 to +15 % of ratio, but 10-20 % of decode
            // throughput on catzip test, and the objective protects decode. See
            // the work log; the blocker is decode speed, not the coder.
            huff: false,
            wide: false,
            // On by default: the two alphabets pollute each other in one order-1 model,
            // and separating them is worth 3.04 % of pooled bytes for 9 % of pack time
            // and nothing measurable on decode (the measurement log §2.124).
            split: true,
            hash_bits: DEFAULT_HASH_BITS,
            lz4: false,
        }
    }
    /// Longest distance this configuration may name, which is also the history the
    /// chain ring has to hold. `wide` decides the reach by itself: it is the switch
    /// that turns on the escape, and an escape is worth nothing at 64 KiB.
    pub fn window(&self) -> usize {
        if self.wide {
            WIDE_MAX_OFFSET
        } else {
            self.max_offset.min(MAX_OFFSET)
        }
    }

    pub fn balanced() -> Self {
        Self {
            depth: 32,
            max_offset: MAX_OFFSET,
            rans: false,
            huff: false,
            wide: false,
            // On by default: the two alphabets pollute each other in one order-1 model,
            // and separating them is worth 3.04 % of pooled bytes for 9 % of pack time
            // and nothing measurable on decode (the measurement log §2.124).
            split: true,
            hash_bits: DEFAULT_HASH_BITS,
            lz4: false,
        }
    }
}

#[inline]
fn hash4(data: &[u8], pos: usize, bits: u32) -> usize {
    let v = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
    (v.wrapping_mul(0x9E37_79B1) >> (32 - bits)) as usize
}

/// Length of the common prefix of `data[a..]` and `data[b..]`, capped at `max`.
///
/// The parser walks a depth-8 chain per position, so on repetitive input it compares a
/// whole match for every candidate that clears the length check - the same shape that
/// made the ratio lanes' chain walk their largest single cost. Eight bytes at a time
/// with a trailing-zero count answers the same question with far fewer branch
/// mispredictions, and the answer is identical, so the token stream cannot move by a
/// byte.
#[inline]
fn match_len(data: &[u8], a: usize, b: usize, max: usize) -> usize {
    debug_assert!(a < b && b + max <= data.len());
    crate::lz::common_prefix_from(&data[a..], &data[b..], 0, max)
}

/// Wrap a finished inner stream in the rANS stage, or hand it back unchanged when
/// the stage cannot pay for itself (small block, or a model that would grow it).
/// Offset of the token body inside an inner payload, i.e. past the method byte and the
/// varints in front of the stream: one (declared decoder memory) for the plain token
/// payloads, two (memory, then the tokenised length) for the word-transform ones.
///
/// Anything else returns `None` and keeps the interleaved coder, which is always correct:
/// the split is an encoder-side choice and the payload's id says which was used.
fn plain_token_body(inner: &[u8]) -> Option<usize> {
    let method = *inner.first()?;
    let varints = match method {
        METHOD_TOKENS_MEM => 1,
        METHOD_TOKENS_WORDS | METHOD_TOKENS_WORDS_1B => 2,
        _ => return None,
    };
    let mut at = 1usize;
    for _ in 0..varints {
        crate::varint::read_varint(inner, &mut at).ok()?;
    }
    Some(at)
}

/// Pack the token stream's two alphabets separately, behind the paired coder with the
/// coded model header and the cheaper literal context rule (methods 13 and 14).
///
/// The prefix (method byte and declared memory) stays verbatim: it is a handful of
/// bytes and parsing it out of the token stream would need a per-method grammar.
///
/// `Ok(split payload)` when the paired coder wins, `Err(inner)` with the stream handed
/// straight back when it does not - `inner` by value rather than a clone, because the
/// caller needs it again in exactly that case and the default `fast` configuration has
/// no second stage to compare against. The two streams come from the per-worker scratch
/// pool and go straight back, so the split costs the coder's own work and no allocation.
///
/// Three context rules, one body: every rule is priced from its own counts with the
/// model's integer price, so the rules cost counting passes and the body is coded once
/// with the winner. Method 14 covers both literal rules - plan 0 stays method 13 - and
/// the context count byte inside the body says which rule a reader must use (24
/// state-only, 40 with the second history bit).
fn wrap_rans_split(inner: Vec<u8>) -> std::result::Result<Vec<u8>, Vec<u8>> {
    let Some(at) = plain_token_body(&inner) else {
        return Err(inner);
    };
    let (method, coded) = {
        let (mut st, mut lit) = take_split_streams();
        split_token_stream(&inner[at..], &mut st, &mut lit);
        // An earlier sweep build-A instrumentation only: dump the structure half so the N2
        // pricing oracle can cost context rules offline. Gated on an env var, so a
        // normal run has no extra branch cost worth measuring and the archive is
        // byte-identical either way (nothing is written into the archive).
        if let Some(path) = std::env::var_os("CAT_DUMP_ST") {
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
            {
                use std::io::Write as _;
                let _ = writeln!(f, "B {} {}", st.len(), lit.len());
                let _ = f.write_all(&st);
            }
        }
        // Three rules, one walk. `pair_costs3` returns what three `pair_cost` calls
        // returned - the same contexts, the same `priced` arithmetic - from a single
        // pass over the streams, so the choice cannot move. Below `rans::MIN_STREAM` no
        // rule can code the block at all, so the flags walk and every price are skipped
        // and the plan is the one such a block got before: the baseline rule, declined.
        let flags = match st.len() + lit.len() >= crate::rans::MIN_STREAM {
            true => lit_run_flags(&st, lit.len()),
            false => None,
        };
        let state = match &flags {
            Some(f) if f.len() == lit.len() => f.as_slice(),
            _ => &[][..],
        };
        // Three rules, one walk. All three stay: the 32-context rule does win bytes now
        // that the filter and header changes moved the streams under it (+0.03 %
        // `versioned`, +0.1..0.5 % on canterbury, tree, json and logs, `csv` unchanged;
        // the earlier notes). What used to be three full walks of the token
        // stream per block - 14 % of the `versioned` pack at `fast` - is one:
        // `rans::pair_costs3` decodes each symbol once and asks each rule for its own
        // context, through the same `priced` arithmetic `pair_cost` uses, so the prices,
        // and therefore the plan, cannot move.
        // Measurement hook: `CAT_PLAN=0|1|2|3|4` forces one plan so the speed 2x2 can
        // isolate each arm. Unset (the shipped path) prices every rule and takes the
        // cheapest, exactly as before.
        let forced = std::env::var("CAT_PLAN")
            .ok()
            .and_then(|v| v.parse::<u8>().ok());
        // `CAT_PRICE=lean` prices 57 contexts instead of 97; measurement switch only.
        let lean = std::env::var("CAT_PRICE")
            .map(|v| v == "lean")
            .unwrap_or(false);
        // Derived unconditionally: the price needs it, and so does the body for any
        // grammar plan - including a forced one, where pricing is skipped entirely.
        // The automatic path gets the *reduced* class map (one byte per structure byte,
        // already reduced to the rule's 3 classes) so the walk never calls the reduction
        // or a bounds-checked `get` per symbol. Forcing a raw-class plan still gets the
        // raw map, so the measurement hook stays honest.
        let needs_raw = matches!(forced, Some(3) | Some(4) | Some(6));
        // `cls` is the reduced 3-class map for the grammar rule, or the raw map when a
        // raw-class plan is forced for measurement. Left empty until a path needs it.
        // Filled by the price walk itself (one pass) when the substitution can fire;
        // left empty when a raw-class plan is forced for measurement.
        let mut cls: Vec<u8> = Vec::new();
        let best = if let Some(p) = forced {
            (0u64, p)
        } else if state.is_empty() {
            // No flags to price the literal rules with: the baseline rule is the plan,
            // exactly as before this was ever fused.
            (
                crate::rans::pair_cost::<crate::rans::ClassCtx>(&st, &lit, &[]),
                0u8,
            )
        } else {
            // **Master's priced set, unchanged: 80 contexts.** {ClassCtx, StateCtx,
            // Order2Ctx}, the same three rules and the same arithmetic master has always
            // used. The grammar structure model is deliberately NOT a candidate here:
            // pricing it was measured at -6.1 % of pack time against -0.46 % for coding
            // the identical model, so it is applied below as a substitution instead.
            // The candidate set is master's, less `ClassCtx`. Measured reason: with the
            // grammar structure substitution in place, `ClassCtx` (plan 0) won no block on
            // any of the nine pool corpora, so its third of the counting walk bought
            // nothing at all - and the walk is the fast lane's per-block pricing cost.
            // `CAT_PRICE=all` restores the three-candidate walk for measurement.
            if std::env::var("CAT_PRICE")
                .map(|v| v == "all")
                .unwrap_or(false)
            {
                let prices = crate::rans::pair_costs3_cls(&st, &lit, state, &mut cls);
                let mut b = (prices[0], 0u8);
                for (cost, plan) in [(prices[1], 1u8), (prices[2], 2u8)] {
                    if cost < b.0 {
                        b = (cost, plan);
                    }
                }
                b
            } else {
                let prices = crate::rans::pair_costs2_cls(&st, &lit, state, &mut cls);
                let mut b = (prices[0], 1u8);
                if prices[1] < b.0 {
                    b = (prices[1], 2u8);
                }
                b
            }
        };
        let state = if best.1 == 0 { &[][..] } else { state };
        // ---- the grammar structure model, applied without pricing it ----------------
        // Where the writer's own (unchanged) price chose Order2Ctx for a method-14 block,
        // the structure half is coded with the 9-context grammar rule instead. Only the
        // *structure* rule moves: the literal half stays Order2Ctx's 32 contexts, which
        // is the rule the writer just priced and chose.
        //
        // The writer gives up its per-block size choice for the structure rule here - the
        // grammar model is used on every such block rather than being compared against
        // `prev >> 5`. That is a deliberate, evidence-backed trade: across all nine pool
        // corpora the grammar rule was the smallest of every arm measured (9, 16 and 25
        // contexts), producing identical archives whether priced or forced, i.e. the
        // price never preferred `prev >> 5` on any block. Nothing is lost on the corpora
        // the benchmark scores; a block where the old rule would have won would now be
        // slightly larger, and that has not been observed.
        let plan = if needs_raw {
            best.1
        } else {
            match best.1 {
                2 => 5u8, // Order2Ctx's 32 literal contexts -> Gram9Ctx
                1 => 7u8, // StateCtx's  16 literal contexts -> Gram9StateCtx
                p => p,
            }
        };
        if needs_raw {
            cls = <crate::rans::GramCtx as crate::rans::PairCtx>::struct_classes(&st)
                .unwrap_or_default();
        } else if (plan == 5 || plan == 7) && cls.len() != st.len() {
            // Only reachable when a grammar plan was forced for measurement, or when the
            // block was too small for the price walk: derive it here so the substitution
            // can never silently fall back to a different method.
            cls = <crate::rans::Gram9Ctx as crate::rans::PairCtx>::struct_classes_red(&st)
                .unwrap_or_default();
        }
        let coded = match plan {
            0 => crate::rans::encode4_pair_coded(&st, &lit),
            1 => crate::rans::encode4_pair_state(&st, &lit, state),
            2 => crate::rans::encode4_pair_o2(&st, &lit, state),
            3 => crate::rans::encode4_pair_gram_cls(&st, &lit, state, &cls),
            5 => crate::rans::encode4_pair_gram9(&st, &lit, state, &cls),
            6 => crate::rans::encode4_pair_gram16(&st, &lit, state, &cls),
            7 => crate::rans::encode4_pair_gram9_state(&st, &lit, state, &cls),
            _ => crate::rans::encode4_pair_gram8(&st, &lit, state),
        };
        give_split_streams(st, lit);
        let Some(coded) = coded else {
            return Err(inner);
        };
        let method = if best.1 == 0 {
            METHOD_TOKENS_SPLIT_RANS4_CODED
        } else {
            METHOD_TOKENS_SPLIT_RANS4_O2
        };
        (method, coded)
    };
    let mut out = Vec::with_capacity(coded.len() + at + 4);
    out.push(method);
    crate::varint::write_varint(&mut out, at as u64);
    out.extend_from_slice(&inner[..at]);
    out.extend_from_slice(&coded);
    if out.len() >= inner.len() {
        return Err(inner);
    }
    Ok(out)
}

std::thread_local! {
    /// The split coder's two streams, reused across blocks. They are pure scratch -
    /// every byte is rewritten by `split_token_stream` before `encode4_pair` reads
    /// them - and they were 1.3 MiB of fresh allocation per 1 MiB block.
    static SPLIT_STREAMS: std::cell::RefCell<(Vec<u8>, Vec<u8>)> =
        const { std::cell::RefCell::new((Vec::new(), Vec::new())) };
}

fn take_split_streams() -> (Vec<u8>, Vec<u8>) {
    SPLIT_STREAMS.with(|c| {
        let mut c = c.borrow_mut();
        (std::mem::take(&mut c.0), std::mem::take(&mut c.1))
    })
}

fn give_split_streams(st: Vec<u8>, lit: Vec<u8>) {
    SPLIT_STREAMS.with(|c| {
        let mut c = c.borrow_mut();
        c.0 = st;
        c.1 = lit;
    });
}

/// One flag per literal byte: 1 if it opens a literal run, else 0.
///
/// This is the token grammar of [`merge_token_stream`] walked forwards, read only for
/// literal positions, and it is what [`crate::rans::Order2Ctx`] conditions on - a byte
/// that opens a run follows a match, a byte inside the run does not. `max` bounds the
/// output: a hostile structure stream can name a 65 KiB run per token, so the walk
/// refuses rather than allocating what the payload claims.
pub fn lit_run_flags(st: &[u8], max: usize) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut sp = 0usize;
    while sp < st.len() {
        let token = st[sp];
        sp += 1;
        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                let &b = st.get(sp)?;
                sp += 1;
                lit_len += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        if out.len() + lit_len > max {
            return None;
        }
        // A token may carry no literals at all (a match straight after a match);
        // flagging that run would invent a literal position that does not exist.
        if lit_len > 0 {
            out.push(1);
            for _ in 1..lit_len {
                out.push(0);
            }
        }
        if sp >= st.len() {
            break;
        }
        let end = sp.checked_add(2)?;
        st.get(sp..end)?;
        sp = end;
        if sp >= st.len() {
            break;
        }
        if token & 0x0F == 15 {
            loop {
                let &b = st.get(sp)?;
                sp += 1;
                if b != 255 {
                    break;
                }
            }
        }
    }
    Some(out)
}

fn wrap_rans(inner: Vec<u8>) -> Vec<u8> {
    match crate::rans::encode4(&inner) {
        Some(coded) => {
            let mut out = Vec::with_capacity(coded.len() + 1);
            out.push(METHOD_TOKENS_RANS4);
            out.extend_from_slice(&coded);
            if out.len() >= inner.len() {
                inner
            } else {
                out
            }
        }
        None => inner,
    }
}

/// Split an interleaved token stream into its structure bytes and its literal bytes.
///
/// The grammar is [`decode_tokens`]'s, walked forwards: a token byte (and its length
/// extension), a literal run, then an offset (and its extension) when a match follows.
/// The splitter exists so the *coding* can change without touching the writer or the
/// reader of the token stream itself - the pair of streams is a view of the same bytes,
/// and [`merge_token_stream`] rebuilds them exactly.
fn split_token_stream(body: &[u8], st: &mut Vec<u8>, lit: &mut Vec<u8>) {
    st.clear();
    lit.clear();
    let mut ip = 0usize;
    while ip < body.len() {
        let token = body[ip];
        ip += 1;
        st.push(token);
        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                let Some(&b) = body.get(ip) else { return };
                ip += 1;
                st.push(b);
                lit_len += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        let end = (ip + lit_len).min(body.len());
        lit.extend_from_slice(&body[ip..end]);
        ip = end;
        if ip >= body.len() {
            break;
        }
        let end = (ip + 2).min(body.len());
        st.extend_from_slice(&body[ip..end]);
        ip = end;
        if ip >= body.len() {
            break;
        }
        // A zero offset is not an escape here: `fast` keeps `wide` off, and the split
        // path is only taken when it is off, so every offset is the two bytes above.
        if token & 0x0F == 15 {
            loop {
                let Some(&b) = body.get(ip) else { return };
                ip += 1;
                st.push(b);
                if b != 255 {
                    break;
                }
            }
        }
    }
}

/// Rebuild the interleaved token stream from its two halves. Returns `None` when the
/// halves do not describe the same stream.
///
/// The decoder does not use this form: it appends into the buffer that will consume the
/// stream ([`merge_token_stream_into`], one allocation and one pass instead of two). This
/// stays as the shape `split_token_stream`'s inverse test wants.
#[cfg(test)]
fn merge_token_stream(st: &[u8], lit: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(st.len() + lit.len());
    if merge_token_stream_into(st, lit, &mut out) {
        Some(out)
    } else {
        None
    }
}

/// The same walk, appending to a caller's buffer.
///
/// `decode_at` needs `prefix ++ merged` and nothing else: building `merged` in a buffer of
/// its own and then copying it behind the prefix costs one allocation and one pass over
/// the whole token stream per block (measured at 1.4 ms of a 42.9 ms 8 MiB block, 3.3 %).
/// The stream this writes is byte for byte the one `merge_token_stream` returns, so the
/// token loop cannot tell the difference; `split_and_merge_token_streams_are_inverses`
/// still pins the pair against `split_token_stream`.
///
/// Returns `false` when the halves do not describe the same stream, in which case `out`
/// holds an unspecified prefix of one and the caller is expected to fail.
///
/// `#[doc(hidden)]` seam for a measurement probe: the round-8 note prices this walk as a
/// stage of its own (15 % of a method-14 block), and a probe that timed its own copy of
/// the grammar would price the copy. Every caller inside the crate is unchanged, and
/// nothing about the stream this writes depends on the seam.
#[doc(hidden)]
pub fn merge_token_stream_into(st: &[u8], lit: &[u8], out: &mut Vec<u8>) -> bool {
    let (mut sp, mut lp) = (0usize, 0usize);
    while sp < st.len() {
        let token = st[sp];
        // Fast path: `token < 15` is exactly "no literal extension and no match
        // extension" - the high nibble is the literal length, so it is 0, and the low
        // nibble is below 15. Such a token with an empty run is three contiguous bytes
        // of `st` and three contiguous bytes of the output, so one append of a known
        // length replaces a `push` and a copy of a runtime length.
        if token < 15 && st.len() - sp >= 3 {
            out.extend_from_slice(&st[sp..sp + 3]);
            sp += 3;
            continue;
        }
        sp += 1;
        out.push(token);
        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                let Some(&b) = st.get(sp) else { return false };
                sp += 1;
                out.push(b);
                lit_len += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        let Some(end) = lp.checked_add(lit_len) else {
            return false;
        };
        let Some(run) = lit.get(lp..end) else {
            return false;
        };
        if lit_len != 0 {
            out.extend_from_slice(run);
        }
        lp = end;
        if sp >= st.len() {
            break;
        }
        let Some(end) = sp.checked_add(2) else {
            return false;
        };
        let Some(off) = st.get(sp..end) else {
            return false;
        };
        out.extend_from_slice(off);
        sp = end;
        if sp >= st.len() {
            break;
        }
        if token & 0x0F == 15 {
            loop {
                let Some(&b) = st.get(sp) else { return false };
                sp += 1;
                out.push(b);
                if b != 255 {
                    break;
                }
            }
        }
    }
    lp == lit.len()
}

/// The plain token stream, with no rANS stage in front of it. Callers that splice
/// a filter id into the leading bytes have to build this one and wrap afterwards,
/// or they relabel a wrapped payload.
fn encode_block_raw(data: &[u8], p: &FastParams) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() / 2 + 32);
    if data.len() < 13 {
        out.push(METHOD_STORED);
        out.extend_from_slice(data);
        return out;
    }
    out.push(if p.wide {
        METHOD_TOKENS_WIDE_MEM
    } else {
        METHOD_TOKENS_MEM
    });
    crate::varint::write_varint(&mut out, decoder_mem_bytes_for(data.len(), p.window()));
    encode_tokens(data, p, &mut out);
    if out.len() >= data.len() + 2 {
        let mut stored = Vec::with_capacity(data.len() + 1);
        stored.push(METHOD_STORED);
        stored.extend_from_slice(data);
        return stored;
    }
    out
}

fn wrap_huff(inner: Vec<u8>) -> Vec<u8> {
    match crate::huff::encode(&inner) {
        Some(coded) => {
            let mut out = Vec::with_capacity(coded.len() + 1);
            out.push(METHOD_TOKENS_HUFF);
            out.extend_from_slice(&coded);
            if out.len() >= inner.len() {
                inner
            } else {
                out
            }
        }
        None => inner,
    }
}

/// The entropy stage the profile asked for, if any.
/// Both stages are built and the smaller one is kept.
///
/// `wrap_stage` used to pick by flag: Huffman or rANS, never both. They are good at
/// different data - canonical Huffman pays no model cost and wins on small blocks,
/// rANS wins wherever the stream's context structure is real - so which one wins is a
/// property of the block, not of the format. Building both costs pack time (an extra
/// entropy pass) and nothing at decode time: the method byte says which one a reader
/// has to expand, so archives stay self-describing.
fn wrap_stage_best(inner: Vec<u8>, p: &FastParams) -> Vec<u8> {
    if p.split {
        if !p.huff {
            // The default configuration: there is no second stage to compare against,
            // so the interleaved stream is either replaced by the split payload or
            // encoded by the interleaved rANS coder - never cloned, and never split
            // twice. `p.huff` is off here, so this is exactly `wrap_stage(inner, p)`
            // with the split attempt hoisted instead of repeated.
            return match wrap_rans_split(inner) {
                Ok(split) => split,
                Err(inner) if p.rans => wrap_rans(inner),
                Err(inner) => inner,
            };
        }
        if let Ok(split) = wrap_rans_split(inner.clone()) {
            // The split payload is final: it is not an entropy stage over the whole
            // stream, so nothing below may wrap it again.
            let huff = wrap_huff(inner);
            return if split.len() <= huff.len() {
                split
            } else {
                huff
            };
        }
    }
    if !p.huff || !p.rans {
        return wrap_stage(inner, p);
    }
    // Two candidates from one token stream. `inner` is cloned rather than consumed
    // because both stages need the same bytes, and a 4 MiB memcpy is a fraction of
    // either entropy pass.
    let mut best = wrap_huff(inner.clone());
    let rans = wrap_rans(inner);
    if rans.len() < best.len() {
        best = rans;
    }
    best
}

fn wrap_stage(inner: Vec<u8>, p: &FastParams) -> Vec<u8> {
    if p.split {
        if let Ok(split) = wrap_rans_split(inner.clone()) {
            return split;
        }
    }
    if p.huff {
        wrap_huff(inner)
    } else if p.rans {
        wrap_rans(inner)
    } else {
        inner
    }
}

/// Does this codec-1 payload carry the split coder with the *coded* model header
/// (methods 13/14)? The archive writer turns a yes into [`features::FAST_SPLIT_CODED`],
/// which is what makes a reader that does not implement them refuse at the header
/// instead of at the block that uses one.
///
/// Only the outermost method byte can be one of the two: `wrap_rans_split`'s payload is
/// final - `wrap_stage_best` compares it against Huffman and the interleaved coder and
/// never wraps it again - so the answer is one byte, not a walk of the stage stack.
/// Does this payload carry method 15, the LZ4-class token stream? The writer turns a yes
/// into [`crate::archive::format::features::FAST_LZ4`], because a reader that predates the
/// method would otherwise meet the byte at block decode.
pub fn carries_lz4(payload: &[u8]) -> bool {
    payload.first() == Some(&METHOD_TOKENS_LZ4)
}

pub fn carries_coded_model(payload: &[u8]) -> bool {
    matches!(
        payload.first(),
        Some(&METHOD_TOKENS_SPLIT_RANS4_CODED) | Some(&METHOD_TOKENS_SPLIT_RANS4_O2)
    )
}

pub fn encode_block(data: &[u8], p: &FastParams) -> Vec<u8> {
    // One whole fast-lane block encode. Trials count too: that is the point - a block
    // the writer encodes twice for one archive costs two of these.
    crate::stats::bump(crate::stats::Counter::FastBlockEncodes, 1);
    // The method-15 experiment (5.1.1.3): the same lane with a raw token stream in
    // place of the entropy stage. Encoder-side only, and off unless CAT_FAST_LZ4 asks
    // for it, because the feature bit that would make the payload legal in an archive
    // is not part of this revision.
    if p.lz4 || lz4_experiment_on() {
        return encode_lz4_block(data, &Lz4Params::from_fast(p));
    }
    let inner = encode_block_raw(data, p);
    if inner.first() != Some(&METHOD_STORED) {
        return wrap_stage_best(inner, p);
    }
    inner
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
    encode_tokenised_block(&tokenised, data.len(), p)
}

/// Encode an already-tokenised stream, given the length it expands to.
///
/// `filters::words_encode` is the part a caller can hoist: a caller that compares the
/// token form against the plain one needs the token stream anyway, and re-tokenising
/// inside [`encode_block_words`] would run the transform twice. The header is the one
/// `encode_block_words` writes, so the decoder cannot tell the difference.
pub fn encode_tokenised_block(tokenised: &[u8], raw_len: usize, p: &FastParams) -> Vec<u8> {
    encode_tokenised_with(METHOD_TOKENS_WORDS, tokenised, raw_len, p)
}

/// [`encode_tokenised_block`] over a one-byte-code token stream.
pub fn encode_tokenised_block_1b(tokenised: &[u8], raw_len: usize, p: &FastParams) -> Vec<u8> {
    encode_tokenised_with(METHOD_TOKENS_WORDS_1B, tokenised, raw_len, p)
}

fn encode_tokenised_with(method: u8, tokenised: &[u8], raw_len: usize, p: &FastParams) -> Vec<u8> {
    if lz4_experiment_on() {
        return encode_lz4_tokenised(
            tokenised,
            raw_len,
            method == METHOD_TOKENS_WORDS_1B,
            &Lz4Params::from_fast(p),
        );
    }
    let mut out = Vec::with_capacity(tokenised.len() / 2 + 32);
    out.push(method);
    crate::varint::write_varint(&mut out, decoder_mem_bytes(raw_len));
    crate::varint::write_varint(&mut out, tokenised.len() as u64);
    let body_start = out.len();
    // The word-transform methods have no wide variant, and their method byte is what
    // tells the reader whether escapes are legal, so the tokenised paths always run
    // narrow. A caller that asked for `wide` still gets it through `encode_block`;
    // the codec keeps whichever of the two streams is smaller.
    let narrow = FastParams { wide: false, ..*p };
    encode_tokens(tokenised, &narrow, &mut out);
    if out.len() - body_start + 6 >= raw_len {
        return Vec::new();
    }
    wrap_stage_best(out, p)
}

/// The LZ4-class token stream itself, appended to `out`.
fn encode_tokens(data: &[u8], p: &FastParams, out: &mut Vec<u8>) {
    // Both tables hold *positions*, and a block is at most 64 MiB, so `u32` is exact
    // and halves the footprint: `prev` is one entry per input byte, and as `usize` it was
    // eight bytes per input byte - 32 MiB of table touched per 4 MiB block, more memory
    // traffic than the block itself. `u32::MAX` is the same all-ones pattern the `usize`
    // sentinel was, so the fill is still a memset.
    let bits = p.hash_bits.clamp(12, 24);
    // Per-worker tables, refilled per block but allocated once (see `scratch`). The
    // fill is unchanged - the memset was never the cost - while the allocation and
    // its first-touch page faults were: a 1 MiB block ran two of these passes, so
    // 1 MiB of table churn per MiB of input, on every worker of the pool.
    let (mut head, mut prev) = take_token_tables();
    // The chain only ever follows candidates inside `max_offset`, which is 64 KiB, so
    // `prev` is a ring of that size rather than one slot per input byte. As a
    // full-length table it was four bytes per input byte: 32 MiB of table for an 8 MiB
    // block, all of it touched once by the memset and again by the chain walk, out of
    // a working set the block itself does not need. A position `c` can only be reached
    // while `pos - c <= max_offset`, and the slot is only reused at `c + RING`, which is
    // past that window, so the ring answers exactly what the full table answered: the
    // output is byte-identical (`fast_ring_matches_full_table` pins that).
    // A wide configuration needs a ring for the whole window; both sizes are
    // powers of two, so `pos & mask` still addresses the right slot.
    let ring = if p.wide {
        WIDE_MAX_OFFSET + 1
    } else {
        MAX_OFFSET + 1
    };
    let mask = ring - 1;
    let window = p.window();
    crate::scratch::fill(&mut head, 1 << bits, u32::MAX);
    crate::scratch::fill(&mut prev, ring, u32::MAX);
    let mut anchor = 0usize;
    let mut pos = 0usize;
    let limit = data.len();

    while pos + MIN_MATCH <= limit {
        let h = hash4(data, pos, bits);
        // Chain walk: nearest candidate first.
        let mut cand = head[h] as usize;
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        // A far match costs three bytes of offset that a near one does not, so the
        // two are tracked apart and the far one only wins when it is longer by more
        // than those three bytes. Without this the wide parser takes every far match
        // one byte longer than the near one and comes out *larger* than the narrow
        // stream (measured: +4.5 KiB on a 216 KiB block, 11.5 k far matches).
        let mut far_len = 0usize;
        let mut far_dist = 0usize;
        let mut steps = p.depth;
        while cand != u32::MAX as usize && steps > 0 {
            let d = pos - cand;
            // Clamped to the ring's own window: a caller that asked for a longer reach
            // than `MAX_OFFSET` would read slots the ring has already reused, and the
            // stream would decode to something else. No caller does, but the clamp is
            // what makes the ring sound for every `FastParams`.
            if d > window {
                break;
            }
            if data[cand + best_len.min(limit - pos - 1)]
                == data[pos + best_len.min(limit - pos - 1)]
            {
                let max = (limit - pos).min(0xFFFF);
                let l = match_len(data, cand, pos, max);
                if d > MAX_OFFSET {
                    if l > far_len {
                        far_len = l;
                        far_dist = d;
                    }
                } else if l > best_len {
                    best_len = l;
                    best_dist = d;
                    if l >= 0x1000 {
                        break;
                    }
                }
            }
            cand = prev[cand & mask] as usize;
            steps -= 1;
        }

        // Insert this position for future searches.
        prev[pos & mask] = head[h];
        head[h] = pos as u32;

        // The far match has to pay for its three extra offset bytes, so it needs to be
        // strictly longer than the best near one by more than that.
        if far_len > best_len + FAR_ESCAPE_COST {
            best_len = far_len;
            best_dist = far_dist;
        }
        if best_len < MIN_MATCH {
            pos += 1;
            continue;
        }

        // One-step lazy matching: before committing to this match, ask whether the *next*
        // position starts a strictly longer one. Emitting a literal and taking the later
        // match costs one byte of literal context and very often saves several bytes of
        // match, which is the classic cheap parse improvement. The probe is bounded to a
        // few chain steps because it runs on every matched position, and it is skipped for
        // long matches, where the later one can rarely beat this one by enough to pay.
        if best_len < 64 && pos + 1 + MIN_MATCH <= limit {
            let h2 = hash4(data, pos + 1, bits);
            let mut c2 = head[h2] as usize;
            let mut steps2 = 4u32;
            let mut best2 = 0usize;
            while c2 != u32::MAX as usize && steps2 > 0 {
                let d2 = (pos + 1).saturating_sub(c2);
                if d2 == 0 || d2 > window {
                    break;
                }
                if data[c2 + best2.min(limit - (pos + 1) - 1)]
                    == data[pos + 1 + best2.min(limit - (pos + 1) - 1)]
                {
                    let max = (limit - (pos + 1)).min(0xFFFF);
                    let l = match_len(data, c2, pos + 1, max);
                    if l > best2 {
                        best2 = l;
                    }
                }
                c2 = prev[c2 & mask] as usize;
                steps2 -= 1;
            }
            // `> best_len + 1`: taking the later match has to actually shorten the output,
            // and a match that is one byte longer is a wash after the literal.
            if best2 > best_len + 1 {
                pos += 1;
                continue;
            }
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
        if best_dist <= MAX_OFFSET {
            out.extend_from_slice(&(best_dist as u16).to_le_bytes());
        } else {
            // The escape: a zero offset field says the distance is in the three
            // bytes that follow, minus the 64 KiB the narrow field already covers.
            let far = (best_dist - MAX_OFFSET - 1) as u32;
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(&far.to_le_bytes()[..3]);
        }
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
            let hh = hash4(data, i, bits);
            prev[i & mask] = head[hh];
            head[hh] = i as u32;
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
    give_token_tables(head, prev);
}

std::thread_local! {
    /// The token parser's hash head and chain ring, reused across blocks.
    static TOKEN_TABLES: std::cell::RefCell<(Vec<u32>, Vec<u32>)> =
        const { std::cell::RefCell::new((Vec::new(), Vec::new())) };
}

fn take_token_tables() -> (Vec<u32>, Vec<u32>) {
    TOKEN_TABLES.with(|c| {
        let mut c = c.borrow_mut();
        (std::mem::take(&mut c.0), std::mem::take(&mut c.1))
    })
}

fn give_token_tables(head: Vec<u32>, prev: Vec<u32>) {
    TOKEN_TABLES.with(|c| {
        let mut c = c.borrow_mut();
        c.0 = head;
        c.1 = prev;
    });
}

/// Encode with a pre-filter applied (BCJ on code, delta on 16-bit media).
pub fn encode_filtered_block(data: &[u8], p: &FastParams, filter: u8) -> Vec<u8> {
    if filter == crate::filters::FILTER_NONE {
        return encode_block(data, p);
    }
    let filtered = crate::filters::encode(filter, data);
    let mut out = encode_block_raw(&filtered, p);
    if out.first() == Some(&METHOD_STORED) {
        // The filtered bytes did not compress; store the *original* instead and
        // keep the payload a plain stored block.
        let mut stored = Vec::with_capacity(data.len() + 1);
        stored.push(METHOD_STORED);
        stored.extend_from_slice(data);
        return stored;
    }
    // A filtered body is relabelled `METHOD_TOKENS_MEM_FILTERED`, and `decode_inner`
    // derives `wide` from the method byte alone: there is no filtered wide method byte,
    // so a wide token stream under the filtered byte has its escape (a zero offset) read
    // as a narrow offset and the decoder refuses the block - the writer emitting what
    // its own reader could not undo. Refuse at the writer instead.
    //
    // The check belongs *here* and not at the top: the stored branch above writes no
    // token stream at all (`[METHOD_STORED][the original bytes]`), which `decode_block`
    // copies back whatever `p.wide` says, so an incompressible body under a wide profile
    // has a payload the reader accepts. Refusing it there refused a body this function
    // used to write correctly.
    assert!(
        !p.wide,
        "there is no filtered wide method byte: a filtered body is coded narrow"
    );
    // Rewrite the leading method byte and splice in the filter id; the declared
    // memory stays right behind it.
    out[0] = METHOD_TOKENS_MEM_FILTERED;
    out.insert(1, filter);
    wrap_stage_best(out, p)
}

pub fn decode_block(payload: &[u8], out: &mut Vec<u8>, expected_len: usize) -> Result<()> {
    let start = out.len();
    let res = decode_inner(payload, out, expected_len);
    if res.is_err() {
        out.truncate(start);
    }
    res
}

/// Decode one payload into a buffer the caller already owns and reuses.
///
/// Safe Rust cannot hand out uninitialised bytes, so a block decoded into a fresh
/// `Vec` pays a zero-fill of the whole block before the token loop writes a byte
/// (`m15_decode_tokens`: `out.resize(base + cap, 0)`), on top of the fresh
/// allocation that then page-faults on first touch. A *reader* has no reason to
/// pay either: the buffer it decodes block `n` into already holds block `n-1`, so
/// it is initialised and committed, and the only bytes past the block's end that
/// anything writes are the [`M15_SLACK`] a wide copy runs into - bytes that are
/// never read back. `out` is that buffer, `expected_len` is the block, and
/// [`fills_in_place`] is the question a caller asks before it lends one.
///
/// Only the stream this function can prove is the bare token grammar takes that
/// route: method 15 with a flags byte of exactly zero, i.e. no word transform and
/// no bit `m15_decode_stream` would refuse. Every other method - and every method
/// this lane ships elsewhere (13, 14) - is decoded by [`decode_at`] into a `Vec`
/// and copied, which is what the callers that hand this function a fresh buffer
/// did anyway. The bytes a payload decodes to, and the errors it is refused with,
/// are the same on both routes.
pub fn decode_block_in_place(payload: &[u8], out: &mut [u8], expected_len: usize) -> Result<()> {
    if fills_in_place(payload) {
        return m15_decode_tokens_at::<M15_LZ4, true, M15_LOOP_SHIPPED>(
            &payload[2..],
            out,
            expected_len,
        );
    }
    let mut tmp = Vec::with_capacity(expected_len);
    decode_at(payload, &mut tmp, expected_len, 0)?;
    let dst = out.get_mut(..expected_len).ok_or(Error::Truncated)?;
    dst.copy_from_slice(&tmp);
    Ok(())
}

/// Will [`decode_block_in_place`] fill the caller's buffer in place?
///
/// Method 15 with a flags byte of exactly zero: no word transform, and no bit
/// `m15_decode_stream` would refuse. A caller with a recycled buffer asks this
/// *before* it lends one, so a payload that would have to go through a `Vec` keeps
/// exactly the allocation it had - and the reader and the decoder cannot disagree
/// about which streams take the in-place route, because there is one answer.
pub fn fills_in_place(payload: &[u8]) -> bool {
    payload.first() == Some(&METHOD_TOKENS_LZ4) && payload.get(1) == Some(&0u8)
}

/// The method-15 token loop, over a destination the caller already owns.
///
/// The sibling of [`m15_decode_tokens`] for a buffer that is `token_len +
/// M15_SLACK` bytes long *before* the call: the loop's whole precondition is that
/// every store it makes lands below that, and `m15_token_loop` is the same code
/// either way. Nothing is zeroed and nothing is truncated, because the caller -
/// not a `Vec`'s length - is what says where the block ends.
#[inline]
fn m15_decode_tokens_at<const G: u8, const TIER: bool, const V: u32>(
    ts: &[u8],
    out: &mut [u8],
    token_len: usize,
) -> Result<()> {
    let cap = token_len.checked_add(M15_SLACK).ok_or(Error::Truncated)?;
    let dst = out.get_mut(..cap).ok_or(Error::Truncated)?;
    m15_token_loop::<G, TIER, V>(ts, dst, token_len)
}

/// Which shape of the token loop each instantiation ships. Constants, so the probe and the
/// decoder cannot disagree about what is shipped and a measurement build flips one place.
/// See [`decode_tokens`] for the shapes and the earlier notes for the
/// table they were chosen from.
///
/// They differ on purpose. The empty-run tier (bit 0) with the register-held length (bit 1)
/// is shape 3, and it is a win on **every** corpus in the narrow instantiation - that is the
/// one a `fast` archive carries, because `FastParams::fast()` is `wide: false`. In the wide
/// instantiation the tier prefers shape 11 (the general path on the register too), which is
/// faster than shape 3 on three corpora and **2.7 % slower on json**, so the wide
/// instantiation keeps the round-8 loop: a lane the format supports is not worth a
/// corpus-sized regression for gains on three others.
const LOOP_SHAPE_NARROW: u8 = 3;
const LOOP_SHAPE_WIDE: u8 = 0;

/// The token loop itself, instantiated twice: `WIDE` is a compile-time constant, so
/// the narrow reader compiles to exactly the loop it had before the distance escape
/// existed, with no per-match branch. Measured on `catzip test` over enwik8 (100 MB,
/// 24 threads): the branchy version decoded 6.0-6.9 % slower than the pinned binary
/// even on archives with no escape in them, which the objective forbids. `inline`
/// matters: without it the narrow instantiation is a call around the hot loop and
/// measured 4 % slower than the pre-escape decoder.
///
/// `SHAPE` is the second compile-time axis: an earlier sweep measured that 71 % of enwik8's tokens
/// carry an empty literal run and no extension byte, and that the loop costs 11-14 ns per
/// token on every corpus whatever it moves - so the shape of the dispatch, not the bytes,
/// is what is left. It is a bitmask of compile-time constants, so each bit is dead code
/// where it is clear, and no shape costs a branch it did not already have. The whole
/// mechanism is measurement scaffolding: the two `LOOP_SHAPE_*` constants pick one shape per
/// instantiation and the rest are never instantiated, which is why the shipped build carries
/// exactly two loops - shape 3 for the narrow lane a `fast` archive carries, and the round-8
/// shape 0 for the wide one.
///
/// * bit 0 - a tier for the empty-literal-run token (`token < 15` is exactly "literal
///   nibble 0, match nibble below 15"): three contiguous bytes of `body` behind one bounds
///   test, with every other token going to the general path.
/// * bit 1 - the produced length held in a register across the tier instead of reloaded
///   from the `Vec` header for each of the three checks that want it. Needs bit 0.
/// * bit 2 - the match-length extension's common case (a single byte below 255) read
///   straight-line instead of as the first iteration of a loop.
/// * bit 3 - the general path holds the produced length in a register too, advancing it by
///   the exact sum of the two appends. (Bit 2 is *not* implied by bit 3: bit 2 without the
///   register is `4`, and with it `12`.)
///
/// Shapes measured: 0, 1, 3, 4, 7, 8, 11, 12. the earlier notes has the
/// table, the controls and the two shapes that lost. `decode_token_stream_shape_into` (behind
/// `token-ablate`) instantiates every one of them, which is how the probe times the shipped
/// loop rather than a copy of it.
#[inline]
fn decode_tokens<const WIDE: bool, const SHAPE: u8>(
    body: &[u8],
    out: &mut Vec<u8>,
    start: usize,
    token_len: usize,
) -> Result<()> {
    // Bit 1: bytes this loop has produced, i.e. `out.len() - start` as the tier believes
    // it. The tier advances it on every token it takes, and the general path resynchronises
    // it from the `Vec` at the end of every token it takes, so it can never drift - and it
    // is only ever allowed to be *behind*, never ahead, because every tier test is
    // one-sided: a stale-low value rejects a token the tier could have taken, and a
    // stale-high one would take a token it must not.
    // Bit 3 makes the register authoritative for the general path as well, so whenever
    // either bit is set the tier must read and advance the same register or the two
    // paths would disagree about how much of the block has been produced.
    let reg: bool = SHAPE & 2 != 0 || SHAPE & 8 != 0;
    let mut olen = 0usize;
    let mut ip = 0usize;
    loop {
        if SHAPE & 1 != 0 {
            // ---- the empty-literal-run tier, 71 % of enwik8's tokens -----------------
            // `token < 15` is the exact condition (an earlier sweep, §1.2): the high nibble is the
            // literal length, so it is 0, and the low nibble is the match length, below
            // 15 - no literal run, no extension byte on either nibble. Such a token is
            // three contiguous bytes of `body`, so one test of `ip + 3` replaces the
            // token read's bound, the literal-run bound and the two offset reads'.
            // Everything the tier cannot prove exactly - the distance escape, an offset
            // past the block, a block that ends here, any budget this token would break -
            // falls through to the general path, which produces the same error or the same
            // bytes it would have produced for shape 0.
            if ip + 3 <= body.len() {
                let token = body[ip];
                if token < 15 {
                    let off = body[ip + 1] as usize | (body[ip + 2] as usize) << 8;
                    let len = token as usize + MIN_MATCH;
                    let produced = if reg { olen } else { out.len() - start };
                    // `off != 0` is required of both instantiations, not just the wide one:
                    // in the narrow stream a zero offset is corruption, and falling through
                    // to the general path is what returns the same `Corrupt` the round-8
                    // loop returns. In the wide stream it is the escape, and the general
                    // path is where the three escape bytes are read.
                    if off != 0 && off <= produced && produced + len <= token_len {
                        let pattern = out.len() - off;
                        if off >= len {
                            out.extend_from_within(pattern..pattern + len);
                        } else {
                            crate::lz::copy_match(out, off, len);
                        }
                        if reg {
                            olen = produced + len;
                        }
                        ip += 3;
                        continue;
                    }
                }
            }
        }
        // Bit 3: the general path reads the produced length from the register as well.
        // `g0` is the block's produced length at the top of this token, so every check
        // below is the same comparison against the same quantity it was before - only the
        // reload from the `Vec` header is gone, and it is replaced at the end of the token
        // by the exact sum of the two appends.
        let g0 = if reg { olen } else { out.len() - start };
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
        if g0 + lit_len > token_len {
            return Err(Error::OutputOverrun {
                expected: token_len,
                actual: out.len() - start + lit_len,
            });
        }
        if lit_len != 0 {
            out.extend_from_slice(&body[ip..ip + lit_len]);
        }
        ip += lit_len;
        // A token with no following offset ends the block (LZ4 convention).
        if ip >= body.len() {
            break;
        }
        let lo = *body.get(ip).ok_or(Error::Truncated)? as usize;
        let hi = *body.get(ip + 1).ok_or(Error::Truncated)? as usize;
        ip += 2;
        let mut offset = lo | (hi << 8);
        if WIDE && offset == 0 {
            // The escape the encoder writes for a distance past 64 KiB.
            let b = body.get(ip..ip + 3).ok_or(Error::Truncated)?;
            offset =
                MAX_OFFSET + 1 + (b[0] as usize | (b[1] as usize) << 8 | (b[2] as usize) << 16);
            ip += 3;
        }
        // `g0 + lit_len` is the block's produced length here, whichever path filled `g0`:
        // the literal run has already been appended. Same quantity, one register.
        if offset == 0 || offset > g0 + lit_len {
            return Err(Error::Corrupt("fast codec offset out of range"));
        }
        let mut match_len = (token & 0x0F) as usize;
        if match_len == 15 {
            if SHAPE & 4 != 0 {
                // A token whose match nibble is 15 carries at least one extension byte, and
                // in almost every such token it carries exactly one: 34,766 of enwik8's
                // 984,079 tokens, 47 % of json's. Read it straight-line and enter the loop
                // only when it says another byte follows, so the common case is one load,
                // one bounds test and one compare instead of a loop header's worth of each.
                let b = *body.get(ip).ok_or(Error::Truncated)?;
                ip += 1;
                match_len += b as usize;
                if b == 255 {
                    loop {
                        let b = *body.get(ip).ok_or(Error::Truncated)?;
                        ip += 1;
                        match_len += b as usize;
                        if b != 255 {
                            break;
                        }
                    }
                }
            } else {
                loop {
                    let b = *body.get(ip).ok_or(Error::Truncated)?;
                    ip += 1;
                    match_len += b as usize;
                    if b != 255 {
                        break;
                    }
                }
            }
        }
        let len = match_len + MIN_MATCH;
        if g0 + lit_len + len > token_len {
            return Err(Error::OutputOverrun {
                expected: token_len,
                actual: out.len() - start + len,
            });
        }
        // One `memcpy`-style copy instead of a byte loop: the same change in the
        // LZ lane took its match copy from 43 MB/s to the speed of `memcpy`, and it
        // is the whole cost of decoding a token stream. `copy_match` doubles the
        // available pattern for overlapping matches, so a distance-1 run costs
        // log2(len) copies rather than `len`.
        if offset >= len {
            // The common case: the pattern does not overlap the match, so one copy
            // is the whole match. `copy_match` chunks the overlap case.
            let pattern = start + g0 + lit_len - offset;
            out.extend_from_within(pattern..pattern + len);
        } else {
            crate::lz::copy_match(out, offset, len);
        }
        // Bit 3: this token appended exactly `lit_len` and then `len` bytes, so the
        // register is advanced by the sum instead of reloaded from the `Vec`.
        // Bit 1 without bit 3: the reload is one load per general token, not per tier
        // token, so the 71 % of tokens the tier takes straight through never pay it.
        if SHAPE & 8 != 0 {
            olen = g0 + lit_len + len;
        } else if reg {
            olen = out.len() - start;
        }
    }
    if out.len() - start != token_len {
        return Err(Error::LengthMismatch {
            expected: token_len,
            actual: out.len() - start,
        });
    }
    Ok(())
}

/// `#[doc(hidden)]` seam for a measurement probe: the token loop is 22-31 % of a method-9/13/14
/// block, and an earlier sweep showed the merge walk had to be given a name the probe can call
/// before its price could be trusted - a probe that times its own copy of a stage prices
/// the copy (the earlier notes §1.1). This is that name for the loop.
///
/// It is the sequence `decode_at` runs for a token stream and nothing else: the same
/// `reserve_exact`, the same `expected_len > 0` guard, the same two instantiations of
/// [`decode_tokens`]. `body` is the token stream behind its own prefix, `expected_len` the
/// block length `decode_at` passes down as `token_len` (never the stream's own length).
///
/// Nothing about the stream this writes depends on the seam, and every caller inside the
/// crate is unchanged.
#[doc(hidden)]
pub fn decode_token_stream_into(
    body: &[u8],
    out: &mut Vec<u8>,
    expected_len: usize,
    wide: bool,
) -> Result<()> {
    let start = out.len();
    out.reserve_exact(expected_len.min(64 << 20));
    if expected_len > 0 {
        if wide {
            decode_tokens::<true, LOOP_SHAPE_WIDE>(body, out, start, expected_len)?;
        } else {
            decode_tokens::<false, LOOP_SHAPE_NARROW>(body, out, start, expected_len)?;
        }
    }
    Ok(())
}

/// The same seam over every loop shape at once, for an A/B inside one process.
///
/// `feature = "token-ablate"` only, and never a shipped build: it exists so that two
/// shapes of [`decode_tokens`] can be timed against each other on the same input, in the
/// same process, alternating - which is the only way this box resolves a 2 % difference
/// (a measurement probe does the same for the CM bit loop, and an earlier sweep for the prefetch).
/// The shape is chosen outside the loop, so the row is the loop and not a selector.
#[cfg(feature = "token-ablate")]
#[doc(hidden)]
pub fn decode_token_stream_shape_into(
    body: &[u8],
    out: &mut Vec<u8>,
    expected_len: usize,
    wide: bool,
    shape: u8,
) -> Result<()> {
    macro_rules! run {
        ($w:literal, $s:literal) => {{
            let start = out.len();
            out.reserve_exact(expected_len.min(64 << 20));
            if expected_len > 0 {
                decode_tokens::<$w, $s>(body, out, start, expected_len)?;
            }
            Ok(())
        }};
    }
    match (wide, shape) {
        (true, 0) => run!(true, 0),
        (true, 1) => run!(true, 1),
        (true, 3) => run!(true, 3),
        (true, 4) => run!(true, 4),
        (true, 7) => run!(true, 7),
        (true, 8) => run!(true, 8),
        (true, 11) => run!(true, 11),
        (true, 12) => run!(true, 12),
        (false, 0) => run!(false, 0),
        (false, 1) => run!(false, 1),
        (false, 3) => run!(false, 3),
        (false, 4) => run!(false, 4),
        (false, 7) => run!(false, 7),
        (false, 8) => run!(false, 8),
        (false, 11) => run!(false, 11),
        (false, 12) => run!(false, 12),
        _ => Err(Error::Corrupt("unknown token loop shape")),
    }
}

fn decode_inner(payload: &[u8], out: &mut Vec<u8>, expected_len: usize) -> Result<()> {
    decode_at(payload, out, expected_len, 0)
}

/// Decode one payload, `depth` wrappers deep.
///
/// Every stage wrapper carries another payload of this same table, so the decoder is
/// naturally recursive - and unboundedly so: method 12 copies its prefix verbatim
/// into the inner stream, so a 1 MiB block nests ~25 000 frames and overflows the
/// stack, which aborts the process instead of returning an error. The encoder ever
/// writes one wrapper, so one is the limit (`lz::decode_inner` bounds its own
/// word-wrapper the same way).
fn decode_at(payload: &[u8], out: &mut Vec<u8>, expected_len: usize, depth: u32) -> Result<()> {
    let start = out.len();
    let method = *payload.first().ok_or(Error::Truncated)?;
    if depth >= 1
        && matches!(
            method,
            METHOD_TOKENS_HUFF
                | METHOD_TOKENS_RANS
                | METHOD_TOKENS_RANS4
                | METHOD_TOKENS_SPLIT_RANS4
                | METHOD_TOKENS_SPLIT_RANS4_CODED
                | METHOD_TOKENS_SPLIT_RANS4_O2
        )
    {
        return Err(Error::Corrupt("nested entropy wrapper payload"));
    }
    if method == METHOD_TOKENS_HUFF {
        let mut inner = Vec::new();
        crate::huff::decode(&payload[1..], &mut inner, expected_len)?;
        return decode_at(&inner, out, expected_len, depth + 1);
    }
    if matches!(
        method,
        METHOD_TOKENS_SPLIT_RANS4 | METHOD_TOKENS_SPLIT_RANS4_CODED | METHOD_TOKENS_SPLIT_RANS4_O2
    ) {
        let mut at = 1usize;
        let prefix_len = crate::varint::read_varint(payload, &mut at)? as usize;
        let prefix_end = at.checked_add(prefix_len).ok_or(Error::Truncated)?;
        let prefix = payload.get(at..prefix_end).ok_or(Error::Truncated)?;
        let mut st = Vec::new();
        let mut lit = Vec::new();
        let body = &payload[prefix_end..];
        match method {
            METHOD_TOKENS_SPLIT_RANS4 => {
                crate::rans::decode4_pair(body, &mut st, &mut lit, expected_len)?
            }
            METHOD_TOKENS_SPLIT_RANS4_CODED => {
                crate::rans::decode4_pair_coded(body, &mut st, &mut lit, expected_len)?
            }
            // Method 14 carries three literal rules; the context count byte says which.
            // The count is self-describing, so a build that does not know 57 refuses the
            // payload here (`unsupported context count`) instead of misreading it.
            _ => match body.first() {
                Some(&24) => {
                    crate::rans::decode4_pair_state(body, &mut st, &mut lit, expected_len)?
                }
                Some(&33) => {
                    crate::rans::decode4_pair_gram8(body, &mut st, &mut lit, expected_len)?
                }
                Some(&25) => {
                    crate::rans::decode4_pair_gram9_state(body, &mut st, &mut lit, expected_len)?
                }
                Some(&41) => {
                    crate::rans::decode4_pair_gram9(body, &mut st, &mut lit, expected_len)?
                }
                Some(&48) => {
                    crate::rans::decode4_pair_gram16(body, &mut st, &mut lit, expected_len)?
                }
                Some(&57) => crate::rans::decode4_pair_gram(body, &mut st, &mut lit, expected_len)?,
                _ => crate::rans::decode4_pair_o2(body, &mut st, &mut lit, expected_len)?,
            },
        }
        // One buffer, written once: the prefix, then the token stream rebuilt straight
        // behind it.
        let mut inner = Vec::with_capacity(prefix.len() + st.len() + lit.len());
        inner.extend_from_slice(prefix);
        if !merge_token_stream_into(&st, &lit, &mut inner) {
            return Err(Error::Corrupt("fast split stream malformed"));
        }
        return decode_at(&inner, out, expected_len, depth + 1);
    }
    if method == METHOD_TOKENS_RANS4 {
        let mut inner = Vec::new();
        crate::rans::decode4(&payload[1..], &mut inner, expected_len)?;
        return decode_at(&inner, out, expected_len, depth + 1);
    }
    if method == METHOD_TOKENS_RANS {
        // Expand the stage, then decode the inner stream it carries. Depth is one:
        // the wrapper is only ever applied to a stream that is not itself wrapped.
        let mut inner = Vec::new();
        crate::rans::decode(&payload[1..], &mut inner, expected_len)?;
        return decode_at(&inner, out, expected_len, depth + 1);
    }
    let mut body = &payload[1..];
    if method == METHOD_TOKENS_LZ4 {
        // Terminal: the token stream is a flags byte, an optional tokenised length and
        // the tokens, so there is no inner payload a stage wrapper could carry (5.1.1.3).
        if depth >= 1 {
            return Err(Error::Corrupt("method 15 inside a stage wrapper"));
        }
        return m15_decode::<M15_LZ4>(body, out, expected_len);
    }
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
    let filter = if method == METHOD_TOKENS_WORDS || method == METHOD_TOKENS_WORDS_1B {
        crate::filters::FILTER_NONE
    } else if method == METHOD_TOKENS_FILTERED || method == METHOD_TOKENS_MEM_FILTERED {
        let f = *body.first().ok_or(Error::Truncated)?;
        body = &body[1..];
        if !crate::filters::is_in_place(f) {
            return Err(Error::Corrupt("unknown filter id"));
        }
        f
    } else if method == METHOD_TOKENS
        || method == METHOD_TOKENS_MEM
        || method == METHOD_TOKENS_WIDE_MEM
    {
        crate::filters::FILTER_NONE
    } else {
        return Err(Error::Corrupt("unknown fast method byte"));
    };
    if method == METHOD_TOKENS_MEM
        || method == METHOD_TOKENS_MEM_FILTERED
        || method == METHOD_TOKENS_WORDS
        || method == METHOD_TOKENS_WORDS_1B
        || method == METHOD_TOKENS_WIDE_MEM
    {
        // Declared decoder memory: the decoder allocates from `expected_len`, so
        // the value is informational here; it is still validated as a varint so a
        // malformed stream is rejected as truncated rather than half-parsed.
        let mut hpos = 0usize;
        crate::varint::read_varint(body, &mut hpos)?;
        body = &body[hpos..];
    }
    if method == METHOD_TOKENS_WORDS || method == METHOD_TOKENS_WORDS_1B {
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
    // The distance escape exists only in the wide stream, so the branch below is a
    // constant for every other method and the narrow decoder costs one compare.
    let wide = method == METHOD_TOKENS_WIDE_MEM;
    out.reserve_exact(expected_len.min(64 << 20));
    if expected_len > 0 {
        if wide {
            decode_tokens::<true, LOOP_SHAPE_WIDE>(body, out, start, token_len)?;
        } else {
            decode_tokens::<false, LOOP_SHAPE_NARROW>(body, out, start, token_len)?;
        }
        if filter != crate::filters::FILTER_NONE {
            crate::filters::decode(filter, &mut out[start..]);
        }
        if words_len.is_some() {
            let decoded = if method == METHOD_TOKENS_WORDS_1B {
                crate::filters::words_decode_1b(&out[start..])
            } else {
                crate::filters::words_decode(&out[start..])
            };
            let plain = match decoded {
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

// ===========================================================================
// Method 15: the LZ4-class token stream (§5.1.1.3)
// ===========================================================================
//
// A second, leaner token grammar beside methods 1/3/9. The lane already has the LZ4
// block *shape* - a token byte, 255-chained length extensions, a two-byte offset - but
// its payloads are wrapped in an entropy stage (`fast` carries method 13/14 today) and
// its parser walks a depth-32 chain with lazy matching. Both are ratio decisions.
//
// Method 15 is the speed end of the same lane: one 4-byte hash table with no chain, a
// skip-ahead over runs that keep missing, and a payload that is nothing but the token
// stream - so decode is one pointer loop with no stage to expand, no per-token
// allocation and no iterator above it. Everything the grammar spends is spent per
// *token*, never per byte.

/// Method 15's method byte (§5.1.1.3): `[flags][?uvar tokenised_len][tokens]`.
pub const METHOD_TOKENS_LZ4: u8 = 15;

/// Grammar instantiations. Only [`M15_LZ4`] is reachable through the method byte; the
/// other two exist so a measurement probe can put a number on the grammar the
/// id could have had, and no shipped payload can carry them.
pub const M15_LZ4: u8 = 0;
pub const M15_LIT5: u8 = 1;
pub const M15_WIDE: u8 = 2;

/// The stream is a word-transform token stream: what the tokens produce is
/// `filters::words_encode`'s output and is expanded to the block.
const M15_FLAG_WORD: u8 = 1 << 0;
/// Which of the two word alphabets produced it (methods 5 and 6 carry the same pair).
const M15_FLAG_WORD_1B: u8 = 1 << 1;

/// Shortest match the grammar can express. Four, because the encoder hashes four
/// bytes: a three-byte match would have to be found by a three-byte hash and would
/// cost the same as a four-byte one.
const M15_MIN_MATCH: usize = 4;

/// LZ4's `MFLIMIT`: no match may *start* this close to the end of the block, which is
/// what leaves every stream a final literal run (§5.1.1.3).
const M15_MFLIMIT: usize = 12;

/// LZ4's `LASTLITERALS`: no match may consume the last five bytes. Together with
/// `MFLIMIT` this is what makes the length of a decoder's wide copy bounded.
const M15_LASTLITERALS: usize = 5;

/// How far past the end of the block the decoder may write. A wide copy moves a whole
/// 32-byte word, so the last literal run and the last match of a block touch this much
/// past their own end; the buffer is truncated to the exact length before the block is
/// handed back, so those bytes are never observed.
///
/// Public because a caller that owns the buffer has to size it: [`decode_block_in_place`]
/// requires `expected_len + M15_SLACK` bytes for exactly this reason.
pub const M15_SLACK: usize = 32;

/// Encoder knobs. Every one of them changes which matches are found, never how a
/// payload decodes - the grammar is the method byte.
#[derive(Debug, Clone, Copy)]
pub struct Lz4Params {
    /// Hash buckets as a power of two. Encoder-only: the reader never learns it.
    pub hash_bits: u32,
    /// LZ4's `acceleration`: the search advances `misses >> 6` positions per step once
    /// it starts missing, so an incompressible run is walked at a stride instead of
    /// probed at every byte. 1 is LZ4's own default.
    pub accel: u32,
    /// Positions inserted per match: 0 is LZ4's own choice (insert only at probe
    /// positions), 1 inserts every covered position, 4 every fourth.
    pub insert_step: u32,
    /// Look one position ahead before committing to a match (encoder-only).
    pub lazy: bool,
}

impl Lz4Params {
    /// The method-15 lane as one profile asks for it: LZ4's own effort, with the hash
    /// table sized by the caller instead of by the constant.
    ///
    /// `FastParams::hash_bits` is what `codec::fastest_params` computes for the block
    /// (`FASTEST_HASH_BITS`, scaled down for small blocks) and what `--hash-bits` sets.
    /// Until this existed the m15 encoder built itself from [`Lz4Params::lz4`] and never
    /// read it, so the profile's own width was dead and `--hash-bits` did nothing at
    /// `fastest` - a defect three rounds' measurements recorded and none fixed. The width
    /// is encoder-only: the reader never learns it, so the payload decodes the same either
    /// way and only which matches are found moves.
    pub fn from_fast(p: &FastParams) -> Self {
        Self {
            hash_bits: p.hash_bits,
            ..Self::lz4()
        }
    }

    /// The shipped configuration: LZ4's own effort, one table, no chain.
    pub fn lz4() -> Self {
        Self {
            hash_bits: 16,
            accel: 1,
            insert_step: 0,
            lazy: false,
        }
    }
}

/// Is the method-15 experiment switched on? `CAT_FAST_LZ4=1` makes the `fast` lane's
/// token candidate a method-15 stream. It is an environment switch and not a flag
/// because the format side of this revision - the feature bit and the writer wiring -
/// is deliberately not part of it (§5.1.1.3, §7): a build that emits method 15 without
/// declaring it writes an archive no reader is promised anything about, which is fine
/// for a measurement and not fine for a user.
fn lz4_experiment_on() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| match std::env::var("CAT_FAST_LZ4") {
        Ok(v) => !v.is_empty() && v != "0",
        Err(_) => false,
    })
}

#[inline]
fn m15_u32(data: &[u8], i: usize) -> u32 {
    debug_assert!(i + 4 <= data.len());
    let s = &data[i..i + 4];
    u32::from_le_bytes([s[0], s[1], s[2], s[3]])
}

#[inline]
fn m15_hash(v: u32, bits: u32) -> usize {
    // The multiplicative hash LZ4 uses for its 4-byte table: one multiply, one shift,
    // and the low bits of a word are the ones a text or code stream repeats.
    (v.wrapping_mul(0x9E37_79B1) >> (32 - bits)) as usize
}

/// The match length past the four bytes the hash proved, capped at `matchlimit`.
///
/// [`crate::lz::common_prefix_from`] answers "how long do these two runs agree" with a
/// 32-byte first round and a four-way unrolled test. That is the right shape for the LZ
/// lanes' long matches and the wrong one here: on `json` 62 % of method 15's matches end
/// below 16 bytes and 22 % are exactly four, so the wide round spends six loads the answer
/// cannot use and its single test resolves a length the data rarely has. Asked as plain
/// eight-byte rounds - one load a side, one xor, one `tzcnt`, one test - the same exact
/// answer costs the block 2.9 % (`csv`) to 8.4 % (`json`) less to reach
/// (a measurement probe, per-block minima paired against a frozen copy of the previous
/// encoder over 21 reps), and the component probe prices one extension call at 15-16 % of
/// `json`'s whole encode (a measurement probe, the `dupext` arm).
///
/// Unrolling it *wider* is worse, not better: sixteen bytes a round is 4-8 points behind
/// this one on `json` and `csv` (level on `binaries`), because the branch it saves is the
/// one that matters and the loads it saves are the ones the prefetcher already had.
/// Two-stage shapes (`ext8`: one `u64` a side, then the wide ladder) are also behind,
/// because the test between the stages splits near 50/50 on text and mispredicts.
///
/// The answer is exactly `common_prefix_from`'s at the same offset - an 8-byte compare is
/// that function's own inner round - so no token stream can move, and
/// `tests::m15_extend_agrees_with_the_generic_prefix` pins it over every length and every
/// offset.
#[inline]
fn m15_extend(data: &[u8], start: usize, m: usize, matchlimit: usize) -> usize {
    let max = matchlimit - start - M15_MIN_MATCH;
    let x = &data[start + M15_MIN_MATCH..];
    let y = &data[m + M15_MIN_MATCH..];
    let mut n = 0usize;
    while n + 8 <= max {
        let d = u64::from_le_bytes(x[n..n + 8].try_into().unwrap())
            ^ u64::from_le_bytes(y[n..n + 8].try_into().unwrap());
        if d != 0 {
            return n + (d.trailing_zeros() >> 3) as usize;
        }
        n += 8;
    }
    while n < max && x[n] == y[n] {
        n += 1;
    }
    n
}

std::thread_local! {
    /// The parser's one hash table, reused across blocks per worker.
    static LZ4_TABLE: std::cell::RefCell<Vec<u32>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn take_lz4_table() -> Vec<u32> {
    LZ4_TABLE.with(|c| std::mem::take(&mut *c.borrow_mut()))
}

fn give_lz4_table(v: Vec<u32>) {
    LZ4_TABLE.with(|c| *c.borrow_mut() = v);
}

/// Append the 255-chained extension of a length whose escape value has already been
/// subtracted, which is what both nibbles of the token use.
#[inline]
fn m15_put_len(out: &mut Vec<u8>, mut rem: usize) {
    while rem >= 255 {
        out.push(255);
        rem -= 255;
    }
    out.push(rem as u8);
}

/// Encode `data` as a method-15 payload.
///
/// `[15][flags = 0][tokens]` for the plain form. A body shorter than the block is not
/// produced: the caller stores the block instead (method 0), exactly as the lane's other
/// methods do.
///
/// The parse is LZ4's own effort: one probe per position, insert only at probe positions,
/// and no lazy pass unless the caller asks. The table width is the caller's too:
/// [`Lz4Params::lz4`] keeps 2^16, which is what every band and grammar probe in this tree
/// is measured at, and a profile that sizes the width for itself passes its own through
/// [`Lz4Params::from_fast`].
///
/// An earlier sweep priced the width as a *flip* - "+8 % on `binaries` and +10.7 % on
/// `canterbury` but four points slower on `json`" - and left 2^16 with the archives
/// byte-identical, recording that `codec::fastest_params`' `hash_bits` reached nothing.
/// An earlier sweep measured it again on eight corpora, arms rotating, per-block minima
/// (a measurement probe): 2^15 is **+2.3 to +12.7 % of pack on six of the eight**
/// for **+0.08 to +0.31 % of payload**, and `json`'s regression is not there (+2.3 %
/// against a ±3 % floor). The width is not a flip; the wiring that had never existed is
/// what `fastest` now uses, and the earlier notes has both tables.
pub fn encode_lz4_block(data: &[u8], p: &Lz4Params) -> Vec<u8> {
    encode_lz4_with::<M15_LZ4>(data, p)
}

fn encode_lz4_with<const G: u8>(data: &[u8], p: &Lz4Params) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() / 2 + 32);
    out.push(METHOD_TOKENS_LZ4);
    out.push(0);
    m15_encode_tokens::<G>(data, p, &mut out);
    if out.len() >= data.len() + 1 {
        let mut stored = Vec::with_capacity(data.len() + 1);
        stored.push(METHOD_STORED);
        stored.extend_from_slice(data);
        return stored;
    }
    out
}

/// The same block encode, reporting the one outcome its only caller cannot use: the
/// payload was not shorter than the block, so the block will be stored (`None`), and the
/// stream that lost is dropped instead of being wrapped.
///
/// [`encode_lz4_with`] answers that case with `[METHOD_STORED] + data`, a fresh
/// `data.len() + 1` allocation and a copy of the whole block, so that a *reader* can tell
/// the two forms apart. `fastest` does not need the distinction: its arm compares
/// `payload.len() + 1` against `data.len()` and stores the block itself
/// (`codec::Encoded::stored`, no copy at all), so that second buffer is written and then
/// dropped - on a 1 MiB block that allocates and copies a megabyte to decide a comparison
/// one subtraction would settle. Measured on 60 blocks of 1 MiB of incompressible data:
/// 464 MB/s through `encode_block`, 1117 MB/s through this function, 1983 MB/s for the
/// parse alone (the earlier notes). Storing an incompressible block
/// therefore cost more in the payload nobody read than in the coding the profile is named
/// for - and the sampler that was supposed to skip that coding would have had to pay a
/// trial half as expensive as what it saved.
///
/// The verdict is the caller's, not the encoder's: `None` means exactly the condition
/// `fastest` already applies (`len + 1 >= data.len()`), so every archive is byte-identical
/// to what `encode_block` produced for the same block. Any other profile still needs the
/// wrapped form and keeps using [`encode_block`].
pub fn encode_block_stored(data: &[u8], p: &FastParams) -> Option<Vec<u8>> {
    if p.lz4 || lz4_experiment_on() {
        crate::stats::bump(crate::stats::Counter::FastBlockEncodes, 1);
        // The parse is `encode_block`'s parse: same lane, and the same parameters, which
        // now come from the profile (`Lz4Params::from_fast`) instead of a constant.
        let mut out = Vec::with_capacity(data.len() / 2 + 32);
        out.push(METHOD_TOKENS_LZ4);
        out.push(0);
        m15_encode_tokens::<M15_LZ4>(data, &Lz4Params::from_fast(p), &mut out);
        // `out.len() + 1 >= data.len()` is the arm's test, and it is one byte stricter
        // than the encoder's own (`out.len() >= data.len() + 1`): a stream that saves
        // exactly one byte still stores, because the block header costs two.
        if out.len() + 1 >= data.len() {
            return None;
        }
        return Some(out);
    }
    // Not the method-15 lane: keep the old answer and the old rounding, and ask the same
    // question the arm asks.
    let v = encode_block(data, p);
    if v.len() + 1 >= data.len() {
        None
    } else {
        Some(v)
    }
}

/// Encode an already-tokenised word stream as a method-15 payload: the word transform
/// is a *pre-transform*, so its output is what the tokens describe and the flags byte
/// says a reader must expand it.
pub fn encode_lz4_tokenised(
    tokenised: &[u8],
    raw_len: usize,
    one_byte: bool,
    p: &Lz4Params,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(tokenised.len() / 2 + 32);
    out.push(METHOD_TOKENS_LZ4);
    out.push(if one_byte {
        M15_FLAG_WORD | M15_FLAG_WORD_1B
    } else {
        M15_FLAG_WORD
    });
    crate::varint::write_varint(&mut out, tokenised.len() as u64);
    m15_encode_tokens::<M15_LZ4>(tokenised, p, &mut out);
    if out.len() >= raw_len {
        return Vec::new();
    }
    out
}

/// The token stream itself: `[token][lit-ext][literals][offset u16 le][match-ext]` with
/// the last sequence carrying literals only, which is what ends the stream.
fn m15_encode_tokens<const G: u8>(data: &[u8], p: &Lz4Params, out: &mut Vec<u8>) {
    // The four grammar constants. `G` is a compile-time value, so each instantiation
    // compiles the bit layout it ships and nothing else.
    let lit_bits: u32 = if G == M15_LIT5 { 5 } else { 4 };
    let lit_shift: u32 = if G == M15_LIT5 { 3 } else { 4 };
    let lit_esc: usize = (1usize << lit_bits) - 1;
    let mlen_bits: u32 = if G == M15_LIT5 { 3 } else { 4 };
    let mlen_esc: usize = (1usize << mlen_bits) - 1;
    let wide: bool = G == M15_WIDE;

    let n = data.len();
    let mut anchor = 0usize;
    if n >= M15_MFLIMIT + M15_LASTLITERALS {
        let bits = p.hash_bits.clamp(12, 22);
        let accel = p.accel.max(1);
        let window = if wide { 0xFF_FFFF } else { MAX_OFFSET };
        let matchlimit = n - M15_LASTLITERALS;
        let mut table = take_lz4_table();
        crate::scratch::fill(&mut table, 1 << bits, u32::MAX);
        let mut ip = 0usize;
        // LZ4's `searchMatchNb`: starts at `accel << 6` so the first step is `accel`
        // and grows by one position per 64 misses.
        let mut misses: usize = (accel as usize) << 6;
        // ---- four probes to a turn on the miss walk ---------------------------------
        //
        // LZ4's walk on a miss-run probes `ip`, then `ip + step` with `step =
        // misses >> 6`, writes its own table slot before it decides, and takes the first
        // candidate that proves. Running four of those turns at once is the *same* walk
        // whenever the step cannot change inside the four, and the step cannot change
        // exactly when `misses <= 124`: misses starts each run at `accel << 6` (64 at
        // `fastest`'s accel 1) and only ever grows, so `misses >> 6 == 1` there and one
        // more compare says whether four more turns fit inside that block of 64.
        //
        // At step 1 the four positions are one byte apart and their four-byte words
        // overlap, so a single 16-byte load carries all four - the batch costs one load,
        // four independent hash multiplies, four independent table reads and four
        // ordered stores, against four turns of one load, one multiply, one table read
        // and one store with the loop's own branch, increment and condition paid four
        // times. What it buys is measured in the earlier notes:
        // **+7.5 to +16.4 %** of the method-15 parse on the six corpora that are not
        // stored, level on `media` and `random`, and payloads that are the shipped
        // payload **to the byte**.
        //
        // Three things keep it byte-identical, and each of them is a bug the probe found
        // when it was missing (a measurement probe, the `simd4eq` arm, whose payload
        // hash is compared against the shipped encoder's on every block):
        //
        //  * the slots are stored in position order and **only up to and including the
        //    position that hit** - the shipped loop writes a slot before it decides, so a
        //    batch that wrote all four and then broke would leave later positions in the
        //    table that the sequential walk never writes;
        //  * the four positions are `ip + 0 .. ip + 3`, i.e. exactly the four the walk
        //    visits at step 1, and a full miss advances `ip` by four and `misses` by
        //    four, which is four turns of `ip += 1; misses += 1`;
        //  * the hit is handed to the ordinary path with `ip` moved to it, so the
        //    backward extension, the lazy test, the emit and the `insert_step` loop are
        //    the shipped code and not a second copy of it.
        //
        // `m15_encode_tokens_seq` below is the pre-batch loop, kept in the tests behind
        // `cfg(test)` so the equivalence is asserted rather than argued.
        //
        // Only the shipped grammar batches. `M15_LIT5` and `M15_WIDE` are probe-only
        // grammars whose emit differs (`out`'s bit layout, and the far-offset escape),
        // and `lazy` reorders the walk; none of them is reachable through the method byte,
        // and none is the shape this was measured for.
        let batch = G == M15_LZ4 && !p.lazy;
        while ip + M15_MFLIMIT <= n {
            if batch && misses <= 124 && ip + 19 <= n {
                // 16 bytes: the four overlapping four-byte words at `ip .. ip + 3`, and
                // the guard above leaves `ip + 19 <= n` so the load is inside the block.
                let w = u128::from_le_bytes(data[ip..ip + 16].try_into().unwrap());
                let mut at = usize::MAX;
                let mut hit = 0usize;
                for j in 0..4 {
                    let pos = ip + j;
                    // Overlapping words, so the shift is 8 j: position `ip + j` needs the
                    // bytes `ip + j .. ip + j + 4`.
                    let vj = (w >> (8 * j)) as u32;
                    let h = m15_hash(vj, bits);
                    let c = table[h] as usize;
                    table[h] = pos as u32;
                    let mut proved = c != u32::MAX as usize;
                    if proved {
                        let dist = pos - c;
                        proved = dist != 0 && dist <= window && m15_u32(data, c) == vj;
                    }
                    if proved {
                        at = pos;
                        hit = c;
                        break;
                    }
                }
                if at == usize::MAX {
                    misses += 4;
                    ip += 4;
                    continue;
                }
                let cand = hit;
                ip = at;
                let mut start = ip;
                let mut m = cand;
                // Everything below is the shipped iteration, from its `found = true`
                // state - so it is the same code path, not a second one.
                while start > anchor && m > 0 && data[start - 1] == data[m - 1] {
                    start -= 1;
                    m -= 1;
                }
                let len = M15_MIN_MATCH + m15_extend(data, start, m, matchlimit);
                let lit = start - anchor;
                let mcode = len - M15_MIN_MATCH;
                let lit_code = lit.min(lit_esc);
                let m_code = mcode.min(mlen_esc);
                out.push((((lit_code as u32) << lit_shift) | m_code as u32) as u8);
                if lit_code == lit_esc {
                    m15_put_len(out, lit - lit_esc);
                }
                out.extend_from_slice(&data[anchor..start]);
                // No distance escape: `batch` implies `G == M15_LZ4`, where `wide` is
                // false and `window` is `MAX_OFFSET`, so the offset is two bytes.
                out.extend_from_slice(&((start - m) as u16).to_le_bytes());
                if m_code == mlen_esc {
                    m15_put_len(out, mcode - mlen_esc);
                }
                ip = start + len;
                anchor = ip;
                misses = (accel as usize) << 6;
                if p.insert_step > 0 {
                    let mut i = start + 1;
                    while i < ip && i + M15_MIN_MATCH <= n {
                        table[m15_hash(m15_u32(data, i), bits)] = i as u32;
                        i += p.insert_step as usize;
                    }
                }
                continue;
            }
            let v = m15_u32(data, ip);
            let h = m15_hash(v, bits);
            let cand = table[h] as usize;
            table[h] = ip as u32;
            let mut start = ip;
            let mut m = cand;
            let mut found = cand != u32::MAX as usize;
            if found {
                let dist = ip - cand;
                // A stale slot is not a candidate: the table survives from the previous
                // block, and the first `0xFFFFFFFF` slots are the refill's sentinel.
                found = dist != 0 && dist <= window && m15_u32(data, cand) == v;
            }
            if !found {
                let step = misses >> 6;
                misses += 1;
                ip += step;
                continue;
            }
            // Extend backwards into the literal run the match will swallow, but never
            // past the run's start: the bytes before `anchor` are already coded.
            while start > anchor && m > 0 && data[start - 1] == data[m - 1] {
                start -= 1;
                m -= 1;
            }
            let len = M15_MIN_MATCH + m15_extend(data, start, m, matchlimit);
            // One-step lazy matching: ask whether the *next* position starts a longer
            // match, and if it does, spend a literal byte to take it.
            // Only from a match that starts where the search is: the cursor then
            // advances by exactly one, so the lazy path can never walk back into a
            // position it has already probed, and the search always terminates.
            if p.lazy && start == ip && len < 64 && start + 1 + M15_MFLIMIT <= n {
                let v2 = m15_u32(data, start + 1);
                let c2 = table[m15_hash(v2, bits)] as usize;
                if c2 != u32::MAX as usize
                    && c2 < start + 1
                    && start + 1 - c2 <= window
                    && m15_u32(data, c2) == v2
                {
                    let l2 = M15_MIN_MATCH + m15_extend(data, start + 1, c2, matchlimit);
                    if l2 > len + 1 {
                        ip += 1;
                        continue;
                    }
                }
            }
            let lit = start - anchor;
            let mcode = len - M15_MIN_MATCH;
            let lit_code = lit.min(lit_esc);
            let m_code = mcode.min(mlen_esc);
            out.push((((lit_code as u32) << lit_shift) | m_code as u32) as u8);
            if lit_code == lit_esc {
                m15_put_len(out, lit - lit_esc);
            }
            out.extend_from_slice(&data[anchor..start]);
            let offset = start - m;
            if wide && offset > MAX_OFFSET {
                out.extend_from_slice(&[0, 0]);
                let far = (offset - MAX_OFFSET - 1) as u32;
                out.extend_from_slice(&far.to_le_bytes()[..3]);
            } else {
                out.extend_from_slice(&(offset as u16).to_le_bytes());
            }
            if m_code == mlen_esc {
                m15_put_len(out, mcode - mlen_esc);
            }
            ip = start + len;
            anchor = ip;
            misses = (accel as usize) << 6;
            if p.insert_step > 0 {
                let mut i = start + 1;
                while i < ip && i + M15_MIN_MATCH <= n {
                    table[m15_hash(m15_u32(data, i), bits)] = i as u32;
                    i += p.insert_step as usize;
                }
            }
        }
        give_lz4_table(table);
    }
    // Trailing literals: the sequence that ends the stream carries no offset.
    let lit = n - anchor;
    let lit_code = lit.min(lit_esc);
    out.push(((lit_code as u32) << lit_shift) as u8);
    if lit_code == lit_esc {
        m15_put_len(out, lit - lit_esc);
    }
    out.extend_from_slice(&data[anchor..]);
}

/// Decode a method-15 body (the payload after its method byte).
fn m15_decode<const G: u8>(body: &[u8], out: &mut Vec<u8>, expected_len: usize) -> Result<()> {
    // `TIER` is the three-byte-token fast path. It is a parameter rather than a constant
    // so the test below can decode the same stream with it switched off: an optimization
    // that can change what a stream decodes to, or whether it is accepted at all, is not
    // an optimization, and this is the seam that says so. The shipped build instantiates
    // `true` and nothing else, so the `false` body is not in an archive reader.
    m15_decode_stream::<G, true>(body, out, expected_len)
}

#[inline]
fn m15_decode_stream<const G: u8, const TIER: bool>(
    body: &[u8],
    out: &mut Vec<u8>,
    expected_len: usize,
) -> Result<()> {
    let flags = *body.first().ok_or(Error::Truncated)?;
    if flags & !(M15_FLAG_WORD | M15_FLAG_WORD_1B) != 0 {
        return Err(Error::Corrupt("unknown LZ4 stream flag"));
    }
    let word = flags & M15_FLAG_WORD != 0;
    let one_byte = flags & M15_FLAG_WORD_1B != 0;
    if one_byte && !word {
        return Err(Error::Corrupt("unknown LZ4 stream flag"));
    }
    let mut at = 1usize;
    let token_len = if word {
        // The produced stream is the word transform's output, so its length is not the
        // block's: it travels in the payload, and it is the bound the token loop is
        // checked against. The expansion is bounded by `expected_len` itself.
        let n = crate::varint::read_varint(body, &mut at)?;
        if n > (expected_len as u64) * 2 + 64 {
            return Err(Error::LengthMismatch {
                expected: expected_len,
                actual: n as usize,
            });
        }
        n as usize
    } else {
        expected_len
    };
    let start = out.len();
    m15_decode_tokens::<G, TIER, M15_LOOP_SHIPPED>(&body[at..], out, token_len)?;
    if word {
        let decoded = if one_byte {
            crate::filters::words_decode_1b(&out[start..])
        } else {
            crate::filters::words_decode(&out[start..])
        };
        let plain = match decoded {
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
    Ok(())
}

/// The pointer loop (§5.1.1.3).
///
/// `out` is grown to `token_len + M15_SLACK` once, so a copy can write a whole chunk past
/// the end of the block it is producing, and is truncated to exactly `token_len` at the
/// end. Nothing here allocates per token and nothing iterates over a collection: two
/// cursors, `ip` into the stream and `op` into the output, and every write lands in a
/// slice that was sized before the loop started.
fn m15_decode_tokens<const G: u8, const TIER: bool, const V: u32>(
    ts: &[u8],
    out: &mut Vec<u8>,
    token_len: usize,
) -> Result<()> {
    let base = out.len();
    let cap = token_len.checked_add(M15_SLACK).ok_or(Error::Truncated)?;
    out.try_reserve(cap).map_err(|_| Error::Truncated)?;
    out.resize(base + cap, 0);
    // One slicing test for the whole block instead of one per write: `dst` is the block
    // plus its slack, so `dst[i]` for `i < dst.len()` is the only bound any store in the
    // loop has to satisfy, and the loop proves that per token against `token_len`.
    let res = match out.get_mut(base..base + cap) {
        Some(dst) => m15_token_loop::<G, TIER, V>(ts, dst, token_len),
        None => Err(Error::Truncated),
    };
    match res {
        Ok(()) => {
            out.truncate(base + token_len);
            Ok(())
        }
        Err(e) => {
            out.truncate(base);
            Err(e)
        }
    }
}

/// Move a whole `CH`-byte chunk of `dst` from `op - off` to `op`.
///
/// `off >= CH` is the entire precondition, and it is what lets the borrow be split: the
/// source ends at `op - off + CH <= op`, so the two halves are disjoint. Both halves are
/// fixed-size arrays, so this is one load and one store each - no call, no overlap test,
/// and no length argument the compiler has to believe.
#[inline(always)]
fn m15_chunk<const CH: usize>(dst: &mut [u8], op: usize, off: usize) {
    debug_assert!(off >= CH && off <= op && op + CH <= dst.len());
    let (head, tail) = dst.split_at_mut(op);
    // The bounds below are the loop's own guarantee, spelled out for the optimizer:
    // `off <= op` puts the source inside `head`, and `op + CH <= dst.len()` puts the
    // destination inside `tail`.
    let src: &[u8; CH] = match head[op - off..op - off + CH].try_into() {
        Ok(a) => a,
        Err(_) => return,
    };
    let d: &mut [u8; CH] = match <&mut [u8; CH]>::try_from(&mut tail[..CH]) {
        Ok(a) => a,
        Err(_) => return,
    };
    *d = *src;
}

/// The literal run's 32-byte arm as a fixed-size move: `&[u8; 32]` in, `&[u8; 32]` out - one
/// load and one store a side, the same four instructions [`m15_chunk`] compiles to for a run
/// of literals that is 17 to 32 bytes long, which on these corpora is most of the runs that
/// reach this arm at all.
///
/// It replaces a `copy_from_slice` of two 32-byte windows. The windows are the ones the caller
/// already tested - `ip + 32 <= ts.len()` and `op + 32 <= dst.len()`, the second because the
/// destination always has a whole [`M15_SLACK`] of room - and only the first `lit` bytes are
/// the run: the rest is slack the next token overwrites, exactly as with every other chunk.
///
/// Measured (a measurement probe's `curil`/`curi` arms - identical loops, this one expression
/// the difference) at **-0.4…+2.4 %, median +1.0 %**, 14 of 15 paired medians non-negative.
/// That is at the edge of what this box resolves, so it banks a fraction of a percent and no
/// more.
#[inline(always)]
fn m15_lit32(dst: &mut [u8], op: usize, ts: &[u8], ip: usize) {
    let src: &[u8; 32] = match ts[ip..ip + 32].try_into() {
        Ok(a) => a,
        Err(_) => return,
    };
    let d: &mut [u8; 32] = match <&mut [u8; 32]>::try_from(&mut dst[op..op + 32]) {
        Ok(a) => a,
        Err(_) => return,
    };
    *d = *src;
}

/// Copy `len` bytes of history from `op - off` to `op`.
///
/// The chunk width is chosen by the match *length* first and the distance second, because
/// on this lane a match is usually short and usually far: on `binaries` 45 % of a block's
/// matches are exactly four bytes and a further 18 % are five, while 91 % of its offsets
/// are at least 32 (a measurement probe's `stats` mode, and the same shape on `csv` and
/// `canterbury`). Choosing by distance alone therefore stores 32 bytes to produce four, and
/// the loop's cost is the store-forwarding of the *next* token's load against exactly those
/// stores: a match of `n <= 8` now moves as one 8-byte store, `n <= 16` as a 16-byte one,
/// `n <= 32` as a 32-byte one, and only a longer match reaches the distance-keyed chunk
/// loop (a chunk is never longer than the distance it travels from, so no chunk can overlap
/// itself) or the doubling rule below a distance of four.
///
/// Measured with a measurement probe's `n:1` arm - the same loop with this width choice and
/// nothing else changed - against the shipped loop's own copy: **+15.1 % `binaries`,
/// +9.8 % `canterbury`, +7.3 % `json`, +3.4 % `csv`** (21 reps, the sum of the per-block
/// minima, both arms byte-checked against the library decoder first). Two further arms
/// price the parts: narrowing only the tier's own 32-byte move is −3.8…+0.8 % (`n:2`, the
/// extra compares cost what the narrower store saves) and a 4-byte chunk for the four-byte
/// matches is 2-13 points *behind* the 8-byte one (`n:4`), so eight bytes is where this
/// stops.
///
/// `dst` carries `M15_SLACK` bytes past `op + len`, so no chunk needs a tail case; the bytes
/// a chunk writes past `len` are inside the slack or are rewritten by the next token, so
/// the narrower store decodes to the same block either way.
///
/// **`inline(always)` is this function's most expensive line, and it is the whole change.** The
/// shipped loop used to call it - `2ece166`'s build contains `callq m15_copy_match` inside
/// `m15_token_loop` - and the general path carries 30-59 % of this lane's tokens, so every
/// match paid a call, a return and four arguments to move four to thirty-two bytes. Nothing
/// about the copy changes, and no byte of any stream does: the same chunks move from the same
/// offsets to the same place, the loop just stops paying for the trip.
/// a measurement probe's `curi`/`cur` arms are the control measurement - identical source, this one
/// attribute - and §2 of the earlier notes has the numbers.
#[inline(always)]
fn m15_copy_match(dst: &mut [u8], op: usize, off: usize, len: usize) {
    debug_assert!(off >= 1 && off <= op);
    debug_assert!(op + len <= dst.len());
    if len <= 8 && off >= 8 {
        m15_chunk::<8>(dst, op, off);
        return;
    }
    if len <= 16 && off >= 16 {
        m15_chunk::<16>(dst, op, off);
        return;
    }
    if len <= M15_SLACK && off >= M15_SLACK {
        m15_chunk::<M15_SLACK>(dst, op, off);
        return;
    }
    if off >= 32 {
        let mut done = 0usize;
        while done < len {
            m15_chunk::<32>(dst, op + done, off);
            done += 32;
        }
    } else if off >= 16 {
        let mut done = 0usize;
        while done < len {
            m15_chunk::<16>(dst, op + done, off);
            done += 16;
        }
    } else if off >= 8 {
        let mut done = 0usize;
        while done < len {
            m15_chunk::<8>(dst, op + done, off);
            done += 8;
        }
    } else if off >= 4 {
        let mut done = 0usize;
        while done < len {
            m15_chunk::<4>(dst, op + done, off);
            done += 4;
        }
    } else {
        // Below four the pattern's own period is shorter than a chunk, so each chunk is
        // taken from the match start and the chunk length doubles: a chunk is legal while
        // its source is behind the write pointer, which is `n <= off + done` for a source
        // at the match start because `done` is always a multiple of the chunk so far.
        let start = op - off;
        let mut done = 0usize;
        let mut avail = off;
        while done < len {
            let n = avail.min(len - done);
            dst.copy_within(start..start + n, op + done);
            done += n;
            avail += n;
        }
    }
}

/// Diagnostic seam, never a shipped switch: which rewrites of the token loop are in force.
///
/// `m15_token_loop` is generic over this value, so one binary can measure every combination
/// of them on the same block, alternating, with nothing else different - which is the only
/// way this box resolves a few percent, because two builds of the same decoder carry
/// different code layout and read several percent apart on their own (an earlier sweep measured the
/// probe's own copy of this loop 9.3 % behind the shipped one in the base build and 15.3 %
/// behind it in the first changed build, for the same source: see
/// the earlier notes). The decoder passes [`M15_LOOP_SHIPPED`], a
/// constant, so the shipped build carries one instantiation and no runtime branch.
///
/// * [`M15_LOOP_ONE_TEST`] - the tier's three range tests as one comparison;
/// * [`M15_LOOP_U16_OFFSET`] - the distance as one 16-bit load behind one source check;
/// * [`M15_LOOP_PLAIN_BOUNDS`] - the destination bounds as plain compares against the room
///   left, instead of `checked_add` plus a compare (same refusals, one branch fewer).
pub const M15_LOOP_ONE_TEST: u32 = 1;
pub const M15_LOOP_U16_OFFSET: u32 = 2;
pub const M15_LOOP_PLAIN_BOUNDS: u32 = 4;

/// What [`m15_token_loop`] ships with: **one** of the three, and it is the one that is
/// cheapest to state and fastest to run. Measured, not guessed - and the measurement is the
/// surprise of an earlier sweep. Each rewrite is worth +8.3 … +12.4 % of the per-block decode rate on
/// its own, and they are *not* additive: all three together are worth +9.4 % of the aggregate
/// rate where this one alone is +11.7 %, so the other two are measured and left out (their
/// numbers are in the earlier notes §2). Shipping two or three of them
/// costs the loop instructions it does not get back.
pub const M15_LOOP_SHIPPED: u32 = M15_LOOP_U16_OFFSET;

/// The token loop itself, over a destination slice of `token_len + M15_SLACK` bytes.
///
/// The stream is walked once and every token has two paths:
///
/// * **the three-byte token** - no literal run and no extension byte on either nibble, so
///   the token is a token byte and its two offset bytes and nothing else. For the LZ4
///   grammar that is `token < 15`, and it is 41-70 % of the tokens on the corpora this
///   lane is measured on (binaries 41 %, json 68 %, enwik8 70 %). The whole token sits
///   behind one `get` of four bytes, the offset comes out of the same 32-bit load, and the
///   match is one 32-byte move;
/// * **the general path** - every other token, exactly the walk the format describes.
///
/// The tier never decides anything the general path would not: it checks the distance, the
/// produced length and the remaining stream, and falls through on any of them, so a stream
/// the tier refuses is decoded - or refused with the same error - by the general path.
#[inline]
fn m15_token_loop<const G: u8, const TIER: bool, const V: u32>(
    ts: &[u8],
    dst: &mut [u8],
    token_len: usize,
) -> Result<()> {
    let lit_bits: u32 = if G == M15_LIT5 { 5 } else { 4 };
    let lit_shift: u32 = if G == M15_LIT5 { 3 } else { 4 };
    let lit_esc: usize = (1usize << lit_bits) - 1;
    let mlen_bits: u32 = if G == M15_LIT5 { 3 } else { 4 };
    let mlen_esc: usize = (1usize << mlen_bits) - 1;
    let wide: bool = G == M15_WIDE;
    // The whole tier condition - literal nibble zero *and* match nibble below its escape,
    // i.e. no extension byte on either - is one comparison: a token that clears both has
    // nothing above the match nibble, so it is below the match escape.
    let tier_max: usize = mlen_esc;

    let ilen = ts.len();
    let mut ip = 0usize;
    let mut op = 0usize;
    loop {
        // ---- the three-byte token -------------------------------------------------
        if let Some(w) = if TIER {
            ts.get(ip..ip.wrapping_add(4))
        } else {
            None
        } {
            let hdr = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
            let token = (hdr & 0xFF) as usize;
            if token < tier_max {
                let offset = ((hdr >> 8) & 0xFFFF) as usize;
                let len = token + M15_MIN_MATCH;
                // The copy regime is part of the same condition instead of a second test
                // inside: a match of 4 to 18 bytes at a distance of a whole word is one
                // move, and anything closer simply is not a tier token - the general path
                // copies it, with the doubling a short pattern needs anyway. Written this
                // way the tier is one compare chain and one 32-byte move: no call, and no
                // second dispatch on the same distance. `offset != 0` is also required
                // here: in the wide grammar a zero offset is the distance escape, which is
                // the general path's business.
                //
                // The three tests are one comparison, and the arithmetic carries the whole
                // argument: `offset - SLACK`, `op - offset` and `(token_len - op) - len`
                // are each non-negative exactly when its test holds, and a subtraction
                // that should not have gone below zero wraps to a value with the sign bit
                // set - because the wrapped magnitude is small (`offset` is at most
                // 2^24 in the wide grammar, `len` is at most 18) and `op <= token_len` is
                // this loop's invariant, every store having been bounded before it was
                // made. So the sign of the `or` of the three wrapped differences is the
                // conjunction, on 32- and 64-bit targets alike: one `sub` chain, one
                // `or` chain and one branch where the shipped loop had three compares and
                // up to three branches. a measurement probe's `t:one` arm prices it.
                let room = if V & M15_LOOP_ONE_TEST != 0 {
                    (offset.wrapping_sub(M15_SLACK)
                        | op.wrapping_sub(offset)
                        | token_len.wrapping_sub(op).wrapping_sub(len)) as isize
                } else {
                    // the shipped-before shape, kept for the seam: three tests, three
                    // branches, short-circuit
                    let ok = offset >= M15_SLACK && offset <= op && op + len <= token_len;
                    if ok {
                        0isize
                    } else {
                        -1
                    }
                };
                if room >= 0 {
                    m15_chunk::<M15_SLACK>(dst, op, offset);
                    ip += 3;
                    op += len;
                    continue;
                }
            }
        }
        // ---- the general path -----------------------------------------------------
        let token = *ts.get(ip).ok_or(Error::Truncated)? as usize;
        ip += 1;
        let mut lit = (token >> lit_shift) & lit_esc;
        if lit == lit_esc {
            loop {
                let b = *ts.get(ip).ok_or(Error::Truncated)? as usize;
                ip += 1;
                lit = lit.checked_add(b).ok_or(Error::Truncated)?;
                if b != 255 {
                    break;
                }
            }
        }
        // Two bounds tests, and neither carries an overflow branch on the hot path: `ip <=
        // ilen` and `op <= token_len` are this loop's invariants (every byte it read was in
        // bounds, every store it made was bounded before it was made), so the room left is
        // an ordinary subtraction and the test is one compare. The cold path keeps the
        // refusal this decoder has always given, number included - `checked_add` is what
        // decides between an overrun and a truncation, exactly as before.
        if V & M15_LOOP_PLAIN_BOUNDS != 0 {
            if lit > ilen - ip {
                return Err(Error::Truncated);
            }
            if lit > token_len - op {
                return Err(Error::OutputOverrun {
                    expected: token_len,
                    actual: op.wrapping_add(lit),
                });
            }
        } else {
            if ip.checked_add(lit).is_none_or(|e| e > ilen) {
                return Err(Error::Truncated);
            }
            if op.checked_add(lit).is_none_or(|e| e > token_len) {
                return Err(Error::OutputOverrun {
                    expected: token_len,
                    actual: op.wrapping_add(lit),
                });
            }
        }
        if lit != 0 {
            // 8, 16 and 32-byte moves in that order of preference: the run is short in
            // most tokens (66-70 % carry no literal at all), and the destination always
            // has a whole chunk of room because of `M15_SLACK`.
            if lit <= 8 && ip + 8 <= ilen {
                dst[op..op + 8].copy_from_slice(&ts[ip..ip + 8]);
            } else if lit <= 16 && ip + 16 <= ilen {
                dst[op..op + 16].copy_from_slice(&ts[ip..ip + 16]);
            } else if lit <= M15_SLACK && ip + M15_SLACK <= ilen {
                m15_lit32(dst, op, ts, ip);
            } else {
                dst[op..op + lit].copy_from_slice(&ts[ip..ip + lit]);
            }
            ip += lit;
            op += lit;
        }
        // A token with no offset behind it ends the stream (LZ4's convention, and what
        // makes the last sequence literals-only).
        if ip >= ilen {
            break;
        }
        // The distance is one 16-bit load behind one source check. The two byte loads it
        // replaces were two bounds checks against the same `ip` and a shift-and-or, for a
        // value the grammar already says is a little-endian `u16` in one place.
        let mut offset = if V & M15_LOOP_U16_OFFSET != 0 {
            let pair: [u8; 2] = match ts.get(ip..ip.wrapping_add(2)) {
                Some(w) => [w[0], w[1]],
                None => return Err(Error::Truncated),
            };
            ip += 2;
            u16::from_le_bytes(pair) as usize
        } else {
            let lo = *ts.get(ip).ok_or(Error::Truncated)? as usize;
            let hi = *ts.get(ip + 1).ok_or(Error::Truncated)? as usize;
            ip += 2;
            lo | (hi << 8)
        };
        if wide && offset == 0 {
            let b = ts.get(ip..ip + 3).ok_or(Error::Truncated)?;
            offset =
                MAX_OFFSET + 1 + (b[0] as usize | (b[1] as usize) << 8 | (b[2] as usize) << 16);
            ip += 3;
        }
        let mut mcode = token & mlen_esc;
        if mcode == mlen_esc {
            loop {
                let b = *ts.get(ip).ok_or(Error::Truncated)? as usize;
                ip += 1;
                mcode = mcode.checked_add(b).ok_or(Error::Truncated)?;
                if b != 255 {
                    break;
                }
            }
        }
        let len = mcode + M15_MIN_MATCH;
        if offset == 0 || offset > op {
            return Err(Error::Corrupt("fast codec offset out of range"));
        }
        if V & M15_LOOP_PLAIN_BOUNDS != 0 {
            if len > token_len - op {
                return Err(Error::OutputOverrun {
                    expected: token_len,
                    actual: op.wrapping_add(len),
                });
            }
        } else if op.checked_add(len).is_none_or(|e| e > token_len) {
            return Err(Error::OutputOverrun {
                expected: token_len,
                actual: op.wrapping_add(len),
            });
        }
        m15_copy_match(dst, op, offset, len);
        op += len;
    }
    if op != token_len {
        return Err(Error::LengthMismatch {
            expected: token_len,
            actual: op,
        });
    }
    Ok(())
}

/// `#[doc(hidden)]` seam for the probe: the shipped in-place decode of a method-15 payload
/// with an arbitrary rewrite mask (see [`M15_LOOP_ONE_TEST`]).
///
/// Nothing in the decoder reaches anything but [`M15_LOOP_SHIPPED`]: this exists so one
/// binary can time the shipped loop against the loop before it, on the same block,
/// alternating, with no second build in the comparison. It changes no byte of any stream -
/// every mask decodes the same block to the same bytes, which is what
/// a measurement probe's `lib:` arms check before they time anything.
#[doc(hidden)]
pub fn decode_lz4_block_in_place_bits(
    payload: &[u8],
    out: &mut [u8],
    expected_len: usize,
    v: u32,
) -> Result<()> {
    if payload.first() != Some(&METHOD_TOKENS_LZ4) || payload.get(1) != Some(&0u8) {
        return Err(Error::Corrupt("not a bare method-15 payload"));
    }
    let ts = payload.get(2..).ok_or(Error::Truncated)?;
    match v & (M15_LOOP_ONE_TEST | M15_LOOP_U16_OFFSET | M15_LOOP_PLAIN_BOUNDS) {
        0 => m15_decode_tokens_at::<M15_LZ4, true, 0>(ts, out, expected_len),
        1 => m15_decode_tokens_at::<M15_LZ4, true, 1>(ts, out, expected_len),
        2 => m15_decode_tokens_at::<M15_LZ4, true, 2>(ts, out, expected_len),
        3 => m15_decode_tokens_at::<M15_LZ4, true, 3>(ts, out, expected_len),
        4 => m15_decode_tokens_at::<M15_LZ4, true, 4>(ts, out, expected_len),
        5 => m15_decode_tokens_at::<M15_LZ4, true, 5>(ts, out, expected_len),
        6 => m15_decode_tokens_at::<M15_LZ4, true, 6>(ts, out, expected_len),
        _ => m15_decode_tokens_at::<M15_LZ4, true, 7>(ts, out, expected_len),
    }
}

/// `#[doc(hidden)]` seam for the probe: the same encoder over every grammar
/// instantiation, so a measurement probe can size and time the three candidate
/// layouts in one process. Nothing in the shipped decoder reaches anything but
/// [`M15_LZ4`].
#[doc(hidden)]
pub fn encode_lz4_block_grammar(data: &[u8], p: &Lz4Params, g: u8) -> Vec<u8> {
    match g {
        M15_LIT5 => encode_lz4_with::<M15_LIT5>(data, p),
        M15_WIDE => encode_lz4_with::<M15_WIDE>(data, p),
        _ => encode_lz4_with::<M15_LZ4>(data, p),
    }
}

/// `#[doc(hidden)]` seam for the probe: decode any grammar instantiation.
#[doc(hidden)]
pub fn decode_lz4_block_grammar(
    payload: &[u8],
    out: &mut Vec<u8>,
    expected_len: usize,
    g: u8,
) -> Result<()> {
    if payload.first() != Some(&METHOD_TOKENS_LZ4) {
        return Err(Error::Corrupt("not a method-15 payload"));
    }
    let body = payload.get(1..).ok_or(Error::Truncated)?;
    match g {
        M15_LIT5 => m15_decode::<M15_LIT5>(body, out, expected_len),
        M15_WIDE => m15_decode::<M15_WIDE>(body, out, expected_len),
        _ => m15_decode::<M15_LZ4>(body, out, expected_len),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every stage wrapper carries another payload of this same table, and method 12
    /// copies its prefix verbatim into the inner stream - so a crafted block nests
    /// thousands of frames and overflows the stack (an abort, not an error). One
    /// wrapper is all the encoder ever writes, so one is the limit.
    #[test]
    fn a_nested_entropy_wrapper_is_refused_not_recursed() {
        for method in [
            METHOD_TOKENS_HUFF,
            METHOD_TOKENS_RANS,
            METHOD_TOKENS_RANS4,
            METHOD_TOKENS_SPLIT_RANS4,
            METHOD_TOKENS_SPLIT_RANS4_CODED,
            METHOD_TOKENS_SPLIT_RANS4_O2,
        ] {
            let payload = [method];
            let mut out = Vec::new();
            let err = decode_at(&payload, &mut out, 64, 1).unwrap_err();
            assert!(
                matches!(err, Error::Corrupt("nested entropy wrapper payload")),
                "method {method} at depth 1 gave {err:?}"
            );
            // At depth 0 the same byte is merely a truncated body, which is what
            // proves the guard - not the parser - is what fired above.
            let mut out = Vec::new();
            assert!(decode_at(&payload, &mut out, 64, 0).is_err());
        }
    }

    fn roundtrip(data: &[u8]) {
        for p in [FastParams::fast(), FastParams::balanced()] {
            let enc = encode_block(data, &p);
            let mut out = Vec::new();
            decode_block(&enc, &mut out, data.len()).expect("decode");
            assert_eq!(out, data, "roundtrip mismatch, {} bytes", data.len());
        }
    }

    /// Every rewrite the token loop's seam carries must decode to the same bytes and refuse
    /// the same way - on the streams the encoder writes, on every prefix of them, and on
    /// single-byte corruptions of them. The loop's contract is not just "a block decodes":
    /// a truncated stream returns `Truncated`, an overruning one returns `OutputOverrun`
    /// with a number in it, and a bad distance returns `Corrupt`. The rewrites are three
    /// arithmetic simplifications of exactly those tests, so the way to say they did not
    /// move the contract is to make them agree on the whole neighbourhood of a stream.
    #[test]
    fn every_loop_mask_decodes_and_refuses_alike() {
        let mut blocks: Vec<Vec<u8>> = vec![
            b"the quick brown fox jumps over the lazy dog. ".repeat(400),
            b"abcdefgh".repeat(4_000),
            vec![b'x'; 20_000],
            (0..30_000u32).map(|i| (i * 37 % 251) as u8).collect(),
            // a long run at a distance of one, and a long literal run: the doubling rule
            // and the escape chains are the two places the copy widths differ
            {
                let mut v = vec![7u8; 5_000];
                v.extend_from_slice(&[0u8; 200]);
                v
            },
        ];
        blocks.push([blocks[0].clone(), blocks[3].clone()].concat());
        // A stream of the shape this lane actually carries: short literal runs, matches of
        // four to sixteen bytes at distances past a whole word. A 512-word vocabulary drawn
        // from one xorshift makes that, and it is the corpus that exercises the general path
        // rather than the tier - the repeats above are all tier tokens once they get going.
        {
            let mut x = 0x1234_5678u32;
            let mut next = || {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x
            };
            let words: Vec<&[u8]> = (0..512)
                .map(|i| match i % 5 {
                    0 => &b"alpha "[..],
                    1 => &b"bravo-charlie "[..],
                    2 => &b"delta_echo "[..],
                    3 => &b"foxtrot "[..],
                    _ => &b"golfhotel-india "[..],
                })
                .collect();
            let mut v = Vec::with_capacity(60_000);
            while v.len() < 60_000 {
                let w = words[(next() >> 20) as usize % words.len()];
                v.extend_from_slice(w);
            }
            blocks.push(v);
        }

        let masks = [0u32, 1, 2, 3, 4, 5, 6, M15_LOOP_SHIPPED];
        for data in blocks {
            let enc = encode_lz4_block(&data, &Lz4Params::lz4());
            if enc.first() != Some(&METHOD_TOKENS_LZ4) {
                continue; // the encoder stored this block: there is no token stream to walk
            }
            let want = data.len();
            let mut outs: Vec<Vec<u8>> =
                masks.iter().map(|_| vec![0u8; want + M15_SLACK]).collect();
            // every prefix, so every truncation offset of this stream
            for n in 0..=enc.len() {
                let mut first: Option<String> = None;
                for (i, &m) in masks.iter().enumerate() {
                    let r = decode_lz4_block_in_place_bits(&enc[..n], &mut outs[i], want, m);
                    let seen = match &r {
                        Ok(()) => format!("ok {:016x}", crate::xxh64::xxh64(&outs[i][..want])),
                        Err(e) => format!("err {e}"),
                    };
                    match &first {
                        None => first = Some(seen),
                        Some(f) => {
                            assert_eq!(
                            f, &seen,
                            "mask {m} disagrees with mask {} on prefix {n} of a {} byte payload",
                            masks[0], enc.len()
                        )
                        }
                    }
                }
            }
            // and a strided sample of single-byte corruptions, three values each
            for i in (0..enc.len()).step_by(997) {
                for v in [0u8, 0x7F, 0xFF] {
                    let mut bad = enc.clone();
                    bad[i] = v;
                    let mut first: Option<String> = None;
                    for (k, &m) in masks.iter().enumerate() {
                        let r = decode_lz4_block_in_place_bits(&bad, &mut outs[k], want, m);
                        let seen = match &r {
                            Ok(()) => format!("ok {:016x}", crate::xxh64::xxh64(&outs[k][..want])),
                            Err(e) => format!("err {e}"),
                        };
                        match &first {
                            None => first = Some(seen),
                            Some(f) => assert_eq!(
                                f, &seen,
                                "mask {m} disagrees with mask {} on byte {i} = {v}",
                                masks[0]
                            ),
                        }
                    }
                }
            }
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

    /// A block with one incompressible 8 KiB chunk, then 100 KiB of a 16-byte period
    /// (which every match in it can name from fewer than 64 KiB back), then that same
    /// chunk again. The narrow stream has to write the copy out as literals; a wide one
    /// points at it, which is exactly what the escape is for.
    fn wide_probe() -> Vec<u8> {
        let mut chunk = Vec::new();
        let mut x = 0x1234_5678u32;
        for _ in 0..8192 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            chunk.push((x >> 16) as u8);
        }
        let mut v = chunk.clone();
        v.extend_from_slice(&b"0123456789abcdef".repeat(6_400));
        v.extend_from_slice(&chunk);
        v
    }

    #[test]
    fn wide_roundtrips_and_earns_its_bytes() {
        let data = wide_probe();
        let wide = FastParams {
            wide: true,
            ..FastParams::fast()
        };
        let enc = encode_block(&data, &wide);
        // Wrapped in the Huffman stage the method byte hides behind it, so read the
        // stream the encoder built before any wrapper.
        let raw = encode_block_raw(&data, &wide);
        assert_eq!(raw[0], METHOD_TOKENS_WIDE_MEM, "wide stream must say so");
        let mut out = Vec::new();
        decode_inner(&raw, &mut out, data.len()).unwrap();
        assert_eq!(out, data);
        // And through the public entry, which may add a stage on top.
        let mut out2 = Vec::new();
        decode_inner(&enc, &mut out2, data.len()).unwrap();
        assert_eq!(out2, data);
        // The narrow stream cannot see the far repeat, so it must be the larger of
        // the two: that is the whole point of the escape.
        let narrow = encode_block(&data, &FastParams::fast());
        assert!(
            enc.len() < narrow.len(),
            "{} vs {}",
            enc.len(),
            narrow.len()
        );
    }

    #[test]
    fn narrow_streams_are_byte_identical_to_before() {
        // `wide` off must not change a single byte, or every existing archive's
        // payload changes with it.
        let data = b"the quick brown fox jumps over the lazy dog. ".repeat(500);
        let enc = encode_block(&data, &FastParams::fast());
        assert_eq!(enc[0], METHOD_TOKENS_MEM);
        let mut out = Vec::new();
        decode_inner(&enc, &mut out, data.len()).unwrap();
        assert_eq!(out, data);
    }

    /// The splitter and the merger must be exact inverses on every token stream the
    /// lane can produce, including the trailing-literal token and length extensions.
    #[test]
    fn split_and_merge_token_streams_are_inverses() {
        let p = FastParams::fast();
        let mut cases: Vec<Vec<u8>> = Vec::new();
        let text = b"the quick brown fox jumps over the lazy dog, and then some more. ".repeat(400);
        cases.push(text);
        cases.push(vec![0u8; 40 << 10]);
        cases.push(b"abcabcabcabc".repeat(500));
        // Long literals force the 15+255 extension path on both ends.
        let mut sparse = Vec::new();
        for i in 0..600 {
            sparse.extend_from_slice(&(i as u32).to_le_bytes());
            for k in 0..200 {
                sparse.push((i as u8).wrapping_mul(k as u8));
            }
        }
        cases.push(sparse);
        for data in cases {
            let mut tok = Vec::new();
            encode_tokens(&data, &p, &mut tok);
            let (mut st, mut lit) = (Vec::new(), Vec::new());
            split_token_stream(&tok, &mut st, &mut lit);
            assert_eq!(
                st.len() + lit.len(),
                tok.len(),
                "the split must account for every byte"
            );
            let merged = merge_token_stream(&st, &lit).expect("merge");
            assert_eq!(merged, tok, "the split must be invertible");
        }
    }

    /// Method 14 round-trips through the real block path, and the literal state map it
    /// decodes is the one the encoder built - the property that makes the context
    /// derivable rather than carried.
    #[test]
    fn order2_literal_model_round_trips_and_derives_its_state() {
        let mut text = Vec::new();
        let mut x = 0x51ed_270bu32;
        while text.len() < 400 << 10 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            // Word salad with runs of plain letters: literal runs of every length, so
            // the first-of-run bit is exercised in both states.
            text.extend_from_slice(format!("w{x:x} alpha beta gamma {x:04x} delta. ").as_bytes());
        }
        let p = FastParams::fast();
        let inner = encode_block_raw(&text, &p);
        let at = plain_token_body(&inner).expect("plain token body");
        let (mut st, mut lit) = (Vec::new(), Vec::new());
        split_token_stream(&inner[at..], &mut st, &mut lit);
        let unbounded = lit_run_flags(&st, usize::MAX).expect("unbounded walk");
        assert_eq!(
            unbounded.len(),
            lit.len(),
            "the walk wants {} flags for {} literal bytes (st {} bytes)",
            unbounded.len(),
            lit.len(),
            st.len()
        );
        let flags = lit_run_flags(&st, lit.len()).expect("flags");
        assert_eq!(flags.len(), lit.len(), "one flag per literal byte");
        assert_eq!(
            flags.iter().filter(|&&f| f == 1).count(),
            st_literal_runs(&st)
        );
        let coded = crate::rans::encode4_pair_o2(&st, &lit, &flags).expect("o2 should code");
        let mut ga = Vec::new();
        let mut gb = Vec::new();
        crate::rans::decode4_pair_o2(&coded, &mut ga, &mut gb, st.len() + lit.len())
            .expect("decode 14");
        assert_eq!(ga, st, "the structure half must come back byte for byte");
        assert_eq!(gb, lit, "the literal half must come back byte for byte");
        // And through the block path, whichever id the encoder chose is decodable.
        let enc = encode_block(&text, &p);
        let mut out = Vec::new();
        decode_block(&enc, &mut out, text.len()).expect("decode block");
        assert_eq!(out, text);
    }

    /// Count of literal runs in a structure stream, for the flag test above.
    fn st_literal_runs(st: &[u8]) -> usize {
        let mut runs = 0usize;
        let mut sp = 0usize;
        while sp < st.len() {
            let token = st[sp];
            sp += 1;
            let mut lit_len = (token >> 4) as usize;
            if lit_len == 15 {
                loop {
                    let b = st[sp];
                    sp += 1;
                    lit_len += b as usize;
                    if b != 255 {
                        break;
                    }
                }
            }
            if lit_len > 0 {
                runs += 1;
            }
            if sp >= st.len() {
                break;
            }
            sp += 2;
            if sp >= st.len() {
                break;
            }
            if token & 0x0F == 15 {
                loop {
                    let b = st[sp];
                    sp += 1;
                    if b != 255 {
                        break;
                    }
                }
            }
        }
        runs
    }

    /// The paired coder and the split payload round-trip end to end, and the split
    /// payload is smaller than the interleaved one on text.
    #[test]
    fn split_payload_round_trips_and_beats_the_interleaved_coder() {
        // Varied words, so the token stream is mostly literals and clears the coder's
        // minimum input; a repeated sentence compresses to almost nothing but matches
        // and never reaches the stage at all.
        let mut text = Vec::new();
        let mut x = 0x1234_5678u32;
        while text.len() < 300 << 10 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            text.extend_from_slice(format!("word{x:x} the quick brown fox {x:04x} ").as_bytes());
        }
        let mut on = FastParams::fast();
        on.split = true;
        let mut off = on;
        off.split = false;
        let a = encode_block(&text, &on);
        let b = encode_block(&text, &off);
        assert!(
            matches!(
                a[0],
                METHOD_TOKENS_SPLIT_RANS4
                    | METHOD_TOKENS_SPLIT_RANS4_CODED
                    | METHOD_TOKENS_SPLIT_RANS4_O2
            ),
            "a split id must be written, got {}",
            a[0]
        );
        assert!(
            a.len() < b.len(),
            "split {} should beat interleaved {}",
            a.len(),
            b.len()
        );
        let mut out = Vec::new();
        decode_block(&a, &mut out, text.len()).expect("decode");
        assert_eq!(out, text);

        // Incompressible input must still come back stored, not expanded.
        let mut rng = 0x9e37_79b9_7f4a_7c15u64;
        let random: Vec<u8> = (0..32 << 10)
            .map(|_| {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                (rng >> 24) as u8
            })
            .collect();
        let enc = encode_block(&random, &on);
        assert_eq!(enc[0], METHOD_STORED);
        assert_eq!(enc.len(), random.len() + 1);
        let mut out = Vec::new();
        decode_block(&enc, &mut out, random.len()).expect("decode");
        assert_eq!(out, random);

        // A truncated or corrupt split payload is an error, never a panic.
        let mut bad = a.clone();
        bad.truncate(bad.len() - 3);
        assert!(decode_block(&bad, &mut Vec::new(), text.len()).is_err());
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

    /// A zero offset in a narrow token stream is corruption, and it must be an error -
    /// not a hang.
    ///
    /// `decode_tokens`' empty-literal-run tier takes the token and its two offset bytes as
    /// three contiguous bytes. A zero offset there means "no distance", so the tier's copy
    /// would be `pattern = out.len() - 0` and `copy_match(out, 0, len)`, whose first chunk
    /// is `len.min(0) == 0`: the loop never advances. The tier therefore requires a
    /// non-zero offset of *both* instantiations - narrow corruption and the wide escape
    /// alike - and falls through to the general path, which is what returns the `Corrupt`
    /// this test pins. Reachable only from a corrupt payload, which is exactly the case
    /// the decoder is required not to hang on.
    #[test]
    fn a_zero_offset_token_is_refused() {
        let mut p = vec![METHOD_TOKENS_MEM];
        crate::varint::write_varint(&mut p, decoder_mem_bytes(8));
        // Token 1: literal nibble 0 (empty run), match nibble 1, then offset 0.
        p.extend_from_slice(&[1, 0, 0]);
        let mut out = Vec::new();
        let err = decode_block(&p, &mut out, 8).expect_err("offset 0 must be refused");
        assert!(matches!(err, Error::Corrupt(_)), "got {err:?}");
        assert!(out.is_empty(), "a refused block must not leave output");
    }

    #[test]
    fn expected_len_is_enforced() {
        let data = b"xyzxyzxyzxyz".repeat(100);
        let enc = encode_block(&data, &FastParams::fast());
        let mut out = Vec::new();
        assert!(decode_block(&enc, &mut out, 5).is_err());
        assert!(out.is_empty());
    }

    /// A filtered payload cannot carry the wide escape.
    ///
    /// `encode_filtered_block` relabels the token stream with
    /// `METHOD_TOKENS_MEM_FILTERED`, and `decode_inner` takes `wide` from the method byte
    /// alone. A stream built with `wide` on therefore had every escape token (a zero
    /// offset) read as a narrow short distance, and the decoder refused the block it had
    /// just been handed: before the guard, `wide_probe()` through this entry produced a
    /// payload whose decode was `Corrupt("fast codec offset out of range")`.
    #[test]
    #[should_panic(expected = "a filtered body is coded narrow")]
    fn a_wide_body_is_refused_by_the_filtered_entry() {
        let data = wide_probe();
        let wide = FastParams {
            wide: true,
            ..FastParams::fast()
        };
        let _ = encode_filtered_block(&data, &wide, crate::filters::FILTER_X86);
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

    /// The chain table is a 64 KiB ring now. Everything that used to be answered by a
    /// slot per input byte has to still be answered: a block far longer than the ring
    /// wraps it many times, keeps its long matches inside the window, and must decode
    /// back to the same bytes.
    #[test]
    fn chain_ring_wraps_past_the_window() {
        let p = FastParams::fast();
        // 1 MiB built from a 4 KiB fragment, so matches are long, distances repeat and
        // the ring wraps sixteen times inside the block.
        let fragment: Vec<u8> = (0..4096u32).map(|i| (i * 7 % 251) as u8).collect();
        let data: Vec<u8> = fragment.iter().copied().cycle().take(1 << 20).collect();
        let enc = encode_block(&data, &p);
        assert!(
            enc.len() * 20 < data.len(),
            "the fragment repeats, so 20:1 is reachable"
        );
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

    /// The per-worker token tables and split streams are reused, not rebuilt.
    ///
    /// Two properties at once: a second block of the same size allocates nothing (the
    /// counter in `crate::scratch` stops moving), and the split streams come back to
    /// the thread-local instead of being dropped with the call.
    #[test]
    fn token_scratch_is_reused_across_blocks() {
        let mut data = Vec::new();
        while data.len() < (256 << 10) {
            data.extend_from_slice(b"the quick brown fox jumps over the lazy dog, again; ");
        }
        let p = FastParams::fast();
        // The first block on this thread allocates the tables and the streams.
        let first = encode_block(&data, &p);
        let after_first = crate::scratch::allocs();
        assert!(
            split_stream_capacities().0 > 0,
            "the split streams must be handed back to the thread-local"
        );
        for _ in 0..3 {
            assert_eq!(
                encode_block(&data, &p),
                first,
                "reusing the scratch must not change a byte"
            );
        }
        assert_eq!(
            crate::scratch::allocs(),
            after_first,
            "a block of the same size must reuse the head/chain tables"
        );
    }

    /// Capacities of this thread's split streams; zero means they were dropped.
    #[cfg(test)]
    fn split_stream_capacities() -> (usize, usize) {
        SPLIT_STREAMS.with(|c| {
            let c = c.borrow();
            (c.0.capacity(), c.1.capacity())
        })
    }
}

/// Adversarial an earlier sweep: the merge span in [`merge_token_stream_into`].
///
/// The span is one append of three bytes for a token that carries no extension, guarded by
/// `st.len() - sp >= 3`. What it has to be is a *shortcut for the same bytes*: the shipped
/// walk and an independent implementation of the grammar have to agree on every stream they
/// accept or refuse, and the split/merge pair has to be an exact inverse. The exhaustive
/// comparison below is over every stream of up to four bytes from an eight-symbol alphabet
/// that includes both nibble boundaries and the extension byte, so the three-byte tail, the
/// bare tail token, the 15+ token with a short offset and the 255-run extension all appear.
///
/// The other two tests are the edges the container can hand this code: a block too short to
/// be a token stream at all (`METHOD_STORED`), and 10,000 mutants of a payload the writer
/// really chose the split coder for - the grammar walk, the paired rANS decoder and
/// `decode_tokens` are what a mutated byte reaches. Recorded in
/// the earlier notes.
#[cfg(test)]
mod adversarial_round9 {
    use super::*;

    /// The token grammar written straight off `decode_tokens`, with no fast path:
    /// rebuild the interleaved stream from `st` and `lit`, or `None`.
    fn reference_merge(st: &[u8], lit: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let mut sp = 0usize;
        let mut lp = 0usize;
        while sp < st.len() {
            let token = st[sp];
            sp += 1;
            out.push(token);
            let mut lit_len = (token >> 4) as usize;
            if lit_len == 15 {
                loop {
                    let b = *st.get(sp)?;
                    sp += 1;
                    out.push(b);
                    lit_len += b as usize;
                    if b != 255 {
                        break;
                    }
                }
            }
            if lp + lit_len > lit.len() {
                return None;
            }
            out.extend_from_slice(&lit[lp..lp + lit_len]);
            lp += lit_len;
            if sp >= st.len() {
                break;
            }
            let off = st.get(sp..sp + 2)?;
            out.extend_from_slice(off);
            sp += 2;
            if sp >= st.len() {
                break;
            }
            if token & 0x0F == 15 {
                loop {
                    let b = *st.get(sp)?;
                    sp += 1;
                    out.push(b);
                    if b != 255 {
                        break;
                    }
                }
            }
        }
        if lp == lit.len() {
            Some(out)
        } else {
            None
        }
    }

    // ---------------------------------------------------------------------------------
    // The block that ends in exactly three bytes, and the one that is too short to be a
    // token stream at all: the two shapes `encode_block_raw` answers with `METHOD_STORED`.
    // ---------------------------------------------------------------------------------

    #[test]
    fn blocks_under_the_token_minimum_are_stored_and_come_back_exactly() {
        for body in [
            &b""[..],
            &b"a"[..],
            &b"ab"[..],
            &b"abc"[..],
            &b"abcd"[..],
            &b"abcde"[..],
        ] {
            let enc = encode_block(body, &FastParams::fast());
            assert_eq!(
                enc[0],
                METHOD_STORED,
                "a {}-byte block is under the token minimum",
                body.len()
            );
            let mut out = Vec::new();
            decode_block(&enc, &mut out, body.len()).expect("decode a stored block");
            assert_eq!(out, body);
            // And a stored block of the wrong declared length is refused, not padded.
            let mut bad = Vec::new();
            assert!(decode_block(&enc, &mut bad, body.len() + 1).is_err());
        }
    }

    /// A token stream whose *last* token is a bare token byte - no offset after it, which
    /// `decode_tokens` accepts as the end of the block - and one that ends with exactly the
    /// three bytes the merge span copies. Both go through the shipped merge and the
    /// independent grammar, because these are the two shapes the `st.len() - sp >= 3` guard
    /// exists for.
    #[test]
    fn the_three_byte_tail_and_the_bare_tail_token_agree_with_the_grammar() {
        // [token, off_lo, off_hi] and nothing else: exactly three bytes.
        let st = [5u8, 2, 0];
        let mut out = Vec::new();
        assert!(merge_token_stream_into(&st, &[], &mut out));
        assert_eq!(out, st.to_vec());
        // The same stream with the offset cut off: a bare token ends the block.
        let st = [5u8];
        let mut out = Vec::new();
        assert!(merge_token_stream_into(&st, &[], &mut out));
        assert_eq!(out, vec![5]);
        // The same stream with only one offset byte: refused.
        let st = [5u8, 2];
        let mut out = Vec::new();
        assert!(!merge_token_stream_into(&st, &[], &mut out));
        // A 15+ token whose *offset* happens to be short, then nothing: the length
        // extension is read, then the stream simply ends.
        let st = [0x0F, 9, 9, 3];
        let mut out = Vec::new();
        assert!(merge_token_stream_into(&st, &[], &mut out));
        assert_eq!(out, st.to_vec());
        // A 15+ literal token with an extension that runs off the end: refused, no panic.
        let st = [0xF0u8, 255, 255, 255];
        let mut out = Vec::new();
        assert!(!merge_token_stream_into(&st, &[], &mut out));
    }

    // ---------------------------------------------------------------------------------
    // 10,000 mutants of a payload the writer really chose the split coder for: the
    // grammar walk, the rANS pair decoder and `decode_tokens` are what the merge span
    // feeds, so they are what a mutated byte reaches.
    // ---------------------------------------------------------------------------------

    #[test]
    fn ten_thousand_mutated_split_payloads_answer_without_a_panic() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        // Prose, which is the shape the split coder wins on: this fixture is 200 KiB of
        // English-frequency words and the encoder chose method 13 for it (`the format definition` and a
        // generated csv corpus do the same; a synthetic `word hex word` stream does not,
        // which is why the assertion below is a fixture check and not a formality).
        let words = [
            "the", "of", "and", "to", "in", "a", "is", "that", "for", "it", "as", "was", "with",
            "be", "by", "on", "not", "he", "i", "this", "are", "or", "his", "from", "at",
        ];
        let mut text = Vec::new();
        let mut x = 0x51ed_270bu32;
        while text.len() < 200 << 10 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            text.extend_from_slice(words[(x >> 8) as usize % words.len()].as_bytes());
            text.push(b' ');
            if x % 11 == 0 {
                text.push(10u8);
            }
        }
        let enc = encode_block(&text, &FastParams::fast());
        assert!(
            matches!(
                enc[0],
                METHOD_TOKENS_SPLIT_RANS4
                    | METHOD_TOKENS_SPLIT_RANS4_CODED
                    | METHOD_TOKENS_SPLIT_RANS4_O2
            ),
            "the fixture has to be a split payload, not method {}",
            enc[0]
        );

        // A quiet hook that records where a panic came from, restored afterwards.
        let seen: std::sync::Arc<std::sync::Mutex<Vec<String>>> = Default::default();
        let sink = seen.clone();
        let was = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let loc = info
                .location()
                .map(|l| format!("{}:{}", l.file(), l.line()))
                .unwrap_or_else(|| "?".into());
            let msg = info
                .payload()
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| info.payload().downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_else(|| "?".into());
            sink.lock().unwrap().push(format!("{loc}: {msg}"));
        }));

        let count = AtomicUsize::new(0);
        let (mut ok, mut err) = (0usize, 0usize);
        let mut rng = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            rng ^= rng >> 12;
            rng ^= rng << 25;
            rng ^= rng >> 27;
            rng.wrapping_mul(0x2545_F491_4F6C_DD1D)
        };
        let mut control = 0usize;
        for case in 0..10_000usize {
            let mut p = enc.clone();
            // One case in six is the *unmutated* payload with the right declared length:
            // an instrument that cannot reproduce its own fixture would be a broken
            // instrument, not a clean sweep.
            if case % 6 == 5 {
                let mut out = Vec::new();
                decode_block(&p, &mut out, text.len()).expect("the untouched payload decodes");
                assert_eq!(
                    out, text,
                    "the untouched payload must come back byte for byte"
                );
                control += 1;
                continue;
            }
            match case % 5 {
                0 => {
                    let at = (next() % p.len() as u64) as usize;
                    p[at] ^= 1u8 << (next() % 8);
                }
                1 => {
                    let at = (next() % p.len() as u64) as usize;
                    p.truncate(at);
                }
                2 => {
                    // The prefix length, which `decode_at` trusts to be an offset into the
                    // payload: 0, 1, a real length, past the end, and a huge one.
                    let v = [0u64, 1, 3, 4, 5, 255, 65_535, u32::MAX as u64][(next() % 8) as usize];
                    let mut q = vec![p[0]];
                    crate::varint::write_varint(&mut q, v);
                    q.extend_from_slice(&p[1..]);
                    p = q;
                }
                3 => {
                    let a = (next() % p.len() as u64) as usize;
                    let n = 1 + (next() % (p.len() - a) as u64) as usize;
                    if next() % 2 == 0 {
                        p.drain(a..a + n);
                    } else {
                        let chunk: Vec<u8> = p[a..a + n].to_vec();
                        p.splice(a..a, chunk);
                    }
                }
                _ => {
                    for _ in 0..1 + next() % 8 {
                        p.push(next() as u8);
                    }
                }
            }
            let len = [
                text.len(),
                0,
                1,
                3,
                15,
                (next() % 64) as usize,
                text.len() + 1,
            ][(next() % 7) as usize];
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut out = Vec::new();
                decode_block(&p, &mut out, len).map(|()| out)
            }));
            match r {
                Ok(Ok(out)) => {
                    ok += 1;
                    assert_eq!(
                        out.len(),
                        len,
                        "case {case}: a success has to be the length it was asked for"
                    );
                }
                Ok(Err(_)) => err += 1,
                Err(_) => {
                    count.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        std::panic::set_hook(was);
        let panics = count.into_inner();
        assert_eq!(
            panics,
            0,
            "{} of 10,000 mutants panicked; first: {:?}",
            panics,
            seen.lock().unwrap().first()
        );
        eprintln!(
            "{ok} decoded, {err} refused, {panics} panicked, {control} controls round-tripped"
        );
        assert_eq!(ok + err + control, 10_000);
        assert_eq!(control, 1_666, "the control arm has to be exercised");
        assert!(
            err > 5_000,
            "the sweep has to refuse most of what it builds"
        );
        assert!(
            ok > 20,
            "the sweep has to reach the decoder's success arm too"
        );
    }

    #[test]
    fn merge_agrees_with_an_independent_grammar_everywhere_short() {
        let alphabet = [0u8, 1, 14, 15, 16, 45, 240, 255];
        let mut streams: Vec<Vec<u8>> = vec![Vec::new()];
        let mut frontier = vec![Vec::new()];
        for _ in 0..4 {
            let mut next = Vec::new();
            for s in &frontier {
                for &b in &alphabet {
                    let mut t = s.clone();
                    t.push(b);
                    next.push(t);
                }
            }
            streams.extend(next.iter().cloned());
            frontier = next;
        }
        let lits: Vec<Vec<u8>> = vec![Vec::new(), vec![7], vec![7, 8], vec![0, 0, 0]];
        let mut accepted = 0usize;
        for st in &streams {
            for lit in &lits {
                let mut got = Vec::new();
                let ok = merge_token_stream_into(st, lit, &mut got);
                let want = reference_merge(st, lit);
                match (&want, ok) {
                    (Some(w), true) => {
                        accepted += 1;
                        assert_eq!(
                            &got, w,
                            "st {st:02x?} lit {lit:02x?}: the shipped merge wrote \
                             {got:02x?}, an independent grammar {w:02x?}"
                        );
                        // and the split must give the halves back
                        let (mut s2, mut l2) = (Vec::new(), Vec::new());
                        split_token_stream(&got, &mut s2, &mut l2);
                        assert_eq!(&s2, st, "split(merge(st,lit)) changed st");
                        assert_eq!(&l2, lit, "split(merge(st,lit)) changed lit");
                    }
                    (None, false) => {}
                    (Some(w), false) => panic!(
                        "st {st:02x?} lit {lit:02x?}: the shipped merge refused a stream \
                         an independent grammar reads as {w:02x?}"
                    ),
                    (None, true) => panic!(
                        "st {st:02x?} lit {lit:02x?}: the shipped merge accepted a stream \
                         an independent grammar refuses, writing {got:02x?}"
                    ),
                }
            }
        }
        eprintln!("{} streams, {} pairs accepted", streams.len(), accepted);
        assert!(accepted > 1000, "the probe must actually accept streams");
    }
}

#[cfg(test)]
mod lz4_tests {
    use super::*;

    /// xorshift64, the crate's own test PRNG: deterministic on every machine.
    struct Rng(u64);

    impl Rng {
        fn new(seed: u64) -> Self {
            Rng(seed | 1)
        }
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn byte(&mut self) -> u8 {
            (self.next() >> 24) as u8
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    /// The shapes a token stream has to survive: empty, shorter than a match, one
    /// repeated byte, strides, prose, bytes that never repeat, and a block whose tail is
    /// incompressible after a compressible head.
    fn shapes() -> Vec<(&'static str, Vec<u8>)> {
        let mut out: Vec<(&'static str, Vec<u8>)> = Vec::new();
        out.push(("empty", Vec::new()));
        for n in [1usize, 4, 12, 16, 17, 18, 31, 32, 33] {
            out.push(("tiny", (0..n).map(|i| i as u8).collect()));
        }
        out.push(("zeros", vec![0u8; 4096]));
        out.push(("ones", vec![0xFFu8; 4096]));
        out.push(("stride3", (0..4096).map(|i| (i % 3) as u8).collect()));
        out.push(("stride7", (0..8191).map(|i| (i % 7) as u8).collect()));
        let mut r = Rng::new(11);
        out.push(("random", (0..65536).map(|_| r.byte()).collect()));
        let words = [
            b"the ".as_slice(),
            b"of ".as_slice(),
            b"compression ".as_slice(),
            b"token ".as_slice(),
            b"stream ".as_slice(),
            b"and ".as_slice(),
            b"\n".as_slice(),
        ];
        let mut text = Vec::new();
        let mut r = Rng::new(7);
        while text.len() < 300_000 {
            text.extend_from_slice(words[r.below(words.len())]);
        }
        out.push(("text", text));
        let mut mixed = vec![b'a'; 20_000];
        let mut r = Rng::new(3);
        mixed.extend((0..20_000).map(|_| r.byte()));
        out.push(("mixed", mixed));
        // a repeat further back than the 16-bit offset field can reach
        let mut far = Vec::with_capacity(200_000);
        let mut r = Rng::new(5);
        for _ in 0..100_000 {
            far.push(r.byte());
        }
        let head: Vec<u8> = far[..50_000].to_vec();
        far.extend_from_slice(&head);
        out.push(("far-repeat", far));
        out
    }

    /// The tokens of a payload that carries no word transform, with the encoder's
    /// stored fallback left out of the way.
    fn plain_payload(data: &[u8], p: &Lz4Params, g: u8) -> Vec<u8> {
        let mut out = vec![METHOD_TOKENS_LZ4, 0u8];
        match g {
            M15_LIT5 => m15_encode_tokens::<M15_LIT5>(data, p, &mut out),
            M15_WIDE => m15_encode_tokens::<M15_WIDE>(data, p, &mut out),
            _ => m15_encode_tokens::<M15_LZ4>(data, p, &mut out),
        }
        out
    }

    /// A deliberately naive decoder: byte by byte, every bound its own check, written
    /// from the grammar in the format definition §5.1.1.3 rather than from the shipped loop. The two
    /// can only agree if they read the same grammar.
    fn reference_decode(body: &[u8], token_len: usize, wide: bool, lit5: bool) -> Option<Vec<u8>> {
        if *body.first()? != 0 {
            return None;
        }
        let ts = &body[1..];
        let (lit_shift, lit_esc, mlen_esc) = if lit5 {
            (3u32, 31usize, 7usize)
        } else {
            (4u32, 15, 15)
        };
        let mut out: Vec<u8> = Vec::new();
        let mut ip = 0usize;
        loop {
            let token = *ts.get(ip)? as usize;
            ip += 1;
            let mut lit = (token >> lit_shift) & lit_esc;
            if lit == lit_esc {
                loop {
                    let b = *ts.get(ip)? as usize;
                    ip += 1;
                    lit += b;
                    if b != 255 {
                        break;
                    }
                }
            }
            if ip + lit > ts.len() || out.len() + lit > token_len {
                return None;
            }
            out.extend_from_slice(&ts[ip..ip + lit]);
            ip += lit;
            if ip == ts.len() {
                break;
            }
            let lo = *ts.get(ip)? as usize;
            let hi = *ts.get(ip + 1)? as usize;
            ip += 2;
            let mut offset = lo | (hi << 8);
            if wide && offset == 0 {
                let b = ts.get(ip..ip + 3)?;
                offset = 0x10000 + (b[0] as usize | (b[1] as usize) << 8 | (b[2] as usize) << 16);
                ip += 3;
            }
            let mut mcode = token & mlen_esc;
            if mcode == mlen_esc {
                loop {
                    let b = *ts.get(ip)? as usize;
                    ip += 1;
                    mcode += b;
                    if b != 255 {
                        break;
                    }
                }
            }
            let len = mcode + 4;
            if offset == 0 || offset > out.len() || out.len() + len > token_len {
                return None;
            }
            let start = out.len() - offset;
            for i in 0..len {
                let b = out[start + i];
                out.push(b);
            }
        }
        if out.len() != token_len {
            return None;
        }
        Some(out)
    }

    fn grammars() -> [(u8, bool, bool, &'static str); 3] {
        [
            (M15_LZ4, false, false, "lz4 4/4"),
            (M15_LIT5, false, true, "lit5/match3"),
            (M15_WIDE, true, false, "wide offsets"),
        ]
    }

    /// How many tokens a method-15 payload carries.
    fn count_tokens(payload: &[u8]) -> usize {
        let mut ip = 2usize; // past the method byte and the flags byte
        let mut n = 0usize;
        loop {
            let token = payload[ip] as usize;
            ip += 1;
            n += 1;
            let mut lit = token >> 4;
            if lit == 15 {
                loop {
                    let b = payload[ip] as usize;
                    ip += 1;
                    lit += b;
                    if b != 255 {
                        break;
                    }
                }
            }
            ip += lit;
            if ip == payload.len() {
                return n;
            }
            ip += 2;
            let mut mcode = token & 15;
            if mcode == 15 {
                loop {
                    let b = payload[ip] as usize;
                    ip += 1;
                    mcode += b;
                    if b != 255 {
                        break;
                    }
                }
                let _ = mcode;
            }
        }
    }

    #[test]
    fn every_grammar_round_trips_every_shape() {
        for (g, _wide, _lit5, name) in grammars() {
            for (tag, data) in shapes() {
                let payload = plain_payload(&data, &Lz4Params::lz4(), g);
                let mut out = Vec::new();
                decode_lz4_block_grammar(&payload, &mut out, data.len(), g)
                    .unwrap_or_else(|e| panic!("{name} {tag}: decode refused: {e:?}"));
                assert_eq!(out, data, "{name} {tag}: round trip changed the bytes");
            }
        }
    }

    #[test]
    fn the_shipped_loop_agrees_with_an_independent_grammar() {
        let p = Lz4Params::lz4();
        let mut checked = 0usize;
        for (g, wide, lit5, name) in grammars() {
            for (tag, data) in shapes() {
                let payload = plain_payload(&data, &p, g);
                let Some(body) = payload.get(1..) else {
                    continue;
                };
                let want = reference_decode(body, data.len(), wide, lit5).unwrap_or_else(|| {
                    panic!("{name} {tag}: the reference grammar refused a stream the encoder wrote")
                });
                assert_eq!(
                    want, data,
                    "{name} {tag}: the reference grammar decoded something else"
                );
                let mut got = Vec::new();
                decode_lz4_block_grammar(&payload, &mut got, data.len(), g).unwrap();
                assert_eq!(
                    got, want,
                    "{name} {tag}: shipped and reference decode disagree"
                );
                checked += 1;
            }
        }
        eprintln!("{checked} (grammar, shape) pairs agree");
        assert!(checked >= 3 * 18, "only {checked} pairs");
    }

    /// LZ4's structural promises, read off the stream the shipped grammar emits: no
    /// match reaches into the last five bytes with the 16-bit field, and the stream ends
    /// with a literal run of at least five. A reader's wide copy leans on both.
    #[test]
    fn the_shipped_grammar_keeps_lz4s_boundaries() {
        let p = Lz4Params::lz4();
        for (tag, data) in shapes() {
            let payload = plain_payload(&data, &p, M15_LZ4);
            if payload[0] == METHOD_STORED {
                continue;
            }
            let ts = &payload[2..];
            let mut ip = 0usize;
            let mut produced = 0usize;
            loop {
                let token = ts[ip] as usize;
                ip += 1;
                let mut lit = token >> 4;
                if lit == 15 {
                    loop {
                        let b = ts[ip] as usize;
                        ip += 1;
                        lit += b;
                        if b != 255 {
                            break;
                        }
                    }
                }
                ip += lit;
                produced += lit;
                if ip == ts.len() {
                    assert!(
                        lit >= 5 || data.len() < 17,
                        "{tag}: last literal run is {lit} bytes of {}",
                        data.len()
                    );
                    break;
                }
                let off = ts[ip] as usize | (ts[ip + 1] as usize) << 8;
                ip += 2;
                let mut mcode = token & 15;
                if mcode == 15 {
                    loop {
                        let b = ts[ip] as usize;
                        ip += 1;
                        mcode += b;
                        if b != 255 {
                            break;
                        }
                    }
                }
                let len = mcode + 4;
                assert!(
                    off >= 1 && off <= produced,
                    "{tag}: offset {off} at {produced}"
                );
                assert!(
                    off <= MAX_OFFSET,
                    "{tag}: offset {off} past the 16-bit field"
                );
                assert!(len >= 4, "{tag}: match of {len}");
                produced += len;
                assert!(
                    produced + 5 <= data.len(),
                    "{tag}: a match consumed the last {} bytes",
                    data.len() - produced
                );
            }
            assert_eq!(produced, data.len(), "{tag}: stream produced {produced}");
        }
    }

    #[test]
    fn a_decode_into_a_non_empty_buffer_appends_and_stops_exactly() {
        let data = shapes()
            .into_iter()
            .find(|(t, _)| *t == "text")
            .map(|(_, d)| d)
            .unwrap();
        let payload = plain_payload(&data, &Lz4Params::lz4(), M15_LZ4);
        let mut out = b"prefix".to_vec();
        decode_lz4_block_grammar(&payload, &mut out, data.len(), M15_LZ4).unwrap();
        assert_eq!(&out[..6], b"prefix");
        assert_eq!(&out[6..], &data[..], "the append produced the block");
        assert_eq!(out.len(), 6 + data.len(), "the slack was truncated away");
    }

    /// Every truncation of a valid stream and a pile of mutations: the decoder must
    /// return, must not panic, and must not leave a partial block in `out`.
    #[test]
    fn hostile_and_truncated_streams_are_refused_without_a_partial_block() {
        let mut r = Rng::new(4);
        let data: Vec<u8> = (0..4096)
            .map(|i| (i % 97) as u8)
            .map(|b| b ^ (r.byte() & 1))
            .collect();
        let payload = plain_payload(&data, &Lz4Params::lz4(), M15_LZ4);
        let mut padded = payload.clone();
        padded.extend_from_slice(&[0u8; 40]);
        let mut refused = 0usize;
        let mut accepted = 0usize;
        for n in 1..payload.len() {
            for (g, _, _, name) in grammars() {
                let mut out = Vec::new();
                match decode_lz4_block_grammar(&padded[..n], &mut out, data.len(), g) {
                    Ok(()) => {
                        assert_eq!(
                            out.len(),
                            data.len(),
                            "{name} n={n}: accepted a short stream"
                        );
                        accepted += 1;
                    }
                    Err(_) => {
                        assert!(
                            out.is_empty(),
                            "{name} n={n}: refused but left {} bytes",
                            out.len()
                        );
                        refused += 1;
                    }
                }
            }
        }
        assert!(
            refused > 100,
            "the truncation sweep must refuse most prefixes"
        );
        let mut r = Rng::new(99);
        for _ in 0..4000 {
            let mut m = payload.clone();
            let at = 2 + r.below(m.len().saturating_sub(2)).min(m.len() - 3);
            m[at] ^= 1 << r.below(8);
            let mut out = Vec::new();
            match decode_lz4_block_grammar(&m, &mut out, data.len(), M15_LZ4) {
                Ok(()) => assert_eq!(out.len(), data.len(), "an accepted mutant must decode"),
                Err(_) => assert!(out.is_empty(), "a refused mutant left {} bytes", out.len()),
            }
        }
        eprintln!("{refused} prefixes refused, {accepted} still decode");
    }

    /// Decode one body with the three-byte-token tier on or off. `g` is a runtime value
    /// and `TIER` is a const generic, so this is the dispatch between them.
    fn decode_with_tier(
        g: u8,
        tier: bool,
        body: &[u8],
        out: &mut Vec<u8>,
        expected_len: usize,
    ) -> Result<()> {
        match (g, tier) {
            (M15_LIT5, true) => m15_decode_stream::<M15_LIT5, true>(body, out, expected_len),
            (M15_LIT5, false) => m15_decode_stream::<M15_LIT5, false>(body, out, expected_len),
            (M15_WIDE, true) => m15_decode_stream::<M15_WIDE, true>(body, out, expected_len),
            (M15_WIDE, false) => m15_decode_stream::<M15_WIDE, false>(body, out, expected_len),
            (_, true) => m15_decode_stream::<M15_LZ4, true>(body, out, expected_len),
            (_, false) => m15_decode_stream::<M15_LZ4, false>(body, out, expected_len),
        }
    }

    /// The three-byte-token tier is a speed path and nothing else.
    ///
    /// Per token it decides whether the four bytes it wants are present, whether the
    /// distance and the produced length are legal, and whether the match is a whole word
    /// away - and then it copies. Every one of those is a condition the general path
    /// tests anyway, so switching the tier off must change neither the bytes a stream
    /// decodes to nor whether a broken stream is refused. This walks every prefix of the
    /// short shapes and a sample of the long ones, plus single-bit mutants, through both
    /// paths in all three grammars, and demands the same verdict and the same bytes.
    #[test]
    fn the_tier_is_speed_only_never_a_verdict() {
        let p = Lz4Params::lz4();
        let mut compared = 0usize;
        let mut refused = 0usize;
        for (g, _wide, _lit5, name) in grammars() {
            for (tag, data) in shapes() {
                let payload = plain_payload(&data, &p, g);
                if payload[0] == METHOD_STORED {
                    continue;
                }
                let body = &payload[1..];
                let step = if body.len() > 4096 {
                    body.len() / 200
                } else {
                    1
                };
                let mut n = 0usize;
                while n <= body.len() {
                    let mut a = Vec::new();
                    let mut b = Vec::new();
                    let ra = decode_with_tier(g, true, &body[..n], &mut a, data.len());
                    let rb = decode_with_tier(g, false, &body[..n], &mut b, data.len());
                    assert_eq!(
                        ra.is_ok(),
                        rb.is_ok(),
                        "{name} {tag}: tier and no-tier disagree on a {n}-byte prefix"
                    );
                    assert!(
                        a == b,
                        "{name} {tag}: tier and no-tier decode a {n}-byte prefix differently"
                    );
                    if ra.is_err() {
                        assert!(a.is_empty(), "{name} {tag}: a refusal left bytes behind");
                        refused += 1;
                    }
                    compared += 1;
                    n += step;
                }
                let mut r = Rng::new(21);
                for _ in 0..32 {
                    let mut m = body.to_vec();
                    let at = r.below(m.len());
                    m[at] ^= 1 << r.below(8);
                    let mut a = Vec::new();
                    let mut b = Vec::new();
                    let ra = decode_with_tier(g, true, &m, &mut a, data.len());
                    let rb = decode_with_tier(g, false, &m, &mut b, data.len());
                    assert_eq!(
                        ra.is_ok(),
                        rb.is_ok(),
                        "{name} {tag}: tier and no-tier disagree on the mutant at {at}"
                    );
                    assert!(
                        a == b,
                        "{name} {tag}: the mutant at {at} decodes differently"
                    );
                    if ra.is_ok() {
                        assert_eq!(
                            a.len(),
                            data.len(),
                            "{name} {tag}: an accepted mutant was short"
                        );
                    }
                    compared += 1;
                }
            }
        }
        eprintln!("{compared} tier/no-tier stream pairs agree, {refused} refused");
        assert!(refused > 100, "the sweep must refuse something: {refused}");
    }

    /// The flags byte is part of the grammar: an unknown bit is refused, not ignored.
    #[test]
    fn an_unknown_flag_is_refused() {
        let data = vec![7u8; 4096];
        let mut payload = plain_payload(&data, &Lz4Params::lz4(), M15_LZ4);
        payload[1] = 0x80;
        let mut out = Vec::new();
        assert!(matches!(
            decode_lz4_block_grammar(&payload, &mut out, data.len(), M15_LZ4),
            Err(Error::Corrupt(_))
        ));
        // the one-byte-alphabet bit means nothing without the word bit
        let mut payload = plain_payload(&data, &Lz4Params::lz4(), M15_LZ4);
        payload[1] = M15_FLAG_WORD_1B;
        let mut out = Vec::new();
        assert!(matches!(
            decode_lz4_block_grammar(&payload, &mut out, data.len(), M15_LZ4),
            Err(Error::Corrupt(_))
        ));
    }

    /// A word payload that claims a token stream longer than the block could hold is
    /// refused before the loop is entered.
    #[test]
    fn a_word_stream_length_past_the_block_is_refused() {
        let data = vec![b'x'; 1024];
        let tokenised = crate::filters::words_encode(&data);
        let honest = encode_lz4_tokenised(&tokenised, data.len(), false, &Lz4Params::lz4());
        assert_eq!(honest[0], METHOD_TOKENS_LZ4);
        let mut at = 2usize;
        crate::varint::read_varint(&honest, &mut at).unwrap();
        let mut bad = vec![METHOD_TOKENS_LZ4, M15_FLAG_WORD];
        crate::varint::write_varint(&mut bad, 1 << 30);
        bad.extend_from_slice(&honest[at..]);
        let mut out = Vec::new();
        assert!(decode_lz4_block_grammar(&bad, &mut out, data.len(), M15_LZ4).is_err());
        assert!(out.is_empty());
        let mut out = Vec::new();
        decode_lz4_block_grammar(&honest, &mut out, data.len(), M15_LZ4).unwrap();
        assert_eq!(out, data);
    }

    #[test]
    fn the_word_transform_rides_under_the_flags_byte() {
        let mut r = Rng::new(21);
        let words = [
            b"compression ".as_slice(),
            b"of ".as_slice(),
            b"the ".as_slice(),
            b"stream ".as_slice(),
            b"\n".as_slice(),
        ];
        let mut data = Vec::new();
        while data.len() < 200_000 {
            data.extend_from_slice(words[r.below(words.len())]);
        }
        let two = crate::filters::words_encode(&data);
        let one = crate::filters::words_encode_1b(&data);
        for (tok, one_byte) in [(&two, false), (&one, true)] {
            let payload = encode_lz4_tokenised(tok, data.len(), one_byte, &Lz4Params::lz4());
            assert_eq!(payload[0], METHOD_TOKENS_LZ4);
            assert!(payload[1] & M15_FLAG_WORD != 0, "the word flag must be set");
            assert_eq!(
                payload[1] & M15_FLAG_WORD_1B != 0,
                one_byte,
                "the alphabet flag follows the transform"
            );
            let mut out = Vec::new();
            decode_lz4_block_grammar(&payload, &mut out, data.len(), M15_LZ4).unwrap();
            assert_eq!(out, data, "word round trip changed the bytes");
        }
    }

    /// The encoder's own promises: a stored fallback for data it cannot shrink, and a
    /// payload at least a byte smaller than the block otherwise.
    #[test]
    fn incompressible_data_falls_back_to_the_lane_s_stored_method() {
        let mut r = Rng::new(1234);
        let data: Vec<u8> = (0..200_000).map(|_| r.byte()).collect();
        let payload = encode_lz4_block(&data, &Lz4Params::lz4());
        assert_eq!(payload[0], METHOD_STORED, "random bytes must be stored");
        assert_eq!(payload.len(), data.len() + 1);
        // and the same input through the plain grammar is refused rather than shipped
        let plain = plain_payload(&data, &Lz4Params::lz4(), M15_LZ4);
        assert!(plain.len() > data.len());
    }

    /// `fastest`'s arm reads [`encode_block_stored`] instead of [`encode_block`], so the
    /// two have to agree on every block: `None` exactly where the arm would store, and
    /// otherwise the identical stream. The one-byte boundary is the interesting case - a
    /// stream that saves exactly one byte is a store, because the block header costs two.
    #[test]
    fn the_storing_lane_agrees_with_the_block_encode() {
        let mut r = Rng::new(99);
        let mut fixtures: Vec<Vec<u8>> = shapes().into_iter().map(|(_, d)| d).collect();
        fixtures.push((0..200_000).map(|_| r.byte()).collect());
        fixtures.push((0..4096).map(|_| r.byte()).collect());
        fixtures.push(vec![0u8; 100_000]);
        fixtures.push(b"abcd".repeat(50_000));
        let p = FastParams {
            lz4: true,
            ..FastParams::fast()
        };
        for data in fixtures {
            if data.is_empty() {
                continue;
            }
            let full = encode_block(&data, &p);
            match encode_block_stored(&data, &p) {
                None => assert!(
                    full.len() + 1 >= data.len(),
                    "stored a {} byte block the lane coded to {}",
                    data.len(),
                    full.len()
                ),
                Some(v) => {
                    assert_eq!(v, full, "a coded block must keep its bytes");
                    assert!(v.len() + 1 < data.len(), "{} for {}", v.len(), data.len());
                }
            }
        }
    }

    /// The skip-ahead is a real encoder path: on input that cannot be coded the parse
    /// walks the block at a stride, so the token count stays far below one per byte.
    #[test]
    fn a_long_incompressible_run_is_walked_at_a_stride() {
        let mut r = Rng::new(77);
        let data: Vec<u8> = (0..1 << 20).map(|_| r.byte()).collect();
        let payload = plain_payload(&data, &Lz4Params::lz4(), M15_LZ4);
        let tokens = count_tokens(&payload);
        // One probe per 64 misses, then one per 64 more: the stride, not the byte.
        assert!(
            tokens * 16 < data.len(),
            "{tokens} tokens for {} bytes is not a stride",
            data.len()
        );
        let mut out = Vec::new();
        decode_lz4_block_grammar(&payload, &mut out, data.len(), M15_LZ4).unwrap();
        assert_eq!(out, data, "a strided parse still round trips");
    }

    /// Encoder knobs must not change what a payload *means*: every one of them decodes
    /// through the shipped loop to the block it was given.
    #[test]
    fn every_encoder_knob_still_produces_a_legal_stream() {
        let data = shapes()
            .into_iter()
            .find(|(t, _)| *t == "text")
            .map(|(_, d)| d)
            .unwrap();
        let mut configs = Vec::new();
        for accel in [1u32, 4, 16] {
            configs.push(Lz4Params {
                accel,
                ..Lz4Params::lz4()
            });
        }
        for insert_step in [0u32, 1, 4] {
            configs.push(Lz4Params {
                insert_step,
                ..Lz4Params::lz4()
            });
        }
        for hash_bits in [12u32, 16, 20] {
            configs.push(Lz4Params {
                hash_bits,
                ..Lz4Params::lz4()
            });
        }
        configs.push(Lz4Params {
            lazy: true,
            ..Lz4Params::lz4()
        });
        let baseline = plain_payload(&data, &Lz4Params::lz4(), M15_LZ4).len();
        for c in configs {
            let payload = plain_payload(&data, &c, M15_LZ4);
            let mut out = Vec::new();
            decode_lz4_block_grammar(&payload, &mut out, data.len(), M15_LZ4)
                .unwrap_or_else(|e| panic!("{c:?}: {e:?}"));
            assert_eq!(out, data, "{c:?}: knobs changed the decoded bytes");
            assert!(payload.len() > 0 && payload.len() < baseline * 3);
        }
    }

    /// [`decode_block_in_place`] is the same decoder, on both of its routes.
    ///
    /// The in-place route is the method-15 token loop writing into a buffer the caller
    /// sized; the fallback is `decode_at` into a `Vec` and one copy. Both have to turn
    /// the same payload into the same bytes and refuse a broken one with the same error,
    /// or the reader's choice of route would decide what an archive means.
    #[test]
    fn the_in_place_decoder_agrees_with_the_vector_one() {
        let mut data = Vec::new();
        for i in 0..64u8 {
            data.extend_from_slice(&[i; 7]);
            data.extend_from_slice(b"the quick brown fox jumps over the lazy dog. ");
        }
        data.extend_from_slice(&[0u8; 4096]);

        // Method 15 with flags zero: the route this exists for.
        let m15 = encode_lz4_block(&data, &Lz4Params::lz4());
        assert_eq!(m15[0], METHOD_TOKENS_LZ4);
        assert_eq!(m15[1], 0, "the shipped stream carries no flag");
        let mut want = Vec::new();
        decode_block(&m15, &mut want, data.len()).expect("decode");
        assert_eq!(want, data);
        let mut buf = vec![0u8; data.len() + M15_SLACK];
        decode_block_in_place(&m15, &mut buf, data.len()).expect("decode in place");
        assert_eq!(&buf[..data.len()], &want[..]);

        // The lanes that fall back: a stored block, and every `fast`/`balanced` method
        // byte (13/14 carry an entropy stage and are not method 15 at all).
        for p in [FastParams::fast(), FastParams::balanced()] {
            let enc = encode_block(&data, &p);
            let mut want = Vec::new();
            decode_block(&enc, &mut want, data.len()).expect("decode");
            assert_eq!(want, data);
            let mut buf = vec![0u8; data.len() + M15_SLACK];
            decode_block_in_place(&enc, &mut buf, data.len()).expect("decode in place");
            assert_eq!(&buf[..data.len()], &want[..], "method {} fell back", enc[0]);
        }

        // A word-tokenised method-15 stream carries a flag, so it takes the fallback and
        // still lands on the block through the expansion.
        let tokenised = crate::filters::words_encode(&data);
        let enc = encode_lz4_tokenised(&tokenised, data.len(), false, &Lz4Params::lz4());
        if !enc.is_empty() {
            let mut want = Vec::new();
            decode_block(&enc, &mut want, data.len()).expect("decode");
            let mut buf = vec![0u8; data.len() + M15_SLACK];
            decode_block_in_place(&enc, &mut buf, data.len()).expect("decode in place");
            assert_eq!(&buf[..data.len()], &want[..]);
        }

        // A truncated stream, and a flag byte the grammar does not define: the error has
        // to be the vector route's, on both.
        let mut cases: Vec<Vec<u8>> = vec![m15[..m15.len() / 2].to_vec()];
        let mut unknown_flag = m15.clone();
        unknown_flag[1] = 4;
        cases.push(unknown_flag);
        let mut wrong_len = m15.clone();
        wrong_len.truncate(m15.len() - 1);
        cases.push(wrong_len);
        for case in &cases {
            let mut v = Vec::new();
            let a = decode_block(case, &mut v, data.len()).unwrap_err();
            let mut b = vec![0u8; data.len() + M15_SLACK];
            let c = decode_block_in_place(case, &mut b, data.len()).unwrap_err();
            assert_eq!(format!("{a:?}"), format!("{c:?}"), "a refusal differs");
        }

        // A destination shorter than the block is refused rather than overrun.
        let mut tiny = vec![0u8; 8];
        assert!(decode_block_in_place(&m15, &mut tiny, data.len()).is_err());
    }

    /// `m15_extend` is a *shape* of the same answer, not a new one.
    ///
    /// It replaced `common_prefix_from` on the encoder's hot path because an eight-byte
    /// round is the right shape for method 15's short matches, and that is the kind of
    /// change that can quietly move a token stream: an off-by-one at the cap, an early exit
    /// one byte too soon, or the wrong slice origin all produce a stream that still
    /// decodes, just to a different (shorter) match. So this asks it against the generic
    /// prefix for every agreement length up to 64, every offset up to 8, and three
    /// end-of-block rooms - the cap included, because the cap is where the two
    /// implementations' *bounds* differ.
    #[test]
    fn m15_extend_agrees_with_the_generic_prefix() {
        let mut checked = 0usize;
        let start = 16usize;
        for len in 0..64usize {
            for offset in 1..=8usize {
                for agree in 0..=len {
                    // One run at `start` and one at `start - offset`, agreeing for exactly
                    // `agree` bytes past the four the hash already proved.
                    let n = len + 48;
                    let mut data = vec![0u8; n];
                    let mut r = Rng::new((len * 131 + offset * 17 + agree) as u64 + 1);
                    for b in data.iter_mut() {
                        *b = r.byte();
                    }
                    let m = start - offset;
                    let at = start + M15_MIN_MATCH;
                    let mt = m + M15_MIN_MATCH;
                    for i in 0..agree {
                        data[at + i] = data[mt + i];
                    }
                    // the agreement ends here, whatever the byte was
                    data[at + agree] = data[mt + agree].wrapping_add(1);
                    for cap_room in [M15_LASTLITERALS, M15_LASTLITERALS + 8, 4] {
                        let matchlimit = data.len() - cap_room;
                        if matchlimit <= start + M15_MIN_MATCH {
                            continue;
                        }
                        let want = crate::lz::common_prefix_from(
                            &data[at..],
                            &data[mt..],
                            0,
                            matchlimit - start - M15_MIN_MATCH,
                        );
                        let got = m15_extend(&data, start, m, matchlimit);
                        assert_eq!(
                            got, want,
                            "len {len} offset {offset} agree {agree} room {cap_room}: \
                             {got} != {want}"
                        );
                        checked += 1;
                    }
                }
            }
        }
        assert!(checked >= 64 * 8 * 8, "only {checked} cases");
    }

    /// The profile's table width reaches the parser, and only the width moves.
    ///
    /// `codec::fastest_params` computes `hash_bits` for the block and `--hash-bits` sets
    /// it, but the method-15 encoder used to build itself from `Lz4Params::lz4()` and read
    /// neither: the profile's width was dead code and the flag did nothing at `fastest`.
    /// [`Lz4Params::from_fast`] is the wiring. What it may change is *which matches are
    /// found* - never how a payload decodes - so this asserts three things: the two widths
    /// produce different streams on text (the wiring is live), both round-trip to the same
    /// bytes, and the payload keeps the method byte and the grammar the reader follows.
    #[test]
    fn the_profiles_table_width_reaches_the_parser() {
        let mut text = Vec::new();
        for i in 0..24_000u32 {
            text.extend_from_slice(
                format!("record {i}: the same words again and again\n").as_bytes(),
            );
        }
        let wide = FastParams {
            hash_bits: 16,
            lz4: true,
            ..FastParams::fast()
        };
        let narrow = FastParams {
            hash_bits: 15,
            ..wide
        };
        let a = encode_block(&text, &wide);
        let b = encode_block(&text, &narrow);
        assert_eq!(a.first(), Some(&METHOD_TOKENS_LZ4), "method byte moved");
        assert_eq!(b.first(), Some(&METHOD_TOKENS_LZ4), "method byte moved");
        assert!(
            a != b,
            "the table width did not reach the parser: 2^15 and 2^16 produced one stream"
        );
        for payload in [&a, &b] {
            let mut out = Vec::new();
            decode_block(payload, &mut out, text.len()).expect("decode");
            assert_eq!(out, text, "a payload did not round-trip");
        }
        // the deep check that the width is read: a profile that asks for a width the
        // constant would never give must produce a different stream again
        let odd = FastParams {
            hash_bits: 18,
            ..wide
        };
        let c = encode_block(&text, &odd);
        assert!(c != a, "2^18 and 2^16 produced one stream");
        let mut out = Vec::new();
        decode_block(&c, &mut out, text.len()).expect("decode");
        assert_eq!(out, text);
    }
}

/// The four-probe batch in [`m15_encode_tokens`] is a rewrite of the *walk*, not of the
/// parse, and the one property that makes it shippable is that it writes the same bytes as
/// the walk it replaced. This module is that claim asserted instead of argued: the loop
/// exactly as it stood before the batch is kept here as an oracle, and the shipped encoder
/// has to reproduce it byte for byte over a sweep of parameters and shapes.
#[cfg(test)]
mod m15_batch_tests {
    use super::*;

    /// The method-15 parse as it stood before the batch: one probe per turn, no batch.
    ///
    /// This is a *frozen copy*, not a reference implementation - it is the code that
    /// shipped through rounds 16-26 and wrote every method-15 payload in the tree's
    /// history. If the batched loop ever disagrees with it, an archive moved.
    fn seq_tokens(data: &[u8], p: &Lz4Params) -> Vec<u8> {
        let lit_esc: usize = 15;
        let mlen_esc: usize = 15;
        let n = data.len();
        let mut out = Vec::new();
        let mut anchor = 0usize;
        if n >= M15_MFLIMIT + M15_LASTLITERALS {
            let bits = p.hash_bits.clamp(12, 22);
            let accel = p.accel.max(1);
            let window = MAX_OFFSET;
            let matchlimit = n - M15_LASTLITERALS;
            let mut table: Vec<u32> = vec![u32::MAX; 1 << bits];
            let mut ip = 0usize;
            let mut misses: usize = (accel as usize) << 6;
            while ip + M15_MFLIMIT <= n {
                let v = m15_u32(data, ip);
                let h = m15_hash(v, bits);
                let cand = table[h] as usize;
                table[h] = ip as u32;
                let mut start = ip;
                let mut m = cand;
                let mut found = cand != u32::MAX as usize;
                if found {
                    let dist = ip - cand;
                    found = dist != 0 && dist <= window && m15_u32(data, cand) == v;
                }
                if !found {
                    let step = misses >> 6;
                    misses += 1;
                    ip += step;
                    continue;
                }
                while start > anchor && m > 0 && data[start - 1] == data[m - 1] {
                    start -= 1;
                    m -= 1;
                }
                let len = M15_MIN_MATCH + m15_extend(data, start, m, matchlimit);
                if p.lazy && start == ip && len < 64 && start + 1 + M15_MFLIMIT <= n {
                    let v2 = m15_u32(data, start + 1);
                    let c2 = table[m15_hash(v2, bits)] as usize;
                    if c2 != u32::MAX as usize
                        && c2 < start + 1
                        && start + 1 - c2 <= window
                        && m15_u32(data, c2) == v2
                    {
                        let l2 = M15_MIN_MATCH + m15_extend(data, start + 1, c2, matchlimit);
                        if l2 > len + 1 {
                            ip += 1;
                            continue;
                        }
                    }
                }
                let lit = start - anchor;
                let mcode = len - M15_MIN_MATCH;
                let lit_code = lit.min(lit_esc);
                let m_code = mcode.min(mlen_esc);
                out.push((((lit_code as u32) << 4) | m_code as u32) as u8);
                if lit_code == lit_esc {
                    m15_put_len(&mut out, lit - lit_esc);
                }
                out.extend_from_slice(&data[anchor..start]);
                let offset = start - m;
                out.extend_from_slice(&(offset as u16).to_le_bytes());
                if m_code == mlen_esc {
                    m15_put_len(&mut out, mcode - mlen_esc);
                }
                ip = start + len;
                anchor = ip;
                misses = (accel as usize) << 6;
                if p.insert_step > 0 {
                    let mut i = start + 1;
                    while i < ip && i + M15_MIN_MATCH <= n {
                        table[m15_hash(m15_u32(data, i), bits)] = i as u32;
                        i += p.insert_step as usize;
                    }
                }
            }
        }
        let lit = n - anchor;
        let lit_code = lit.min(lit_esc);
        out.push(((lit_code as u32) << 4) as u8);
        if lit_code == lit_esc {
            m15_put_len(&mut out, lit - lit_esc);
        }
        out.extend_from_slice(&data[anchor..]);
        out
    }

    fn batched_tokens(data: &[u8], p: &Lz4Params) -> Vec<u8> {
        let mut out = Vec::new();
        m15_encode_tokens::<M15_LZ4>(data, p, &mut out);
        out
    }

    /// xorshift64*, so the sweep is deterministic and reproducible without a corpus.
    fn noise(seed: u64, n: usize, alphabet: u32) -> Vec<u8> {
        let mut s = seed | 1;
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            s ^= s >> 12;
            s ^= s << 25;
            s ^= s >> 27;
            let r = (s.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as u32;
            v.push((r % alphabet) as u8);
        }
        v
    }

    fn shapes() -> Vec<Vec<u8>> {
        let mut v: Vec<Vec<u8>> = Vec::new();
        // lengths on both sides of every boundary the loop has: the `M15_MFLIMIT +
        // M15_LASTLITERALS` gate, the batch's own `ip + 19 <= n`, and the escape chains
        for n in 0..40usize {
            v.push(noise(n as u64 + 7, n, 4));
        }
        for n in [
            63usize, 64, 65, 127, 128, 129, 1023, 1024, 1025, 4096, 65_536,
        ] {
            v.push(noise(0x5EED ^ n as u64, n, 256));
            v.push(noise(0x5EED ^ n as u64, n, 8));
            v.push(noise(0x5EED ^ n as u64, n, 2));
        }
        // a long run of one byte: every four-byte word is the same word, so every pair of
        // adjacent positions in a batch collides on one slot - the store-order case
        v.push(vec![b'a'; 40_000]);
        v.push(vec![0u8; 40_000]);
        // text, with matches found backwards into the literal run and forward past it
        v.push(b"the quick brown fox jumps over the lazy dog. ".repeat(900));
        v.push(b"abcdefgh".repeat(5000));
        // a highly repetitive block with a random tail: the walk crosses from step 1 into
        // a miss-run and back, which is the only thing the `misses <= 124` guard decides
        let mut mixed = b"0123456789abcdef".repeat(1200);
        mixed.extend_from_slice(&noise(99, 20_000, 256));
        mixed.extend_from_slice(&b"0123456789abcdef".repeat(1200));
        v.push(mixed);
        // incompressible: the entire block is one miss-run, and the batch advances by four
        // until `misses` crosses 124 and the walk takes over
        v.push(noise(0xABCD_EF01, 65_536, 256));
        // compressible prefix, incompressible body: matches early, a long skip late
        let mut pre = b"the quick brown fox".repeat(600);
        pre.extend_from_slice(&noise(0x1234, 40_000, 256));
        v.push(pre);
        v
    }

    fn params() -> Vec<Lz4Params> {
        let mut v = Vec::new();
        for hash_bits in [12u32, 15, 16, 18] {
            for (accel, insert_step, lazy) in [
                (1u32, 0u32, false),
                (1, 1, false),
                (2, 0, false),
                (1, 0, true),
            ] {
                v.push(Lz4Params {
                    hash_bits,
                    accel,
                    insert_step,
                    lazy,
                });
            }
        }
        // the profile's own configuration last, and named
        v.push(Lz4Params::lz4());
        v
    }

    /// The shipped encoder writes the frozen loop's bytes, on every shape and every
    /// parameter set. If this fails, an archive moved and the batch cannot ship.
    #[test]
    fn the_four_probe_batch_is_the_sequential_walk_byte_for_byte() {
        let shapes = shapes();
        let ps = params();
        let mut compared = 0usize;
        for (si, data) in shapes.iter().enumerate() {
            for (pi, p) in ps.iter().enumerate() {
                let want = seq_tokens(data, p);
                let got = batched_tokens(data, p);
                assert_eq!(
                    want, got,
                    "shape {si} ({} B) params {pi} ({p:?}): the batched walk moved the token stream",
                    data.len()
                );
                compared += 1;
            }
        }
        // the sweep is not vacuous: it compared every shape against every parameter set
        assert_eq!(compared, shapes.len() * ps.len());
        assert!(shapes.len() > 40 && ps.len() == 17);
        // and the streams still decode: the shipped reader accepts what the batch wrote
        // and expands it to the block
        for data in &shapes {
            let p = Lz4Params::lz4();
            let toks = batched_tokens(data, &p);
            let mut payload = vec![METHOD_TOKENS_LZ4, 0u8];
            payload.extend_from_slice(&toks);
            if payload.len() + 1 >= data.len() {
                continue;
            }
            let mut out = vec![0u8; data.len() + M15_SLACK];
            decode_block_in_place(&payload, &mut out, data.len()).expect("decode");
            assert_eq!(&out[..data.len()], &data[..]);
        }
    }
}
