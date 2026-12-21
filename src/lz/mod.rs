//! `the LZ engine` — LZ77 with a price-weighted optimal parser and an
//! LZMA-class adaptive range coder. Codec id 2.
//!
//! Pipeline: hash-chain match finder → price-weighted DP parse → adaptive
//! binary models → binary range coder. The model set lives in `models.rs`.
//!
//! The parser is a forward dynamic program over output positions with a *fixed
//! price snapshot* of the live models, refreshed every chunk. That is the
//! technique used by Zopfli (Google, 2013, <https://github.com/google/zopfli>)
//! and by zstd's `btopt` strategy: near-adaptive prices at linear cost, instead
//! of LZMA's full state-space optimum.
//!
//! Block payload (the container supplies framing, lengths and checksums):
//! ```text
//! u8     method (0 = stored, 1 = this codec)
//! uvar   decoder_mem_bytes   // declared decoder requirement
//! ...    range-coded stream ...
//! ```
//! Blocks are independent; all models start fresh.

pub mod bt;
pub mod dict;
pub mod finder;
pub mod models;

use crate::error::{Error, Result};
use crate::lz::bt::BtFinder;
pub use crate::lz::finder::DictIndex;
use crate::lz::finder::MatchFinder;
use crate::lz::models::*;
use crate::rc::{prices, Prob, RangeDecoder, RangeEncoder};
use crate::varint::{read_varint, write_varint};

pub const METHOD_STORED: u8 = 0;
pub const METHOD_LZ: u8 = 1;
/// LZ with an explicit pre-filter: `[3][filter_id][uvar mem][stream]`.
/// A separate method byte (rather than changing method 1's layout) keeps every
/// archive written by earlier builds decodable, per the original engine's `the contract` §1.1.7.
pub const METHOD_LZ_FILTERED: u8 = 3;
/// LZ against an external dictionary (Milestone D):
/// `[5][uvar dict_id][uvar dict_len][uvar mem][stream]`.
///
/// The dictionary is *history*: the encoder may start a block with matches that
/// reach into it, and distances are measured in the window
/// `dictionary ++ block`, exactly as if the two had been concatenated. The
/// dictionary's bytes travel outside the block (the archive's dictionary
/// section); the block only names an id and its length, and the decoder rejects
/// a dictionary whose length does not match. Kept as its own method byte so
/// every payload written before dictionaries existed still decodes.
pub const METHOD_LZ_DICT: u8 = 5;
/// LZ over a *word-tokenised* block (Milestone B):
/// `[6][uvar tokenised_len][inner LZ payload]`.
///
/// Structured text and markup (XML, JSON, CSV) tokenise well: the word transform
/// turns repeated element names, keys and column values into two-byte codes, and
/// the LZ engine then sees a much shorter, more repetitive stream. The inner
/// payload is a complete LZ block (method 0/1/3), so the decoder needs no new
/// stream format - it decodes the inner block to `tokenised_len` bytes and
/// expands that with `filters::words_decode`, which must land on exactly
/// `expected_len`. Measured on 1 MiB blocks: -2.18% on Silesia `xml`, and it is
/// only selected for `ContentType::Structured` blocks that pass the wordiness
/// probe, because on prose it buys ~0.5% and on binary it can lose.
pub const METHOD_LZ_WORDS: u8 = 6;

/// The LZ payload inside a one-byte-code word wrapper
/// (`filters::words_encode_1b`): `[7][uvar tokenised_len][lz payload]`.
pub const METHOD_LZ_WORDS_1B: u8 = 7;
/// Self-describing wrapper: `[7][params][inner payload]`, where the inner payload
/// is any of methods 0/1/3/5/6 and `params` says which model the stream was
/// coded with.
///
/// Methods 1/3/5/6 were written by builds that hard-coded `lc=3`, and their
/// streams cannot be decoded with a different literal model. Rather than change
/// their layout - which would make every v1.0 archive unreadable - new payloads
/// wrap themselves in this method and state their parameters, while the old ids
/// stay frozen at the parameters their writers used. That is what
/// the original engine's `the container specification` §13 promises: an old archive keeps decoding, and the
/// codec may evolve its model behind one extra byte.
///
/// `params` bit layout, and the same table is in `the format specification` 5.1.2: bits 0..=3 are the
/// literal context bits (`lc`), bits 4..=5 the literal *position* bits (`lp`, which
/// nothing writes yet), bit 6 the literal mixture (methods 27-30 only: a decoder
/// rejects it on 26, and rejects it without bit 7 because the mixture reads the
/// tables only bit 7 allocates), and bit 7 the mixed-literal model.
///
/// The id is 26 because the low ids are taken: 0-1 and 3, 5, 6 are LZ, 2 and 4
/// and 7-25 are the context-mixing lane (7 is `cm::METHOD_CM_DICT`), so anything
/// below 26 already means something else. A test asserts the two tables stay
/// disjoint.
pub const METHOD_LZ_SELF: u8 = 26;

/// Dictionary id that means "the bytes preceding this block in its stream".
///
/// The container supplies them and the decoder reconstructs them from its own
/// preceding output, so nothing is stored twice. `u32::MAX` because real
/// dictionaries are stored in the archive and are few; the id can never collide
/// with one the writer assigns.
pub const PREFIX_DICT_ID: u32 = u32::MAX;

/// v1.1 wrapper id: same layout as [`METHOD_LZ_SELF`], with the learned literal
/// mixture reachable through [`PARAMS_LITERAL_MIX`]. A separate id, not a free
/// bit of method 26, so a decoder without the mixture refuses the payload rather
/// than decoding it with the wrong model.
pub const METHOD_LZ_MIX: u8 = 27;

/// v1.1, two-input flavour: the same wrapper and the same parameters bit as
/// [`METHOD_LZ_MIX`], with the literal mixture blending only the order-1 and
/// order-2 models.
///
/// It is a second id because the input count travels with the payload, and the
/// two are not interchangeable: on the 61-file tree the three-input mixture takes
/// 8,133,745 B to 8,123,722 B for **+30%** unpack time, while the two-input one
/// takes it to 8,127,982 B for **none**. `max` writes 27 and `balanced` writes 28.
pub const METHOD_LZ_MIX2: u8 = 28;

/// v1.1, three-input mixture followed by secondary symbol estimation: same
/// wrapper and parameters byte as [`METHOD_LZ_MIX`], plus the APM stage on the
/// mixture's output (see [`crate::lz::models::Apm`]).
///
/// Another id rather than another parameters bit - every bit of that byte is
/// already spoken for - and the same rule as the mixture's own ids: a decoder
/// that does not know the stage refuses the payload instead of decoding it with
/// a coder that is off by the APM's correction.
pub const METHOD_LZ_MIX_SSE: u8 = 29;

/// v1.1, two-input flavour of [`METHOD_LZ_MIX_SSE`], i.e.
/// [`METHOD_LZ_MIX2`] plus the estimation stage.
pub const METHOD_LZ_MIX2_SSE: u8 = 30;

/// Payload parameters bit: literals are coded by the mixed order-1/order-2
/// model ([`super::lz::models::encode_literal_mixed`]) instead of the plain
/// matched-literal tree. Payloads that leave it clear keep their exact coding.
pub const PARAMS_MIXED_LITERALS: u8 = 0x80;

/// Payload parameters field: literal *position* context bits (`lp` in LZMA terms),
/// two bits wide, 0..=3.
///
/// Nothing sets it yet - the literal model still indexes by the previous byte alone,
/// so every writer emits 0 and every archive that exists today keeps its exact
/// coding - but the field has to exist before the model can use it, and reserving it
/// now means the next change is model work rather than another format revision.
/// Carried in the byte so an archive states which model decoded it.
/// Payload parameters bit (method 27 only): literals are blended by the learned
/// three-model mix. Method 26 rejects it as a reserved bit.
pub const PARAMS_LITERAL_MIX: u8 = 0x40;

pub const PARAMS_LP_SHIFT: u8 = 4;
pub const PARAMS_LP_MASK: u8 = 0x30;

/// True when this operating point needs the mixed-literal tables: the
/// probability-domain mixture (`lit_mix`) reads the order-2 and joint tables the
/// mixed model allocates, so asking for it implies them.
///
/// The two are separate bits in the payload, and a payload claiming the mixture
/// without the tables is rejected by `parse_params` rather than indexed.
#[inline]
pub fn wants_mixed_literals(p: &LzParams) -> bool {
    p.mixed_literals || p.lit_mix
}

/// The parameters byte for a stream coded with `lc` literal context bits and `lp`
/// literal position bits.
///
/// Both fields are *clamped* to what [`LzModels::with_lit_ctx_bits_lp`] actually
/// builds (and to what the reader accepts) before they are masked into the byte.
/// Masking alone was a self-inconsistency: `lc = 16` wrote 0 into the header while
/// the encoder's model clamped to 8, so the payload described a different model than
/// the one that coded it, and `lc = 9..=15` wrote a value the reader rejects - a
/// writer emitting an archive it cannot read. The clamp has to happen in the same
/// place the model clamps, or the header and the model drift apart again.
#[inline]
pub fn params_byte(lc: u32, lp: u32, mixed_literals: bool, lit_mix: bool) -> u8 {
    (lc.min(MAX_LIT_CTX_BITS) & 0x0F) as u8
        | ((lp.min(MAX_LIT_POS_BITS) & 0x03) as u8) << PARAMS_LP_SHIFT
        | if mixed_literals {
            PARAMS_MIXED_LITERALS
        } else {
            0
        }
        | if lit_mix { PARAMS_LITERAL_MIX } else { 0 }
}

/// Split a method-26 parameters byte into `lc`, `lp` and whether the mixed literal
/// model was used.
#[inline]
fn parse_params(method: u8, byte: u8) -> Result<(u32, u32, bool, bool)> {
    if byte & PARAMS_LITERAL_MIX != 0
        && !matches!(
            method,
            METHOD_LZ_MIX | METHOD_LZ_MIX2 | METHOD_LZ_MIX_SSE | METHOD_LZ_MIX2_SSE
        )
    {
        return Err(Error::Corrupt("reserved bits set in LZ parameters byte"));
    }
    // The mixture reads the order-2 (`lit2`) and joint (`lit3`) tables, which are
    // only allocated when the mixed-literal bit is set. A payload claiming the
    // mixture without them used to index an empty slice and panic the decoder, so
    // the pair is rejected here: it is never emitted, and corrupt input must not
    // be able to turn into a panic.
    if byte & PARAMS_LITERAL_MIX != 0 && byte & PARAMS_MIXED_LITERALS == 0 {
        return Err(Error::Corrupt(
            "LZ parameters byte selects the literal mixture without its tables",
        ));
    }
    Ok((
        (byte & 0x0F) as u32,
        ((byte & PARAMS_LP_MASK) >> PARAMS_LP_SHIFT) as u32,
        byte & PARAMS_MIXED_LITERALS != 0,
        byte & PARAMS_LITERAL_MIX != 0,
    ))
}

/// Largest block that will use the dictionary path: a dictionary helps small
/// blocks (that is its purpose), and the encoder builds a `dictionary ++ block`
/// window, so an unbounded block would double peak encoder memory for no gain.
pub const MAX_DICT_BLOCK: usize = 32 << 20;

pub const MIN_MATCH: usize = 2;

/// Shortest match that can pay for its distance, in the spirit of the
/// match-length limits in zstd and LZMA: coding a 2-byte match at a large
/// offset costs more than the two literals it replaces.
#[inline]
/// The shortest match the parse will take at a distance.
///
/// Swept at `balanced` over the nine tuning corpora: raising the far tier from 4 to 5
/// bytes is +0.006 % of the archive (62,164,385 B against 62,160,908 B) for about 3 %
/// of pack speed - a wash, so the tiers stay as they are. The measured point is here
/// so a later round starts from it instead of re-running it.
pub fn min_len_for_dist(dist1: u32) -> usize {
    match dist1 {
        0..=255 => 2,
        256..=16383 => 3,
        _ => 4,
    }
}
pub const MAX_MATCH: usize = MATCH_LEN_MAX;

/// One alternate parse for [`LzParams::parse_alts`]: fields left `None` keep the
/// profile's value.
#[derive(Debug, Clone, Copy, Default)]
pub struct ParseAlt {
    /// Price-refresh chunk size; see [`LzParams::price_refresh`].
    pub price_refresh: Option<usize>,
    /// `(depth, long_depth)` for the match finder.
    pub finder: Option<(u32, Option<u32>)>,
}

/// Operating point for the LZ codec.
#[derive(Debug, Clone, Copy)]
pub struct LzParams {
    /// Literal *position* context bits (`lp` in LZMA terms), 0..=3.
    ///
    /// The literal model indexes by the previous byte today, so this is 0 for every
    /// preset and every archive written so far. The field exists so that adding the
    /// position context later is model work, not another format revision: it already
    /// travels in the self-describing parameters byte, and a decoder that does not
    /// implement it refuses the payload instead of guessing.
    pub lit_pos_bits: u32,
    /// Longest distance the encoder may reference; the decoder therefore needs
    /// a history window of this many bytes.
    pub dict_size: u32,
    /// Hash-chain search depth; higher = better matches, slower.
    pub depth: u32,
    /// Stop searching once a match this long is found.
    pub nice_len: usize,
    /// Commit-and-skip threshold (0 disables): once the longest candidate at a
    /// position reaches this length, the parse spends those bytes as one match and
    /// the interior positions are inserted into the tree without being searched.
    ///
    /// This is LZMA's `Skip` and it is the only lever here that cuts the *number*
    /// of searches, which is what the encoder is actually bound by: 15.0 M tree
    /// walks over 142.2 M dependent cache misses, ~4 s of a 6.5 s encode. It was
    /// pinned to `nice_len` (273 = the maximum match), so it fired only on a
    /// 273-byte match and the heuristic was effectively off. Measured on one
    /// thread, 21.4 MB inputs, against skipping off (the original engine's `notes` an earlier sweep):
    ///
    /// | skip | tree time | tree bytes | file time | file bytes |
    /// |---:|---:|---:|---:|---:|
    /// | off | 6.51 s | 8,125,017 | 6.68 s | 8,214,836 |
    /// | 64 | 6.36 s | 8,123,178 | 6.61 s | 8,218,798 |
    /// | 32 | 5.87 s | 8,143,274 | 6.11 s | 8,223,136 |
    /// | 16 | 5.55 s | 8,176,934 | 5.85 s | 8,263,784 |
    ///
    /// The ladder in work rather than in seconds, on the 21.4 MB file (the counter
    /// does not care what else is running on the box):
    ///
    /// | skip | finder calls | tree steps | bytes compared |
    /// |---:|---:|---:|---:|
    /// | off | 15,048,766 | 142,200,942 | 457,844,381 |
    /// | 32 | 12,170,562 | 113,427,024 | 165,656,359 |
    /// | 20 | 10,821,091 | 97,454,173 | 121,577,556 |
    /// | 16 | 9,893,917 | 86,089,884 | 98,770,392 |
    ///
    /// 16 is the point taken: 31% fewer tree steps and 78% fewer bytes compared than
    /// no skipping, for +0.64%/+0.60% bytes (tree/file), which leaves the archive at
    /// +1.93%/+1.49% against `7zr -mx9` - inside the band the user authorised, and
    /// the trade the whole `balanced` profile is now built around. 32 costs
    /// +0.22%/+0.10% for 20% of the steps back, and is the fallback if the band ever
    /// has to tighten.
    pub skip_len: usize,
    /// Use the price-weighted DP parser instead of greedy+lazy.
    pub optimal: bool,
    /// Chunk size for DP price refreshes, floored at 1024 by [`encode_optimal`].
    ///
    /// It used to say "0 = one chunk for the whole block", which is not what the code
    /// does (`let chunk = p.price_refresh.max(1024)`), and one chunk per block is not
    /// something this parser can afford anyway: the cost plane is `u32` and a chunk
    /// whose cumulative literal cost passes `INF` (2^30) stops relaxing, because
    /// `relax` compares `cost < costs[at]` while the saturating add pins every later
    /// position at `u32::MAX`. At one bit per bit - eight bits, sixteen price units a
    /// bit, times the 120 % multiplier, so ~154 per literal - that is about 7 MB of
    /// literals in one chunk; a badly modelled byte costs up to 4800, so ~220 KB. A
    /// caller who sets this to a whole 8 MB block is past the cliff on the first block
    /// whose literals are modelled badly. Nothing shipped goes above 8 KiB, and the
    /// output stays *correct* past the cliff (positions the plane cannot reach fall
    /// back to literals), so the failure is a silent ratio collapse, not a bad archive.
    pub price_refresh: usize,
    /// Extra parse settings the encoder measures and keeps the best of.
    ///
    /// Everything here only steers how candidates are *found* and how often the
    /// parser re-snapshots its prices; none of it reaches the payload header, so
    /// the decoder follows whichever parse won. That makes a min over several
    /// parses free in bytes and costs only encode time, which is why it is worth
    /// doing: no single setting wins everywhere. On the 20.4 MiB tree a 2048-byte
    /// price refresh beats 8192 by 8,162 B at `balanced` while on a source-only
    /// tree it loses 1,273 B, and the deep dense walk that wins on text costs
    /// 0.28% on `GodotSharp.dll` (the original engine's `notes`, an earlier sweep).
    pub parse_alts: [Option<ParseAlt>; 2],
    /// Depth of the sparse 8-byte chain, or `None` for the historical
    /// `(depth / 4).clamp(8, 64)`.
    ///
    /// The 8-byte chain holds only positions that agree on eight bytes, so it is
    /// far sparser than the 4-byte chain and a deep walk through it is cheap. That
    /// is the lever for trading the dense chain's depth (whose cost dominates
    /// encode) against ratio: measured in the original engine's `the profile notes` and `the report`.
    pub long_depth: Option<u32>,
    /// Use the binary-tree finder instead of hash chains. Measured in
    /// `the measurement log`: it visits `O(log candidates)` nodes and prunes by suffix
    /// order, so it keeps the distant long matches a truncated chain drops.
    pub use_bt: bool,
    /// Relax every length of every candidate in the DP (the default), or only the
    /// shortest and the longest one. The full loop costs
    /// `candidates x match_length` per position, which is pathological on
    /// repetitive data where every position sees long matches; a bounded set is
    /// what LZMA and zstd's `btopt` actually use.
    pub fast_lengths: bool,
    /// Literal context bits written into the payload header: the literal coder
    /// is indexed by the top `lit_ctx_bits` of the previous byte, so `lc=6` gives
    /// 64 contexts of 768 probabilities. The decoder reads the value from the
    /// payload, so this is a free per-block choice (no format change).
    pub lit_ctx_bits: u32,
    /// Code literals with the mixed order-1/order-2 model. Written into the
    /// payload parameters byte: the decoder follows the payload, not its own
    /// defaults.
    pub mixed_literals: bool,
    /// Code literals with the learned probability-domain mixture (methods 27/28).
    pub lit_mix: bool,
    /// Inputs of that mixture: 2 (order-1 + order-2, method 28) or 3 (plus the
    /// joint context, method 27). Ignored when `lit_mix` is false.
    pub lit_mix_inputs: u8,
    /// Run the mixture's output through the secondary estimation stage
    /// ([`crate::lz::models::Apm`]). Rides on the mixture: it refines a blended
    /// probability, so it is only meaningful with `lit_mix` set, and the writer
    /// normalises it away otherwise.
    pub lit_sse: bool,
    /// Percent multiplier on the literal price the optimal parse uses, in
    /// hundredths of the model's own price.
    ///
    /// This was an empirical calibration, and the mechanism it guessed at has since
    /// been found and fixed: the parser priced one literal table while the coder
    /// emitted a blend of three plus an APM ([`LiteralCoder`]), so the price was
    /// wrong by the mixture's gain and a global multiplier papered over it. With the
    /// coder priced exactly, the multiplier is nearly inert: on the ten tuning
    /// corpora at the shipped `balanced` point, 100 and 120 give byte-identical
    /// archives (measured), while on a 100 KB synthetic text sample 120 is 0.5 %
    /// smaller than 100. With no measured gain from moving it, 120 stays - the fudge
    /// is now a second-order term rather than the thing holding the parse together,
    /// and the knob remains the documented place to re-tune the literal model.
    ///
    /// The original sweep, taken when the price came from one table: on a
    /// 5.77 MB managed assembly, one 8 MiB block: 100 -> 1,030,312 B,
    /// 110 -> 1,020,623, 120 -> 1,012,741, 125 -> 1,015,244, 135 -> 1,020,xxx,
    /// 150 -> 1,026,255. On a native DLL: 1,154,831 -> 1,145,656 at 120. On the
    /// 61-file benchmark tree (the number that decides, because that is the
    /// archive people ship): 100 -> 8,280,000 B, 110 -> 8,259,917,
    /// **120 -> 8,241,718**, 125 -> 8,244,883, 135 -> 8,257,557. 120 was the
    /// shipped point until the price became exact.
    pub literal_price_percent: u32,
    /// Price units charged on top of the coder's own direct-bit term for a
    /// distance of 128 bytes or more (`models::price_dist`).
    ///
    /// The coder emits `num_direct - 4` direct bits plus four through the align
    /// tree, so `0` is the arithmetic price of the symbol it codes. `64` is the
    /// historical four-bit over-charge, and it is *load-bearing for a lane that
    /// prices its literals through one table*: such a parse reads literals as
    /// cheap, so making far matches look cheap too makes it take them.
    ///
    /// The two settings are one balance with [`Self::literal_price_percent`], and
    /// an earlier sweep measured them together - `codec::lz_balanced()` ships the honest
    /// pair (100, 0), every other lane keeps the historical (120, 64). The grid,
    /// the per-corpus table and the reason the pair cannot be split are on
    /// `models::price_dist`. Encoder-only: it moves the parse, never a byte the
    /// decoder reads.
    pub dist_price_bias: u32,
    /// DP slots per position: 1 is the historical single-node parser, 2 tracks
    /// "arrived after a match" and "arrived after a literal" separately.
    ///
    /// The cheapest path into a position is not automatically the best one to
    /// continue from - everything after it is priced by the arrival state and the
    /// live repeat offsets - which is why richer candidate sets measured *worse*
    /// than shallow ones (the original engine's `notes` an earlier sweep). Encoder-only.
    pub dp_slots: u8,
    /// Longest distance the 4-byte hash chain is walked (`usize::MAX` = unbounded).
    ///
    /// Encoder-only: it bounds a search, it never moves a byte the decoder reads.
    /// See [`crate::lz::finder::MatchFinder::h4_dist`] for why bounding it is nearly
    /// free, and `codec::lz_balanced` for the measured point.
    pub h4_dist: usize,
}

impl LzParams {
    /// Balanced operating point. `depth` and `price_refresh` come from a measured
    /// sweep (the measurement log, "parsing knobs"): 256 deep chains and 16 KiB price
    /// windows beat 128/64 KiB by 0.64% geometric mean on the five test corpora
    /// for ~15% more encode time. Deeper (512) buys another 0.25% for ~30% time
    /// and is what `max()` uses.
    pub fn balanced() -> Self {
        Self {
            lit_pos_bits: 0,
            dict_size: 64 << 20,
            // 16 dense-chain steps plus 512 sparse-chain steps. Measured on the
            // five 4 MiB slices (text, C source, csv, xml, executable): depth 32
            // gives 5,634,223 B in 44.2 s, depth 16 gives 5,634,387 B in 34.9 s,
            // i.e. +164 bytes (+0.003%) for 27% less encode time. The dense walk
            // only has to find the near matches; the 8-byte chain is what reaches
            // the distant long ones, and it is unchanged here.
            depth: 16,
            long_depth: Some(128),
            nice_len: 273,
            skip_len: 20,
            optimal: true,
            // 8192 rather than the 16384 measured for the old 1 MiB blocks: with 8 MiB
            // solid blocks the DP's stale prices span more data. Same sweep shape as
            // `max` (the original engine's `notes` an earlier sweep): on the 20.4 MiB tree, 8192 gives
            // 8,133,745 B, 4096 gives 8,135,058 B and 16384 gave 8,145,053 B, with
            // encode time unchanged (8.4 s vs 9.2 s at 8 threads).
            price_refresh: 1 << 13,
            // No alternate parse configuration. It used to re-parse a prefix with a
            // 2048-byte price refresh and keep the smaller result; after the DP went
            // to three slots and the sparse chain to 128 steps it never won on the
            // tree, the 21.4 MB file, or any of the six classes (identical bytes on
            // both headline shapes), and it cost a quarter of the parse. `max` keeps
            // its own alternate.
            parse_alts: [None, None],
            // The binary tree, with the splice insert and the 2-byte table, is
            // faster *and* smaller than the chains on the tree: 8,095,990 B in
            // 11,775 ms against 8,099,486 in 14,050 ms at 16 MiB blocks, one
            // thread (min of three, interleaved). On the single 21.4 MB file it is
            // 11,378 ms against 16,808 (the original engine's `notes` an earlier sweep).
            //
            // What kept it out for a round was a fabricated match: the walk caches
            // the prefix it already knows (`len0`, `len1`) from the *ordering*
            // invariant, so a tree that is out of order reports a length whose
            // bytes do not agree, and that encodes self-consistently into the wrong
            // content. The cause was the third insert bug - ordering a node by the
            // caller's chunk-clamped `max_len` - and with the block's own limit as
            // the key the whole corpus round-trips, including the sqlite image that
            // used to fail at 1568162. `bt::tests::page_repeats_never_yield_a_
            // fabricated_match` drives that shape (page repeats, one insert per
            // position, depth 16) through `find_audit` and fails if it returns.
            //
            // `max` and the greedy profile (`--profile fast`) keep the chains: at
            // `max` the tree is 31.6% faster but 0.19% larger, and `max` exists to
            // spend time on ratio. `--speed` is not a profile - it shrinks the
            // block size of whichever profile is selected - so it now uses the tree
            // too, which measured 0.15-0.21% larger at 1 MiB blocks for -7.3% time
            // on the tree and +3.8% on the file (the original engine's `notes` an earlier sweep).
            use_bt: true,
            fast_lengths: false,
            lit_ctx_bits: SHIPPED_LIT_CTX_BITS,
            mixed_literals: true,
            lit_mix: false,
            lit_mix_inputs: 2,
            lit_sse: false,
            literal_price_percent: 120,
            dist_price_bias: 64,
            // One DP slot. The ladder measured on this box with the rest of
            // `balanced` fixed: three slots against six is 0.83x time for +0.17%
            // bytes (tree), four is 0.95x for +0.14%, and one against three is
            // 0.52-0.68x for +0.28%/+0.38% (tree/file, 21.4 MB each, one thread,
            // the original engine's `notes` an earlier sweep). One is the point that makes the parse stop
            // being the budget: it drops the DP from 1.45 G relax lengths to
            // 0.50 G and 173.7 M rep-length compares to 74.3 M, which is more
            // than the 0.38% it costs. `max` keeps six: it exists to spend time.
            //
            // The slot count is also what decides whether a smaller hash table was
            // worth its ratio (see `BtFinder::new`): the two swaps interact, so
            // neither can be read off a sweep of the other.
            dp_slots: 1,
            h4_dist: usize::MAX,
        }
    }

    pub fn max() -> Self {
        Self {
            lit_pos_bits: 0,
            dict_size: 512 << 20,
            // 1024 rather than 512: on 1 MiB blocks the deeper walk is worth
            // 0.71% on `nci`, 0.05% on `samba`, 0.03% on `wiki4m` (the measurement log,
            // "match-finder depth"), and the max profile exists to spend time.
            // The block size bounds the cost, so the walk stays in cache.
            depth: 1024,
            nice_len: 273,
            skip_len: 0,
            optimal: true,
            // Prices are re-snapshotted every 8192 bytes. The earlier 65536 was
            // four times staler than `balanced` and cost ratio for nothing: at
            // 1 MiB blocks, `nci` -0.80%, `dickens` -0.31%, `samba` -0.31%,
            // `xml` -0.13%, with encode time within 1.3% (the measurement log).
            price_refresh: 1 << 13,
            parse_alts: [
                Some(ParseAlt {
                    price_refresh: Some(1 << 10),
                    finder: None,
                }),
                None,
            ],
            long_depth: None,
            use_bt: false,
            fast_lengths: false,
            lit_ctx_bits: SHIPPED_LIT_CTX_BITS,
            mixed_literals: true,
            // Measured on the 61-file tree: 8,133,745 -> 8,123,722 B (-0.12%) for
            // 30% more decode time (818 ms -> 1,064 ms). That is a ratio-first
            // trade, so `max` takes it and `balanced` does not.
            lit_mix: true,
            lit_mix_inputs: 3,
            lit_sse: false,
            literal_price_percent: 120,
            dist_price_bias: 64,
            dp_slots: 6,
            h4_dist: usize::MAX,
        }
    }
    pub fn greedy() -> Self {
        Self {
            lit_pos_bits: 0,
            dict_size: 16 << 20,
            depth: 32,
            nice_len: 32,
            skip_len: 32,
            optimal: false,
            price_refresh: 0,
            parse_alts: [None, None],
            long_depth: None,
            use_bt: false,
            fast_lengths: false,
            lit_ctx_bits: SHIPPED_LIT_CTX_BITS,
            mixed_literals: true,
            lit_mix: false,
            lit_mix_inputs: 3,
            lit_sse: false,
            literal_price_percent: 120,
            dist_price_bias: 64,
            dp_slots: 1,
            h4_dist: usize::MAX,
        }
    }

    /// Same operating point with a bounded length set per candidate.
    pub fn with_fast_lengths(mut self) -> Self {
        self.fast_lengths = true;
        self
    }

    /// Same operating point with the binary-tree finder.
    pub fn with_bt(mut self) -> Self {
        self.use_bt = true;
        self
    }
}

/// Declared decoder memory: output history plus model tables and coder state.
pub fn decoder_mem_bytes(window: u32, lit_pos_bits: u32) -> u64 {
    // `size_of::<LzModels>()` is the struct; the literal table hangs off a `Vec`
    // and is the bigger half at `lc=6` (98 KiB), so count it explicitly.
    let models = std::mem::size_of::<LzModels>() as u64
        + LzModels::heap_bytes_for_lit_ctx_bits_lp(SHIPPED_LIT_CTX_BITS, lit_pos_bits);
    window as u64 + models + 4096
}

/// Declared decoder memory for one block. Blocks are independent, so the history
/// the decoder must keep is the block itself, never more than the configured
/// window: declaring `dict_size` would over-report by orders of magnitude at the
/// default 1 MiB block size, and a container that sizes a decoder pool from this
/// number deserves the real figure.
pub fn decoder_mem_bytes_for_block(dict_size: u32, block_len: usize, lit_pos_bits: u32) -> u64 {
    let window = (block_len as u64).min(dict_size as u64) as u32;
    decoder_mem_bytes(window, lit_pos_bits)
}

/// The same figure for a payload that uses the mixed literal model, which keeps
/// a second (byte-two-back) literal table alive: 384 KiB that a pool sizing
/// itself per block would otherwise not reserve.
pub fn decoder_mem_bytes_for_mixed_block(
    dict_size: u32,
    block_len: usize,
    lit_pos_bits: u32,
) -> u64 {
    decoder_mem_bytes_for_block(dict_size, block_len, lit_pos_bits)
        + LzModels::heap_bytes_for_mixed()
}

struct Enc<'a> {
    rc: RangeEncoder<'a>,
    m: LzModels,
    reps: [u32; 4],
    state: usize,
    /// Code literals with the mixed order-1/order-2 model (payload bit
    /// [`PARAMS_MIXED_LITERALS`]); `false` keeps the historical coding.
    mixed_literals: bool,
    lit_mix: bool,
    /// Secondary estimation on the mixture's output (`lit_sse`).
    lit_sse: bool,
    pmix: crate::lz::models::ProbMix,
    apm: crate::lz::models::Apm,
}

impl<'a> Enc<'a> {
    fn new(
        out: &'a mut Vec<u8>,
        lit_ctx_bits: u32,
        lit_pos_bits: u32,
        mixed_literals: bool,
        lit_mix: bool,
        lit_mix_inputs: u8,
        lit_sse: bool,
    ) -> Self {
        Self {
            rc: RangeEncoder::new(out),
            m: if mixed_literals {
                LzModels::with_mixed_literals_lp(lit_ctx_bits, lit_pos_bits)
            } else {
                LzModels::with_lit_ctx_bits_lp(lit_ctx_bits, lit_pos_bits)
            },
            reps: [0; 4],
            state: 0,
            mixed_literals,
            lit_mix,
            lit_sse: lit_mix && lit_sse,
            pmix: crate::lz::models::ProbMix::new(
                crate::lz::models::JOINT_CTXS,
                lit_mix_inputs as usize,
            ),
            apm: crate::lz::models::Apm::new(),
        }
    }

    #[inline]
    fn pos_state(pos: usize) -> usize {
        pos & (POS_STATES - 1)
    }

    fn literal(&mut self, data: &[u8], pos: usize) {
        let prev = if pos > 0 { data[pos - 1] } else { 0 };
        let match_byte = self.match_byte(data, pos);
        let ctx = self.m.lit_offset_at(prev, pos);
        let ps = Self::pos_state(pos);
        self.rc.encode_bit(&mut self.m.is_match[self.state][ps], 0);
        let state = self.state;
        let _ = state;
        let byte = data[pos];
        if self.lit_mix && match_byte.is_none() {
            let prev2 = if pos > 1 { data[pos - 2] } else { 0 };
            let base = LzModels::lit2_offset(prev2);
            let jbase = crate::lz::models::joint_offset(prev, prev2);
            // The input count is fixed for the stream, so it is chosen once here
            // instead of branching per bit inside the mixture.
            let a1: &mut [crate::rc::Prob; LIT_SIZE] =
                (&mut self.m.lit[ctx..ctx + LIT_SIZE]).try_into().unwrap();
            let a2: &mut [crate::rc::Prob; LIT_SIZE] = (&mut self.m.lit2
                [base..base + LIT_SIZE])
                .try_into()
                .unwrap();
            let a3: &mut [crate::rc::Prob; LIT_SIZE] = (&mut self.m.lit3
                [jbase..jbase + LIT_SIZE])
                .try_into()
                .unwrap();
            match (self.pmix.n, self.lit_sse) {
                (3, true) => encode_literal_pmix::<3, true>(
                    &mut self.rc, a1, a2, a3, &mut self.pmix, &mut self.apm, byte,
                ),
                (3, false) => encode_literal_pmix::<3, false>(
                    &mut self.rc, a1, a2, a3, &mut self.pmix, &mut self.apm, byte,
                ),
                (_, true) => encode_literal_pmix::<2, true>(
                    &mut self.rc, a1, a2, a3, &mut self.pmix, &mut self.apm, byte,
                ),
                (_, false) => encode_literal_pmix::<2, false>(
                    &mut self.rc, a1, a2, a3, &mut self.pmix, &mut self.apm, byte,
                ),
            }
        } else if self.mixed_literals && match_byte.is_none() {
            let prev2 = if pos > 1 { data[pos - 2] } else { 0 };
            let base = LzModels::lit2_offset(prev2);
            encode_literal_mixed(
                &mut self.rc,
                &mut self.m.lit[ctx..ctx + LIT_SIZE],
                &mut self.m.lit2[base..base + LIT_SIZE],
                byte,
            );
        } else {
            encode_literal(
                &mut self.rc,
                &mut self.m.lit[ctx..ctx + LIT_SIZE],
                match_byte,
                byte,
            );
        }
        self.state = state_update_char(self.state);
    }

    fn match_byte(&self, data: &[u8], pos: usize) -> Option<u8> {
        if self.state >= 7 {
            let d = self.reps[0] as usize + 1;
            if d <= pos {
                return Some(data[pos - d]);
            }
        }
        None
    }

    /// Emit a match: `len >= 2` at distance `dist + 1`, or `len == 1` for a
    /// short repeat. Reuses a repeat-offset code when the distance matches one,
    /// which is always cheaper than re-coding it.
    fn emit_match(&mut self, data: &[u8], pos: usize, len: usize, dist: u32) {
        // `len == 1` is only expressible as a short *rep 0* repeat: `encode_len`
        // subtracts `MATCH_LEN_MIN` and would underflow on any other path (a panic in
        // debug, a silently different length in release). Nothing in the parse can
        // reach it today - the DP's short-rep relax always uses `reps[0]` and greedy
        // requires `MIN_MATCH` - but this is a codec whose contract is "no panic, no
        // silent misdecode", so the invariant is stated where it is relied on.
        debug_assert!(
            len >= MIN_MATCH || self.reps.first() == Some(&dist),
            "a length-1 match must be a rep-0 repeat"
        );
        let ps = Self::pos_state(pos);
        self.rc.encode_bit(&mut self.m.is_match[self.state][ps], 1);
        if let Some(idx) = self.reps.iter().position(|&r| r == dist) {
            self.rc.encode_bit(&mut self.m.is_rep[self.state], 1);
            if idx == 0 {
                self.rc.encode_bit(&mut self.m.is_rep_g0[self.state], 0);
                if len == 1 {
                    self.rc
                        .encode_bit(&mut self.m.is_rep0_long[self.state][ps], 0);
                    self.state = state_update_short_rep(self.state);
                    return;
                }
                self.rc
                    .encode_bit(&mut self.m.is_rep0_long[self.state][ps], 1);
            } else {
                self.rc.encode_bit(&mut self.m.is_rep_g0[self.state], 1);
                if idx == 1 {
                    self.rc.encode_bit(&mut self.m.is_rep_g1[self.state], 0);
                } else {
                    self.rc.encode_bit(&mut self.m.is_rep_g1[self.state], 1);
                    self.rc
                        .encode_bit(&mut self.m.is_rep_g2[self.state], (idx == 3) as u32);
                }
                let r = self.reps[idx];
                self.reps.copy_within(0..idx, 1);
                self.reps[0] = r;
            }
            encode_len(&mut self.rc, &mut self.m.rep_len, ps, len);
            self.state = state_update_rep(self.state);
        } else {
            self.rc.encode_bit(&mut self.m.is_rep[self.state], 0);
            encode_len(&mut self.rc, &mut self.m.len, ps, len);
            encode_dist(&mut self.rc, &mut self.m.dist, dist);
            self.reps.copy_within(0..3, 1);
            self.reps[0] = dist;
            self.state = state_update_match(self.state);
        }
        let _ = data;
    }
}

/// The wrapper method id that states which literal coder a stream uses.
///
/// The three choices are not independent bits of one byte: every bit of the
/// parameters byte is spoken for, so the id carries both the input count of the
/// mixture and whether the estimation stage follows it. `lit_sse` without
/// `lit_mix` is normalised away here because the stage refines a blended
/// probability - with no blend there is nothing to refine.
#[inline]
fn lz_method(p: &LzParams) -> u8 {
    match (p.lit_mix, p.lit_sse, p.lit_mix_inputs) {
        (false, _, _) => METHOD_LZ_SELF,
        (true, false, 0..=2) => METHOD_LZ_MIX2,
        (true, false, _) => METHOD_LZ_MIX,
        (true, true, 0..=2) => METHOD_LZ_MIX2_SSE,
        (true, true, _) => METHOD_LZ_MIX_SSE,
    }
}

/// Parse-knob overrides read once from the environment (an earlier sweep parse lane).
///
/// Every field is `None` unless its variable is set, and [`with_env_overrides`]
/// returns the caller's `LzParams` *by value unchanged* when nothing is set, so
/// the shipped profiles are byte-identical with the hooks unset. The point of
/// the hooks is measurement: one knob at a time against the shipped `balanced`
/// point, with no rebuild between arms.
///
/// | variable | field | unset = |
/// |---|---|---|
/// | `CAT_LZ_SKIP` | [`LzParams::skip_len`] (0 = off) | profile value |
/// | `CAT_LZ_DEPTH` | [`LzParams::depth`] | profile value |
/// | `CAT_LZ_LONG` | [`LzParams::long_depth`] (0 = chains only) | profile value |
/// | `CAT_LZ_PRICE` | [`LzParams::price_refresh`] | profile value |
/// | `CAT_LZ_DP` | [`LzParams::dp_slots`] | profile value |
/// | `CAT_LZ_ALTS` | `parse_alts[0].price_refresh` (0 = off) | profile value |
///
/// `CAT_LZ_ALTS` is wired but inert as of this commit: `parse_alts` has no
/// consumer anywhere in the encode path (`grep parse_alts src/` finds only the
/// field and the constructors that clear it), so no value of it can move a
/// byte. It is kept so the question stays answerable without a patch.
///
/// Gating at the encode entry rather than in the constructors is deliberate:
/// `codec::lz_balanced()` builds its point from `LzParams::max()` and then
/// overrides the parse fields, so an override applied inside a constructor
/// would be clobbered before it reached the parser. A knob that only works on
/// the profile it was not measured on is worse than no knob.
#[derive(Debug, Clone, Copy, Default)]
struct ParseEnvOverrides {
    skip_len: Option<usize>,
    depth: Option<u32>,
    long_depth: Option<Option<u32>>,
    price_refresh: Option<usize>,
    dp_slots: Option<u8>,
    alt_price_refresh: Option<usize>,
}

fn env_num(name: &str) -> Option<u64> {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
}

fn read_parse_env() -> ParseEnvOverrides {
    ParseEnvOverrides {
        skip_len: env_num("CAT_LZ_SKIP").map(|v| v as usize),
        depth: env_num("CAT_LZ_DEPTH").map(|v| v as u32),
        long_depth: env_num("CAT_LZ_LONG").map(|v| if v == 0 { None } else { Some(v as u32) }),
        price_refresh: env_num("CAT_LZ_PRICE").map(|v| v as usize),
        dp_slots: env_num("CAT_LZ_DP").map(|v| v as u8),
        alt_price_refresh: env_num("CAT_LZ_ALTS").map(|v| v as usize),
    }
}

/// The overrides, read once per process. A block loop calls this per block, so
/// the `OnceLock` matters: `std::env::var` takes the process environment lock
/// and would serialise a pool of encoders.
fn parse_env() -> &'static ParseEnvOverrides {
    static ENV: std::sync::OnceLock<ParseEnvOverrides> = std::sync::OnceLock::new();
    ENV.get_or_init(read_parse_env)
}

/// Apply the environment overrides to a copy of `p`. Returns `*p` unchanged
/// when no variable is set, so an unhooked build is byte-identical.
fn with_env_overrides(p: &LzParams) -> LzParams {
    let e = parse_env();
    let mut q = *p;
    if let Some(v) = e.skip_len {
        q.skip_len = v;
    }
    if let Some(v) = e.depth {
        q.depth = v;
    }
    if let Some(v) = e.long_depth {
        q.long_depth = v;
    }
    if let Some(v) = e.price_refresh {
        q.price_refresh = v;
    }
    if let Some(v) = e.dp_slots {
        q.dp_slots = v;
    }
    if let Some(v) = e.alt_price_refresh {
        q.parse_alts[0] = if v == 0 {
            None
        } else {
            Some(ParseAlt {
                price_refresh: Some(v),
                finder: None,
            })
        };
    }
    q
}

/// Encode one block. Tiny or incompressible inputs come back as stored blocks.
pub fn encode_block(data: &[u8], p: &LzParams) -> Vec<u8> {
    let owned = with_env_overrides(p);
    let p = &owned;
    let mut out = Vec::with_capacity(data.len() / 3 + 32);
    if data.len() < 16 {
        out.push(METHOD_STORED);
        out.extend_from_slice(data);
        return out;
    }
    out.push(lz_method(p));
    let mixed = wants_mixed_literals(p);
    out.push(params_byte(
        p.lit_ctx_bits,
        p.lit_pos_bits,
        mixed,
        p.lit_mix,
    ));
    out.push(METHOD_LZ);
    write_varint(
        &mut out,
        if mixed {
            decoder_mem_bytes_for_mixed_block(p.dict_size, data.len(), p.lit_pos_bits)
        } else {
            decoder_mem_bytes_for_block(p.dict_size, data.len(), p.lit_pos_bits)
        },
    );
    let body_start = out.len();
    {
        let mut e = Enc::new(
            &mut out,
            p.lit_ctx_bits,
            p.lit_pos_bits,
            mixed,
            p.lit_mix,
            p.lit_mix_inputs,
            p.lit_sse,
        );
        if p.optimal {
            encode_optimal(&mut e, data, p, 0, None, None);
        } else {
            encode_greedy(&mut e, data, p, 0, None);
        }
        e.rc.finish();
    }
    let payload_len = out.len() - body_start;
    if payload_len >= data.len() {
        let mut stored = Vec::with_capacity(data.len() + 1);
        stored.push(METHOD_STORED);
        stored.extend_from_slice(data);
        return stored;
    }
    out
}

/// Encode a block behind the word transform (method 6).
///
/// The transform is applied first, the LZ engine encodes the tokenised stream,
/// and the tokenised length is stored so the decoder knows what to expand to.
/// Falls back to a plain block when the transform cannot shrink the input.
pub fn encode_words_block(data: &[u8], p: &LzParams) -> Vec<u8> {
    let tokenised = crate::filters::words_encode(data);
    if tokenised.len() >= data.len() {
        return encode_block(data, p);
    }
    encode_tokenised_words_block(&tokenised, data.len(), p)
}

/// Encode an already-tokenised stream (see [`encode_words_block`]).
///
/// Split out for the same reason as the fast lane's twin: a caller comparing the token
/// form against the plain one holds the token stream already, and calling
/// `encode_words_block` with the raw bytes would transform them a second time - and,
/// when the transform does not shrink, run a whole duplicate `encode_block` for a
/// payload the caller already has. Returns an empty vector when the wrapper cannot beat
/// a stored block, which the caller reads as "not worth it".
pub fn encode_tokenised_words_block(tokenised: &[u8], raw_len: usize, p: &LzParams) -> Vec<u8> {
    tokenised_wrapper(METHOD_LZ_WORDS, tokenised, raw_len, p)
}

/// [`encode_tokenised_words_block`] over a one-byte-code token stream.
pub fn encode_tokenised_words_block_1b(
    tokenised: &[u8],
    raw_len: usize,
    p: &LzParams,
) -> Vec<u8> {
    tokenised_wrapper(METHOD_LZ_WORDS_1B, tokenised, raw_len, p)
}

fn tokenised_wrapper(method: u8, tokenised: &[u8], raw_len: usize, p: &LzParams) -> Vec<u8> {
    let inner = encode_block(tokenised, p);
    let mut out = Vec::with_capacity(inner.len() + 8);
    out.push(method);
    write_varint(&mut out, tokenised.len() as u64);
    out.extend_from_slice(&inner);
    // The token stream may be incompressible where the original was not; a
    // wrapper that does not beat the plain block is not worth its header.
    if out.len() >= raw_len || inner.len() == tokenised.len() + 1 {
        return Vec::new();
    }
    out
}

/// Encode with a pre-filter applied. `filter` must be a known id; the filtered
/// bytes are what the coder sees, and the decoder undoes the filter.
pub fn encode_filtered_block(data: &[u8], p: &LzParams, filter: u8) -> Vec<u8> {
    encode_strided_block(data, p, filter, 0)
}

/// Encode with a pre-filter whose parameters travel in the header. Only
/// [`crate::filters::FILTER_UP`] needs the extra field: its stride is inferred
/// per block, so the decoder cannot re-derive it.
pub fn encode_strided_block(data: &[u8], p: &LzParams, filter: u8, stride: u16) -> Vec<u8> {
    if filter == crate::filters::FILTER_NONE {
        return encode_block(data, p);
    }
    let filtered = if filter == crate::filters::FILTER_UP {
        let mut v = data.to_vec();
        crate::filters::up_encode(&mut v, stride as usize);
        v
    } else {
        crate::filters::encode(filter, data)
    };
    // The caller owns `lc`: `lit_ctx_for` already asks for the wider table when a
    // BCJ stream is coming, so hard-coding it here made every `lc` sweep on filtered
    // data a no-op (three values, byte-identical output) and hid whether the choice
    // was right for the *filtered* stream rather than the raw bytes.
    let lc = p.lit_ctx_bits;
    let mut out = Vec::with_capacity(filtered.len() / 3 + 32);
    out.push(lz_method(p));
    let mixed = wants_mixed_literals(p);
    out.push(params_byte(lc, p.lit_pos_bits, mixed, p.lit_mix));
    out.push(METHOD_LZ_FILTERED);
    out.push(filter);
    if filter == crate::filters::FILTER_UP {
        out.extend_from_slice(&stride.to_le_bytes());
    }
    write_varint(
        &mut out,
        if mixed {
            decoder_mem_bytes_for_mixed_block(p.dict_size, data.len(), p.lit_pos_bits)
        } else {
            decoder_mem_bytes_for_block(p.dict_size, data.len(), p.lit_pos_bits)
        },
    );
    let body_start = out.len();
    {
        let mut e = Enc::new(
            &mut out,
            lc,
            p.lit_pos_bits,
            mixed,
            p.lit_mix,
            p.lit_mix_inputs,
            p.lit_sse,
        );
        if p.optimal {
            encode_optimal(&mut e, &filtered, p, 0, None, None);
        } else {
            encode_greedy(&mut e, &filtered, p, 0, None);
        }
        e.rc.finish();
    }
    if out.len() - body_start >= data.len() {
        let mut stored = Vec::with_capacity(data.len() + 1);
        stored.push(METHOD_STORED);
        stored.extend_from_slice(data);
        return stored;
    }
    out
}

/// Encode a block that may reference `dict` as history (method 5).
///
/// The dictionary is treated as the bytes that came *before* the block: the
/// match finder is warmed with it and distances are measured in
/// `dict ++ block`, so a block that echoes dictionary material costs a match
/// instead of literals. Pre-filters are not combined with dictionaries: a filter
/// rewrites positions, and a dictionary shared between blocks has no single
/// filtered form. Falls back to the plain path (a payload the decoder reads
/// without any dictionary) when the block is too large to be worth the extra
/// window copy or when the dictionary is empty.
pub fn encode_dict_block(data: &[u8], p: &LzParams, dict: &[u8], dict_id: u32) -> Vec<u8> {
    // The index below is built with `p.depth`, so the override has to land
    // before it, not only inside `encode_block`.
    let owned = with_env_overrides(p);
    let p = &owned;
    if dict.is_empty() || data.len() > MAX_DICT_BLOCK {
        return encode_block(data, p);
    }
    // One-shot path: build the index for this call. Callers that encode many
    // blocks against one dictionary should build it once and call
    // `encode_dict_block_indexed`.
    let index = DictIndex::build(dict, p.depth, p.nice_len);
    encode_dict_block_indexed(data, p, dict, dict_id, &index)
}

/// Encode a dictionary block reusing an index built once for `dict` (see
/// [`DictIndex`]). The dictionary bytes must be the ones the index was built
/// from; the payload pins the length, so a mismatch is caught at decode.
pub fn encode_dict_block_indexed(
    data: &[u8],
    p: &LzParams,
    dict: &[u8],
    dict_id: u32,
    index: &DictIndex,
) -> Vec<u8> {
    if dict.is_empty() || data.len() > MAX_DICT_BLOCK || index.len() != dict.len() {
        return encode_dict_block(data, p, dict, dict_id);
    }
    // The window is `dictionary ++ block` and every match position is an offset
    // into it. Copying the dictionary here would cost O(dictionary) per block
    // again (measured 0.22 MiB/s with a 1 MiB dictionary on 4 KiB blocks), so the
    // window lives in a per-thread scratch buffer that keeps its dictionary
    // prefix between blocks. The prefix key is the index object's address: the
    // index is immutable and was built from exactly those bytes, so a hit means
    // the prefix is already correct.
    DICT_WINDOW.with(|cell| {
        let mut w = cell.borrow_mut();
        // The key carries the dictionary's fingerprint, not just its length: the
        // one-shot path builds a fresh index per call, and the allocator hands
        // the same address back for the next call with a *different* dictionary.
        // Keying on the address alone then reused a window built from the wrong
        // bytes, and the block was coded against history the decoder does not
        // have (fuzzing found it as "match distance beyond block start";
        // `dict_window_is_keyed_by_content_not_address` keeps it fixed).
        let key = (
            index as *const DictIndex as usize,
            dict.len(),
            index.fingerprint(),
        );
        if w.key != Some(key) {
            w.buf.clear();
            w.buf.extend_from_slice(dict);
            w.key = Some(key);
        }
        w.buf.truncate(dict.len());
        w.buf.extend_from_slice(data);
        encode_dict_window(&w.buf, dict.len(), p, dict_id, index)
    })
}

std::thread_local! {
    /// Scratch window for dictionary encodes; see `encode_dict_block_indexed`.
    static DICT_WINDOW: std::cell::RefCell<DictWindow> = std::cell::RefCell::new(DictWindow::default());
}

#[derive(Default)]
struct DictWindow {
    buf: Vec<u8>,
    /// `(index address, dictionary length, dictionary fingerprint)` the prefix
    /// was built from.
    key: Option<(usize, usize, u64)>,
}

/// Encode `window` (`dictionary ++ block`, `base` = dictionary length) and return
/// the complete payload. Split out so the caller can own the buffer.
fn encode_dict_window(
    window: &[u8],
    base: usize,
    p: &LzParams,
    dict_id: u32,
    index: &DictIndex,
) -> Vec<u8> {
    let data = &window[base..];

    let mut out = Vec::with_capacity(data.len() / 3 + 32);
    out.push(METHOD_LZ_SELF);
    // A dictionary block is never coded with mixed literals: its order-2
    // context reaches before the block start, which the window does not keep.
    out.push(params_byte(p.lit_ctx_bits, p.lit_pos_bits, false, false));
    out.push(METHOD_LZ_DICT);
    write_varint(&mut out, dict_id as u64);
    write_varint(&mut out, base as u64);
    write_varint(
        &mut out,
        decoder_mem_bytes_for_block(p.dict_size, data.len(), p.lit_pos_bits),
    );
    let body_start = out.len();
    {
        let mut e = Enc::new(
            &mut out,
            p.lit_ctx_bits,
            p.lit_pos_bits,
            false,
            false,
            3,
            false,
        );
        if p.optimal {
            encode_optimal(&mut e, window, p, base, Some(index), None);
        } else {
            encode_greedy(&mut e, window, p, base, Some(index));
        }
        e.rc.finish();
    }
    let payload_len = out.len() - body_start;
    if payload_len + 16 >= data.len() {
        // Dictionary coding lost: store the block instead. It is still a valid
        // payload for any decoder.
        let mut stored = Vec::with_capacity(data.len() + 1);
        stored.push(METHOD_STORED);
        stored.extend_from_slice(data);
        return stored;
    }
    out
}

/// The match finder the parser talks to: hash chains or a binary search tree.
/// Same interface and candidate form, so the parser cannot tell them apart.
pub enum Finder {
    Chains(MatchFinder),
    Bt(BtFinder),
}

impl Finder {
    #[inline]
    pub fn find(&self, data: &[u8], pos: usize, max_len: usize, out: &mut Vec<(u32, u32)>) {
        match self {
            Finder::Chains(f) => f.find(data, pos, max_len, out),
            Finder::Bt(f) => f.find(data, pos, max_len, out),
        }
    }

    /// Search at `pos` and insert it, hashing once (see
    /// [`finder::MatchFinder::find_and_insert`]). The binary-tree finder has no
    /// combined form: it links while it descends, so it already hashes once.
    #[inline]
    pub fn find_and_insert(
        &mut self,
        data: &[u8],
        pos: usize,
        max_len: usize,
        out: &mut Vec<(u32, u32)>,
    ) {
        match self {
            Finder::Chains(f) => f.find_and_insert(data, pos, max_len, out),
            Finder::Bt(f) => f.find_and_insert(data, pos, max_len, out),
        }
    }

    #[inline]
    pub fn insert(&mut self, data: &[u8], pos: usize) {
        match self {
            Finder::Chains(f) => f.insert(data, pos),
            Finder::Bt(f) => f.insert(data, pos),
        }
    }

    #[inline]
    pub fn inserted(&self) -> usize {
        match self {
            Finder::Chains(f) => f.inserted(),
            Finder::Bt(f) => f.inserted(),
        }
    }

    /// Length of a match at a fixed distance: finder-independent, so repeat-offset
    /// checks do not have to match on the variant.
    #[inline]
    pub fn len_at_dist(data: &[u8], pos: usize, dist: usize, max_len: usize) -> usize {
        MatchFinder::len_at_dist(data, pos, dist, max_len)
    }
}

fn build_finder(data: &[u8], p: &LzParams) -> Finder {
    build_finder_from(data, p, 0)
}

/// Finder whose structures cover `[origin, data.len())`: with a dictionary index
/// the dictionary bytes need no per-block arrays.
fn build_finder_from(data: &[u8], p: &LzParams, origin: usize) -> Finder {
    let window = (p.dict_size as usize).min(data.len().max(1));
    if p.use_bt {
        Finder::Bt(BtFinder::new(
            data.len(),
            window,
            p.nice_len,
            p.depth,
            origin,
        ))
    } else {
        Finder::Chains({
            let mut mf = MatchFinder::with_origin(data.len(), window, p.depth, p.nice_len, origin);
            if let Some(ld) = p.long_depth {
                mf.set_long_depth(ld);
            }
            mf.set_h4_dist(p.h4_dist);
            mf
        })
    }
}

#[inline]
fn insert_upto(mf: &mut Finder, data: &[u8], from: usize, to: usize) {
    let mut pos = from.max(mf.inserted());
    while pos < to {
        mf.insert(data, pos);
        pos += 1;
    }
}

fn encode_greedy(
    e: &mut Enc<'_>,
    data: &[u8],
    p: &LzParams,
    base: usize,
    dict: Option<&DictIndex>,
) {
    // With a dictionary index the per-block chains start at `base`; without one
    // the finder is warmed with the dictionary bytes.
    let mut mf = if dict.is_some() {
        build_finder_from(data, p, base)
    } else {
        build_finder(data, p)
    };
    if dict.is_none() {
        insert_upto(&mut mf, data, 0, base);
    }
    let mut cands: Vec<(u32, u32)> = Vec::with_capacity(64);
    let mut pos = base;
    while pos < data.len() {
        let limit = MAX_MATCH.min(data.len() - pos);

        let mut best_rep = (0usize, 0u32);
        for (i, &r) in e.reps.iter().enumerate() {
            let d = r as usize + 1;
            if d <= pos {
                let l = Finder::len_at_dist(data, pos, d, limit);
                if l >= MIN_MATCH && l > best_rep.0 {
                    best_rep = (l, i as u32);
                }
            }
        }
        if best_rep.0 >= p.nice_len.min(limit) && best_rep.0 >= MIN_MATCH {
            let dist = e.reps[best_rep.1 as usize];
            e.emit_match(data, pos, best_rep.0, dist);
            insert_upto(&mut mf, data, pos, pos + best_rep.0);
            pos += best_rep.0;
            continue;
        }

        mf.find(data, pos, limit, &mut cands);
        if let Some(idx) = dict {
            idx.find(data, pos, limit, p.dict_size as usize, &mut cands);
            // Restore the frontier order the greedy decision below relies on.
            cands.sort_unstable();
        }
        // Candidates are sorted by increasing length: the last acceptable one
        // is the longest (and therefore the most bytes per coded sequence).
        let mut best = (0usize, 0u32);
        for &(l, d) in cands.iter() {
            if (l as usize) >= min_len_for_dist(d - 1) {
                best = (l as usize, d);
            }
        }
        let take_match = best.0 >= MIN_MATCH && (best.0 >= 3 || best.1 < 4096);
        if !take_match {
            e.literal(data, pos);
            mf.insert(data, pos);
            pos += 1;
            continue;
        }
        // Lazy evaluation: a clearly longer match one byte later wins.
        if pos + 1 < data.len() {
            insert_upto(&mut mf, data, pos, pos + 1);
            let mut cands2: Vec<(u32, u32)> = Vec::with_capacity(32);
            mf.find(
                data,
                pos + 1,
                MAX_MATCH.min(data.len() - pos - 1),
                &mut cands2,
            );
            if let Some(idx) = dict {
                idx.find(
                    data,
                    pos + 1,
                    MAX_MATCH.min(data.len() - pos - 1),
                    p.dict_size as usize,
                    &mut cands2,
                );
                cands2.sort_unstable();
            }
            // The list ascends by length (`find_hashed` only pushes a longer match,
            // and the dictionary path sorts), so the usable candidate that decides the
            // lazy step is the *longest* one, not the first: `find` here returned the
            // shortest, so `l2 > best.0 + 1` was almost never true and the lazy step
            // had been dead for every caller.
            if let Some(&(l2, _)) = cands2
                .iter()
                .rev()
                .find(|&&(l, _)| (l as usize) >= MIN_MATCH)
            {
                if l2 as usize > best.0 + 1 {
                    e.literal(data, pos);
                    pos += 1;
                    continue;
                }
            }
        }
        // `best.1` is a distance; the coder stores `distance - 1`.
        e.emit_match(data, pos, best.0, best.1 - 1);
        insert_upto(&mut mf, data, pos, pos + best.0);
        pos += best.0;
    }
}

/// One DP node: cheapest known way to reach this output position, together
/// with the repeat-offset state that path would leave behind (LZMA semantics:
/// literals keep the offsets, a new match shifts them, a rep match moves one to
/// the front). Carrying the state makes rep prices honest; keeping only the best
/// path per position is the standard Zopfli-style approximation.
#[derive(Clone, Copy)]
struct Node {
    prev_pos: u32,
    len: u16,
    // No `dist`: for every token that has one it equals `reps[0]` (the coder moves
    // the distance to the front), and a literal never reads it. Dropping it takes
    // the payload from 28 bytes to 24, and the DP writes one of these on 4.5% of
    // its 1.45 G length steps.
    reps: [u32; 4],
    /// Coder state (LZMA's 12-state machine) on arrival. Prices depend on it:
    /// `is_match`/`is_rep` probabilities differ by 2x or more between "after a
    /// literal" and "after a match", so a DP that assumes one state misprices
    /// both alternatives.
    state: u8,
    /// Slot of the node this token came from, so the walk back follows the path
    /// that actually produced this cost instead of guessing.
    prev_slot: u8,
}

impl Node {
    /// Payload of an unreachable node: legal to leave behind, because the DP reads
    /// a payload only where the cost plane says the node was reached.
    const EMPTY: Node = Node {
        prev_pos: 0,
        len: 0,
        reps: [0; 4],
        state: 0,
        prev_slot: 0,
    };
}

/// The DP node's payload, with the cost in a plane of its own.
///
/// The slot loop *reads* a cost for every (candidate, length) pair but *writes* a
/// payload only where that cost improves, so packing them together made the hot
/// read 32 bytes wide where four will do - and the walk is bound by that traffic,
/// not by arithmetic: the candidate lengths overlap, so each position re-reads the
/// same few kilobytes of node array once per candidate.
///
/// The literal coder a lane actually runs, as the *parser* needs it.
///
/// `Enc::literal` picks one of three coders per literal: the plain bit tree on `lit`
/// (after a match), the two-table `mix` (the historical "mixed literals"), or the
/// learned blend of `lit`/`lit2`/`lit3` refined by the APM. The parser used to price
/// the first one in every case, which is why a global `literal_price_percent` fudge
/// was needed to make the parse behave: it was compensating for a coder it could not
/// see. This carries the tables and the read-only coder state into the price
/// snapshot, so the parse prices what the decoder decodes.
#[derive(Clone, Copy)]
struct LiteralCoder<'a> {
    mixed_literals: bool,
    lit_mix: bool,
    lit_mix_inputs: u8,
    lit_sse: bool,
    lit2: &'a [Prob],
    lit3: &'a [Prob],
    pmix: &'a crate::lz::models::ProbMix,
    apm: &'a crate::lz::models::Apm,
}

impl<'a> LiteralCoder<'a> {
    /// Read the coder off the `Enc`, not off the parameters: the dictionary path
    /// builds an `Enc` with mixed literals forced off whatever `LzParams` says
    /// (`encode_dict_window`), so a coder derived from `p` would price tables that
    /// `Enc::new` never allocated.
    fn of(e: &'a Enc<'_>) -> Self {
        Self {
            mixed_literals: e.mixed_literals,
            lit_mix: e.lit_mix,
            lit_mix_inputs: e.pmix.n as u8,
            lit_sse: e.lit_sse,
            lit2: &e.m.lit2,
            lit3: &e.m.lit3,
            pmix: &e.pmix,
            apm: &e.apm,
        }
    }

    /// Price of a literal coded with no matched-literal predictor - the case the DP
    /// shares across every slot in a state below 7, which is why it is priced once
    /// per position rather than once per slot. `m1` is the order-1 table row for
    /// this position, already resolved by the caller.
    ///
    /// Three arms, and which one a profile reaches is worth reading the flags for:
    /// `codec::lz_balanced()` and `lz_max()` set `lit_mix` and `lit_sse`, so
    /// `--profile balanced` and `--profile max` pay the three-input blend plus the
    /// APM; `LzParams::balanced()` - the dictionary path's params - takes the
    /// two-table sum below; the plain tree is what a lane with neither flag gets.
    /// This dispatch is the whole of what the exact literal price costs the parse,
    /// and it is one call per position (0.75-0.90 per input byte, measured), not
    /// one per parse move: the DP reuses the bare price from every live slot.
    ///
    /// A `[state][256]` row cache was built and rejected on those counts: within a
    /// chunk the price depends on the order-1 *and* order-2 contexts, so the state
    /// is `2^lc * 256` (16,384 at `lc = 6`), the DP uses a state 4-21 times before
    /// the next snapshot invalidates it, and pricing the whole 256-byte row costs
    /// 32 single-byte prices. See the earlier notes §6.
    fn bare_price(&self, m1: &[Prob; LIT_SIZE], prev: u8, prev2: u8, byte: u8) -> u32 {
        if self.lit_mix {
            let b2 = LzModels::lit2_offset(prev2);
            let b3 = crate::lz::models::joint_offset(prev, prev2);
            let apm = if self.lit_sse { Some(self.apm) } else { None };
            let m2 = lit_row(&self.lit2[b2..b2 + LIT_SIZE]);
            let m3 = lit_row(&self.lit3[b3..b3 + LIT_SIZE]);
            if self.lit_mix_inputs >= 3 {
                crate::lz::models::price_literal_pmix::<3>(m1, m2, m3, self.pmix, apm, byte)
            } else {
                crate::lz::models::price_literal_pmix::<2>(m1, m2, m3, self.pmix, apm, byte)
            }
        } else if self.mixed_literals {
            let b2 = LzModels::lit2_offset(prev2);
            crate::lz::models::price_literal_mixed(m1, lit_row(&self.lit2[b2..b2 + LIT_SIZE]), byte)
        } else {
            price_literal(m1, None, byte)
        }
    }
}

/// One literal table row as a fixed-size array.
///
/// The price loops index a row by the bit-tree node they walk, and a slice's
/// per-access bounds check was paid eight times per literal on the parse's
/// literal price (as it was on [`encode_literal_pmix`]'s encode side before that
/// took `&mut [Prob; LIT_SIZE]`). The length is a constant here, so the check is
/// one comparison for the whole row instead of one per bit.
#[inline(always)]
fn lit_row(t: &[Prob]) -> &[Prob; LIT_SIZE] {
    match t.first_chunk::<LIT_SIZE>() {
        Some(row) => row,
        None => unreachable!("a literal row is LIT_SIZE probabilities"),
    }
}

/// Price snapshot of the live models, taken at chunk boundaries.
#[derive(Clone)]
struct Snapshot<'a> {
    lit_ctx_bits: u32,
    lit_pos_bits: u32,
    /// Percent multiplier applied to the literal price; see
    /// [`LzParams::literal_price_percent`].
    literal_price_percent: u32,
    /// See [`LzParams::dist_price_bias`].
    dist_price_bias: u32,
    /// Borrowed, not copied: the table is 96 KiB (49,152 `Prob`s at `lc = 6`) and
    /// the parser takes a snapshot once per price-refresh chunk - every 8 KiB at the
    /// `max` settings, i.e. 768 MiB of `memcpy` for one 64 MiB block, twelve bytes
    /// copied per byte parsed. The snapshot only has to *read* the model (the chunk
    /// is encoded after the parse, where the model is mutated), so a borrow is
    /// enough.
    lit: &'a [Prob],
    /// The two further literal tables and the coder state that turn `lit` into the
    /// literal the decoder will actually decode ([`LiteralCoder`]).
    coder: LiteralCoder<'a>,
    is_match: [[Prob; POS_STATES]; NUM_STATES],
    is_rep: [Prob; NUM_STATES],
    is_rep_g0: [Prob; NUM_STATES],
    is_rep_g1: [Prob; NUM_STATES],
    is_rep_g2: [Prob; NUM_STATES],
    is_rep0_long: [[Prob; POS_STATES]; NUM_STATES],
    // Kept for the scalar reference prices the equivalence test compares the
    // tables against; nothing in the parser reads them any more.
    #[cfg_attr(not(test), allow(dead_code))]
    len: LenModel,
    #[cfg_attr(not(test), allow(dead_code))]
    rep_len: LenModel,
    dist: DistModel,
    /// `price_len(&len, ps, len)` for every length, frozen with the snapshot.
    ///
    /// The length model cannot change inside a chunk (the snapshot exists exactly
    /// to make prices constant there), so the DP's `for l in MIN_MATCH..=match_len`
    /// loop was walking the same 3-11 node bit-tree once per candidate *length*
    /// for a value that is a constant lookup. These two tables are that lookup,
    /// built once per chunk: identical u32 prices, so the parse decisions - and
    /// the archive bytes - are unchanged (see `price_tables_match_scalar_prices`).
    len_price: [[u32; MATCH_LEN_MAX + 1]; POS_STATES],
    rep_len_price: [[u32; MATCH_LEN_MAX + 1]; POS_STATES],
}

impl<'a> Snapshot<'a> {
    #[inline]
    fn lit_offset(&self, prev_byte: u8, pos: usize) -> usize {
        let lc_ctx = prev_byte as u32 >> (8 - self.lit_ctx_bits);
        if self.lit_pos_bits == 0 {
            return (lc_ctx as usize) * LIT_SIZE;
        }
        let lp_mask = (1u32 << self.lit_pos_bits) - 1;
        let pctx = ((pos as u32) & lp_mask) << self.lit_ctx_bits;
        ((pctx | lc_ctx) as usize) * LIT_SIZE
    }

    fn take(
        m: &'a LzModels,
        coder: LiteralCoder<'a>,
        literal_price_percent: u32,
        dist_price_bias: u32,
    ) -> Self {
        let mut len_price = [[0u32; MATCH_LEN_MAX + 1]; POS_STATES];
        let mut rep_len_price = [[0u32; MATCH_LEN_MAX + 1]; POS_STATES];
        for pos_state in 0..POS_STATES {
            for len in MATCH_LEN_MIN..=MATCH_LEN_MAX {
                len_price[pos_state][len] = price_len(&m.len, pos_state, len);
                rep_len_price[pos_state][len] = price_len(&m.rep_len, pos_state, len);
            }
        }
        Self {
            lit_ctx_bits: m.lit_ctx_bits,
            lit_pos_bits: m.lit_pos_bits,
            literal_price_percent,
            dist_price_bias,
            lit: &m.lit,
            coder,
            is_match: m.is_match,
            is_rep: m.is_rep,
            is_rep_g0: m.is_rep_g0,
            is_rep_g1: m.is_rep_g1,
            is_rep_g2: m.is_rep_g2,
            is_rep0_long: m.is_rep0_long,
            len: m.len,
            rep_len: m.rep_len,
            dist: m.dist,
            len_price,
            rep_len_price,
        }
    }

    /// Everything a normal match costs except its length: `is_match = 1`,
    /// `is_rep = 0`, and the distance. Constant across the length loop.
    #[inline]
    fn match_head(&self, st: usize, pos_state: usize, dist: u32) -> u32 {
        let p = prices();
        p.price(self.is_match[st][pos_state], 1)
            + p.price(self.is_rep[st], 0)
            + price_dist(&self.dist, dist, self.dist_price_bias)
    }

    /// [`Snapshot::match_head`] for a distance price the caller already computed.
    ///
    /// The distance term depends only on the candidate, not on which slot is
    /// relaxing it, so a three-slot parser priced the same distance three times per
    /// position. This is the same arithmetic with that term passed in.
    #[inline]
    fn match_head_priced(&self, st: usize, pos_state: usize, dist_price: u32) -> u32 {
        let p = prices();
        p.price(self.is_match[st][pos_state], 1) + p.price(self.is_rep[st], 0) + dist_price
    }

    /// Price of coding `dist` as a new match's distance; see
    /// [`Snapshot::match_head_priced`].
    #[inline]
    fn dist_price(&self, dist: u32) -> u32 {
        price_dist(&self.dist, dist, self.dist_price_bias)
    }

    /// Everything an explicit repeat costs except its length.
    #[inline]
    fn rep_head(&self, st: usize, pos_state: usize, rep_idx: usize) -> u32 {
        let p = prices();
        let mut c = p.price(self.is_match[st][pos_state], 1);
        c += p.price(self.is_rep[st], 1);
        match rep_idx {
            0 => {
                c += p.price(self.is_rep_g0[st], 0);
                c += p.price(self.is_rep0_long[st][pos_state], 1);
            }
            1 => {
                c += p.price(self.is_rep_g0[st], 1);
                c += p.price(self.is_rep_g1[st], 0);
            }
            2 => {
                c += p.price(self.is_rep_g0[st], 1);
                c += p.price(self.is_rep_g1[st], 1);
                c += p.price(self.is_rep_g2[st], 0);
            }
            _ => {
                c += p.price(self.is_rep_g0[st], 1);
                c += p.price(self.is_rep_g1[st], 1);
                c += p.price(self.is_rep_g2[st], 1);
            }
        }
        c
    }

    /// Price of a normal match, in the *exact* coder state the parser is in.
    ///
    /// The earlier version assumed state 7 (after a match) only, which misprices
    /// every symbol after a literal: `is_match` and `is_rep` probabilities differ
    /// by a factor of two or more between those states, and a DP that prices them
    /// wrongly picks matches the coder cannot afford. State now travels with the
    /// DP node, exactly as in LZMA's optimum parser (I. Pavlov, LZMA SDK).
    #[inline]
    #[cfg(test)]
    fn price_match(&self, st: usize, pos_state: usize, len: usize, dist: u32) -> u32 {
        let p = prices();
        let mut c = p.price(self.is_match[st][pos_state], 1);
        c += p.price(self.is_rep[st], 0);
        c += price_len(&self.len, pos_state, len);
        c += price_dist(&self.dist, dist, self.dist_price_bias);
        c
    }

    /// Price of a length-1 repeat at rep0 (LZMA's "short rep": `is_rep = 1`,
    /// `is_rep_g0 = 0`, `is_rep0_long = 0`, no length and no distance coded).
    #[inline]
    fn price_short_rep(&self, st: usize, pos_state: usize) -> u32 {
        let p = prices();
        p.price(self.is_match[st][pos_state], 1)
            + p.price(self.is_rep[st], 1)
            + p.price(self.is_rep_g0[st], 0)
            + p.price(self.is_rep0_long[st][pos_state], 0)
    }

    #[inline]
    #[cfg(test)]
    fn price_rep(&self, st: usize, pos_state: usize, len: usize, rep_idx: usize) -> u32 {
        let p = prices();
        let mut c = p.price(self.is_match[st][pos_state], 1);
        c += p.price(self.is_rep[st], 1);
        match rep_idx {
            0 => {
                c += p.price(self.is_rep_g0[st], 0);
                c += p.price(self.is_rep0_long[st][pos_state], 1);
            }
            1 => {
                c += p.price(self.is_rep_g0[st], 1);
                c += p.price(self.is_rep_g1[st], 0);
            }
            2 => {
                c += p.price(self.is_rep_g0[st], 1);
                c += p.price(self.is_rep_g1[st], 1);
                c += p.price(self.is_rep_g2[st], 0);
            }
            _ => {
                c += p.price(self.is_rep_g0[st], 1);
                c += p.price(self.is_rep_g1[st], 1);
                c += p.price(self.is_rep_g2[st], 1);
            }
        }
        c += price_len(&self.rep_len, pos_state, len);
        c
    }

    #[inline]
    fn price_literal_at(
        &self,
        data: &[u8],
        pos: usize,
        pos_state: usize,
        rep0: Option<u32>,
        state: usize,
    ) -> u32 {
        let p = prices();
        let prev = if pos > 0 { data[pos - 1] } else { 0 };
        let ctx = self.lit_offset(prev, pos);
        // The coder uses the matched-literal predictor only in states reached
        // by a match; pricing it after a literal would make literals look far
        // cheaper than they are and the DP would overuse them.
        let match_byte = if state >= 7 {
            rep0.and_then(|r| {
                let d = r as usize + 1;
                if d <= pos {
                    Some(data[pos - d])
                } else {
                    None
                }
            })
        } else {
            None
        };
        // With a matched-literal predictor the coder falls back to the plain bit tree
        // (`Enc::literal`'s last arm), so the price must too; without one it runs
        // whichever mixture the lane was built with.
        let row = lit_row(&self.lit[ctx..ctx + LIT_SIZE]);
        let bare = match match_byte {
            Some(_) => price_literal(row, match_byte, data[pos]),
            None => {
                let prev2 = if pos > 1 { data[pos - 2] } else { 0 };
                self.coder.bare_price(row, prev, prev2, data[pos])
            }
        };
        p.price(self.is_match[state][pos_state], 0) + bare * self.literal_price_percent / 100
    }

    /// Price of coding `data[pos]` as a literal with no matched-literal
    /// predictor: the part of [`Snapshot::price_literal_at`] that depends on the
    /// position but not on the arrival state.
    ///
    /// The DP prices a literal from every live slot, and the predictor is only
    /// used in states reached by a match (`state >= 7`). Every slot in a state
    /// below 7 therefore computes the same value, byte for byte: the same model
    /// entry, the same eight bit prices, the same percentage. Lifting it out of
    /// the slot loop is exact, not an approximation.
    fn bare_literal_at(&self, data: &[u8], pos: usize) -> u32 {
        let prev = if pos > 0 { data[pos - 1] } else { 0 };
        let prev2 = if pos > 1 { data[pos - 2] } else { 0 };
        let ctx = self.lit_offset(prev, pos);
        self.coder
            .bare_price(lit_row(&self.lit[ctx..ctx + LIT_SIZE]), prev, prev2, data[pos])
    }

    /// The [`Snapshot::price_literal_at`] total for a `bare` already computed by
    /// [`Snapshot::bare_literal_at`].
    #[inline]
    fn price_literal_bare(&self, bare: u32, pos_state: usize, state: usize) -> u32 {
        let p = prices();
        p.price(self.is_match[state][pos_state], 0) + bare * self.literal_price_percent / 100
    }
}

const INF: u32 = u32::MAX / 4;

#[inline]
fn move_to_front(reps: [u32; 4], idx: usize) -> [u32; 4] {
    let mut out = reps;
    let r = out[idx];
    for i in (1..=idx).rev() {
        out[i] = out[i - 1];
    }
    out[0] = r;
    out
}

/// Which DP slot a token with this arrival state belongs to.
///
/// The cheapest path into a position is not always the best one to have there:
/// what a token costs depends on the arrival `state` (the `is_match`/`is_rep`
/// priors) and on the live repeat offsets. With `slots == 1` this reproduces the
/// historical parser exactly; with two, "arrived after a match" and "arrived after
/// a literal" are tracked separately.
#[inline]
fn slot_of(state: usize, slots: usize) -> usize {
    match slots {
        0 | 1 => 0,
        2 => usize::from(state >= 7),
        3 => match state {
            0..=6 => 0,
            7..=9 => 1,
            _ => 2,
        },
        4 => match state {
            0..=6 => 0,
            7..=8 => 1,
            9..=10 => 2,
            _ => 3,
        },
        5 => match state {
            0..=6 => 0,
            7..=8 => 1,
            9 => 2,
            10 => 3,
            _ => 4,
        },
        // The twelve states group into six classes. Finer than this the parse does
        // not change: with one node per state (slots = 12) the output is identical
        // to six, measured after an earlier sweep's "8 slots == 6" reading turned out to be
        // vacuous - `slot_of` only ever returned 0..5, so slots 6 and 7 were
        // allocated and never written. The saturation is real, see the original engine's `notes`
        // an earlier sweep: `GodotSharp.dll` gives 1,019,824 B at slots=1, 999,161 at 3,
        // 984,942 at 6 and 984,942 at 12.
        _ => match state {
            0..=2 => 0,
            3..=6 => 1,
            7..=8 => 2,
            9 => 3,
            10 => 4,
            _ => 5,
        },
    }
}

#[allow(clippy::too_many_arguments)]
#[inline]
/// `reps[0]` doubles as the token's distance, so there is no separate argument.
fn relax(
    costs: &mut [u32],
    nodes: &mut [Node],
    idx: usize,
    cost: u32,
    prev: usize,
    len: usize,
    reps: [u32; 4],
    state: usize,
    from_slot: usize,
    slots: usize,
) {
    let at = idx * slots + slot_of(state, slots);
    crate::stats::bump(crate::stats::Counter::RelaxCalls, 1);
    if cost < costs[at] {
        crate::stats::bump(crate::stats::Counter::RelaxWrites, 1);
        costs[at] = cost;
        let n = &mut nodes[at];
        n.prev_pos = prev as u32;
        n.len = len as u16;
        n.reps = reps;
        n.state = state as u8;
        n.prev_slot = from_slot as u8;
    }
}

/// Relax one token's whole length range in one tight loop.
///
/// The length loop is the DP's hot path - a rep offset can relax 271 successive
/// positions per (position, slot), and the explicit-rep block alone measured 16.8%
/// of encode time on the tree. Calling `relax` per length re-copied the 16-byte
/// rep array and the rest of the payload for every one of them; here the payload is
/// built once and only its `len` changes, and the target index advances by `step`
/// instead of being multiplied out.
#[inline]
#[allow(clippy::too_many_arguments)]
fn relax_run(
    costs: &mut [u32],
    nodes: &mut [Node],
    at_first: usize,
    base: u32,
    prev_pos: u32,
    dist: u32,
    reps: &[u32; 4],
    rep_sel: u8,
    state: u8,
    from_slot: u8,
    prices: &[u32],
    max_len: usize,
    step: usize,
) {
    let mut at = at_first;
    crate::stats::bump(crate::stats::Counter::RelaxRunCalls, 1);
    for (l2, &len_cost) in prices.iter().enumerate().skip(MIN_MATCH).take_while(|(l2, _)| *l2 <= max_len) {
        crate::stats::bump(crate::stats::Counter::RelaxRunLengths, 1);
        let cost = base.saturating_add(len_cost);
        if cost < costs[at] {
            crate::stats::bump(crate::stats::Counter::RelaxRunWrites, 1);
            costs[at] = cost;
            // Only the lengths that actually win build a payload. It used to be
            // materialised per call, i.e. on the 95% of length steps that lose the
            // comparison: 111.8 M calls against 65.1 M writes on the 21.4 MB file,
            // and every one of those was 24 bytes of stores.
            nodes[at] = Node {
                prev_pos,
                len: l2 as u16,
                reps: if rep_sel == REPS_NEW_MATCH {
                    [dist, reps[0], reps[1], reps[2]]
                } else {
                    move_to_front(*reps, rep_sel as usize)
                },
                state,
                prev_slot: from_slot,
            };
        }
        at += step;
    }
}

/// `rep_sel` marker for "not a repeat offset: push `dist` to the front".
const REPS_NEW_MATCH: u8 = 4;

/// Forward dynamic-programming parse over `[start, end)` with a fixed price
/// snapshot. Returns `(position, length, distance - 1)` decisions; length 1
/// with `u32::MAX` distance means "literal".
#[allow(clippy::too_many_arguments)]
fn dp_chunk(
    data: &[u8],
    mf: &mut Finder,
    snap: &Snapshot<'_>,
    reps: &[u32; 4],
    start_state: usize,
    start: usize,
    end: usize,
    cands: &mut Vec<(u32, u32)>,
    dict: Option<&DictIndex>,
    max_dist: usize,
    fast_lengths: bool,
    skip_len: usize,
    slots: usize,
    costs_buf: &mut [u32],
    nodes_buf: &mut [Node],
) -> Vec<(usize, usize, u32)> {
    let m = end - start;
    // Recycle the caller's buffer: a 4 MiB block is parsed in 16 KiB chunks, and
    // allocating + freeing a fresh node array 256 times per block was pure
    // allocator traffic (and a fresh page fault every time). One `fill` is the
    // same memory write the old `collect` did, without the malloc.
    let costs = &mut costs_buf[..slots * (m + 1)];
    let nodes = &mut nodes_buf[..slots * (m + 1)];
    // Only the cost plane needs clearing; a payload is written by the relax that
    // reaches it, and read only where the cost says that happened. At 8 KiB chunks
    // this also cuts the per-chunk reset from 786 KB to 98 KB.
    costs.fill(INF);
    // Distance prices for the current position's candidates; see the slot loop.
    let mut dist_prices: Vec<u32> = Vec::with_capacity(64);
    // At the chunk start the encoder's live repeat offsets are available.
    let at_start = slot_of(start_state, slots);
    costs[at_start] = 0;
    nodes[at_start] = Node {
        prev_pos: 0,
        len: 0,
        reps: *reps,
        state: start_state as u8,
        prev_slot: 0,
    };

    let mut pos = start;
    while pos < end {
        let li = pos - start;
        let limit = MAX_MATCH.min(end - pos);
        // The finder and the dictionary index describe the position, not the path
        // taken to it, so they run once even when several slots are live.
        if (0..slots).any(|sc| costs[li * slots + sc] < INF) {
            mf.find_and_insert(data, pos, limit, cands);
            if let Some(idx) = dict {
                // Dictionary candidates are appended: the DP relaxes every
                // candidate independently, so it does not need the order.
                idx.find(data, pos, limit, max_dist, cands);
            }
        }
        // One shared value per position: every slot in a state below 7 prices the
        // literal from the same model entry (see `bare_literal_at`).
        let mut shared_bare: Option<u32> = None;
        // The distance term of every candidate, priced once per position instead of
        // once per (slot, candidate): it depends on the candidate alone, and the
        // chain walk visits these candidates whether one slot or three are live.
        // `u32::MAX` marks a candidate too short for its distance, so the slot loop
        // can skip it without recomputing `min_len_for_dist`.
        dist_prices.clear();
        if slots > 1 {
            for &(l, d) in cands.iter() {
                let d1 = d - 1;
                dist_prices.push(if (l as usize) < min_len_for_dist(d1) {
                    u32::MAX
                } else {
                    snap.dist_price(d1)
                });
            }
        }
        for from_slot in 0..slots {
            let cur = costs[li * slots + from_slot];
            let node = nodes[li * slots + from_slot];
            if cur >= INF {
                continue;
            }
            let ps = pos & (POS_STATES - 1);
            let node_reps = node.reps;
            let state = node.state as usize;

            // Literal: repeat offsets survive (LZMA keeps them across literals).
            let lit_rep0 = node_reps[0];
            let lit_price = if state < 7 {
                let bare = match shared_bare {
                    Some(v) => v,
                    None => {
                        let v = snap.bare_literal_at(data, pos);
                        shared_bare = Some(v);
                        v
                    }
                };
                snap.price_literal_bare(bare, ps, state)
            } else {
                // A state reached by a match prices the literal through the
                // matched-literal predictor, which depends on this slot's `rep0`.
                snap.price_literal_at(data, pos, ps, Some(lit_rep0), state)
            };
            let c = cur.saturating_add(lit_price);
            //  marks a literal for the backward pass (which keys on it);
            // it is never read forward, and a short rep - the other one-byte token
            // - is a match and carries .
            relax(
                costs,
                nodes,
                li + 1,
                c,
                li,
                0,
                node_reps,
                crate::lz::models::state_update_char(state),
                from_slot,
                slots,
            );

            for (ci, &(l, d)) in cands.iter().enumerate() {
                let l = l as usize;
                let d1 = d - 1; // finder distances are 1-based
                let min_len = min_len_for_dist(d1);
                if l < min_len {
                    continue;
                }
                if slots > 1 && dist_prices[ci] == u32::MAX {
                    continue;
                }
                // A candidate that matches a live repeat offset is a rep match:
                // cheaper to code, and it must move to the front of the list.
                let as_rep = node_reps.iter().position(|&r| r == d1);
                let new_reps = match as_rep {
                    Some(i) => move_to_front(node_reps, i),
                    None => [d1, node_reps[0], node_reps[1], node_reps[2]],
                };
                if fast_lengths && as_rep.is_none() {
                    // Bounded length set: the shortest length that pays for the
                    // distance, and the longest available. Coding a longer match
                    // is never worse than a shorter one at the same distance, so
                    // the endpoints carry the useful choices.
                    let head = if slots > 1 {
                        snap.match_head_priced(state, ps, dist_prices[ci])
                    } else {
                        snap.match_head(state, ps, d1)
                    };
                    // Two-slot parsing puts more weight on the length choice, and
                    // the endpoints alone measured 8.3% behind the full length set
                    // (from 2%) on the regression sample, so the two intermediate
                    // points are included: still bounded, still cheap.
                    let mid = (min_len + l) / 2;
                    let three = (min_len + 3 * l) / 4;
                    for &l2 in &[min_len, mid, three, l] {
                        if l2 < min_len || l2 > l {
                            continue;
                        }
                        let price = head + snap.len_price[ps][l2];
                        relax(
                            costs,
                            nodes,
                            li + l2,
                            cur.saturating_add(price),
                            li,
                            l2,
                            new_reps,
                            crate::lz::models::state_update_match(state),
                            from_slot,
                            slots,
                        );
                    }
                } else {
                    let (head, next_state, len_price) = match as_rep {
                        Some(i) => (
                            snap.rep_head(state, ps, i),
                            crate::lz::models::state_update_rep(state),
                            &snap.rep_len_price,
                        ),
                        None => (
                            if slots > 1 {
                                snap.match_head_priced(state, ps, dist_prices[ci])
                            } else {
                                snap.match_head(state, ps, d1)
                            },
                            crate::lz::models::state_update_match(state),
                            &snap.len_price,
                        ),
                    };
                    relax_run(
                        costs,
                        nodes,
                        (li + MIN_MATCH) * slots + slot_of(next_state, slots),
                        cur.saturating_add(head),
                        li as u32,
                        d1,
                        &node_reps,
                        match as_rep {
                            Some(i) => i as u8,
                            None => REPS_NEW_MATCH,
                        },
                        next_state as u8,
                        from_slot as u8,
                        &len_price[ps],
                        l,
                        slots,
                    );
                }
            }

            // Short rep: one repeated byte at rep0. LZMA gives it its own cheap
            // code path, and its optimum parser considers it at every position.
            // Without this the DP emits a literal for a repeated byte, which
            // always costs more (measured on text and code in the measurement log).
            let d0 = node_reps[0] as usize + 1;
            if d0 <= pos && data[pos] == data[pos - d0] {
                let price = snap.price_short_rep(state, ps);
                relax(
                    costs,
                    nodes,
                    li + 1,
                    cur.saturating_add(price),
                    li,
                    1,
                    node_reps,
                    crate::lz::models::state_update_short_rep(state),
                    from_slot,
                    slots,
                );
            }

            // Explicit repeat-offset matches (these are what the DP above
            // cannot see: distances that are not reachable from the chain).
            for (i, &r) in node_reps.iter().enumerate() {
                let dist = r as usize + 1;
                if dist > pos {
                    continue;
                }
                crate::stats::bump(crate::stats::Counter::RepLengths, 1);
                let l = Finder::len_at_dist(data, pos, dist, limit);
                if l < MIN_MATCH {
                    continue;
                }
                let head = snap.rep_head(state, ps, i);
                // Price each length: a short rep is much cheaper than a long one,
                // and pricing every length at the maximum made the DP skip short
                // repeats entirely (measured: nci).
                let next_state = crate::lz::models::state_update_rep(state);
                relax_run(
                    costs,
                    nodes,
                    (li + MIN_MATCH) * slots + slot_of(next_state, slots),
                    cur.saturating_add(head),
                    li as u32,
                    r,
                    &node_reps,
                    i as u8,
                    next_state as u8,
                    from_slot as u8,
                    &snap.rep_len_price[ps],
                    l,
                    slots,
                );
            }
        }
        // Commit and skip (LZMA's `Skip`): when the longest match available here
        // is at least `skip_len`, the parse is going to spend those bytes as one
        // match, so the interior positions cannot improve it. Parsing them
        // anyway costs `candidates x match_length` relaxations *per position*,
        // which is what made a 1 MiB run of one byte take 58 s (the original engine's `the notes`
        // C-2). The transition itself was already relaxed above; skipping only
        // removes alternatives that lose by a whole match.
        let mut commit = 0usize;
        if skip_len > 0 {
            for &(l, _) in cands.iter() {
                let l = l as usize;
                if l >= skip_len {
                    commit = commit.max(l);
                }
            }
        }
        if commit > 1 {
            let stop = (pos + commit).min(end);
            insert_upto(mf, data, pos, stop);
            pos = stop;
        } else {
            if pos + 1 < data.len() {
                mf.insert(data, pos);
            }
            pos += 1;
        }
    }

    let mut ops = Vec::new();
    let mut at = m;
    // Start from the cheaper live slot at the end, then follow the recorded
    // `prev_slot` back: with more than one slot per position, guessing the path
    // would reconstruct tokens the DP never chose.
    let mut slot = (0..slots)
        .min_by_key(|&sc| costs[m * slots + sc])
        .unwrap_or(0);
    while at > 0 {
        let nd = &nodes[at * slots + slot];
        let prev = nd.prev_pos as usize;
        if nd.len == 0 || prev >= at {
            ops.push((start + at - 1, 1, u32::MAX));
            // A literal still arrives from a node, and that node's slot is what the
            // walk has to read next: before the payload lost its distance the
            // literal went through the match branch below and picked the slot up
            // there, so dropping it here silently re-read the wrong slot and cost
            // 3.3 MB on the file.
            if nd.len == 0 && prev < at {
                slot = nd.prev_slot as usize;
            }
            at -= 1;
            continue;
        }
        ops.push((start + prev, nd.len as usize, nd.reps[0]));
        slot = nd.prev_slot as usize;
        at = prev;
    }
    ops.reverse();
    ops
}

fn encode_optimal(
    e: &mut Enc<'_>,
    data: &[u8],
    p: &LzParams,
    base: usize,
    dict: Option<&DictIndex>,
    mut record: Option<&mut Vec<(usize, usize, u32)>>,
) {
    let n = data.len();
    // Skipping is a fraction-of-the-block argument: committing to a 20-byte match
    // removes 20 positions from the DP's view, which is nothing in a 16 MiB block
    // and a fifth of an 8 KiB one. On 8 KiB blocks with a 16 KiB window it made the
    // window *cost* bytes (15,498 against 15,095: `a_window_beats_no_window_at_the_
    // same_block_size`), so it is off below 1 MiB.
    let skip_len = if n < (1 << 20) { 0 } else { p.skip_len };
    let mut mf = if dict.is_some() {
        build_finder_from(data, p, base)
    } else {
        build_finder(data, p)
    };
    if dict.is_none() {
        insert_upto(&mut mf, data, 0, base);
    }
    let chunk = p.price_refresh.max(1024);
    let mut cands: Vec<(u32, u32)> = Vec::with_capacity(64);
    let slots = p.dp_slots.clamp(1, 6) as usize;
    let mut costs: Vec<u32> = vec![INF; slots * (chunk + 1)];
    let mut nodes: Vec<Node> = vec![Node::EMPTY; slots * (chunk + 1)];
    let mut start = base;
    while start < n {
        let end = (start + chunk).min(n);
        let snap = Snapshot::take(
            &e.m,
            LiteralCoder::of(e),
            p.literal_price_percent,
            p.dist_price_bias,
        );
        let reps = e.reps;
        let ops = dp_chunk(
            data,
            &mut mf,
            &snap,
            &reps,
            e.state,
            start,
            end,
            &mut cands,
            dict,
            p.dict_size as usize,
            p.fast_lengths,
            skip_len,
            slots,
            costs.as_mut_slice(),
            nodes.as_mut_slice(),
        );
        if let Some(rec) = record.as_deref_mut() {
            rec.extend_from_slice(&ops);
        }
        for (pos, len, dist) in ops {
            if len == 1 && dist == u32::MAX {
                e.literal(data, pos);
            } else {
                e.emit_match(data, pos, len, dist);
            }
        }
        start = end;
    }
}

/// Test/diagnostic seam: how many finder candidates each length sees, and how far
/// away they are. Temporary instrumentation for the length-3 investigation.
#[doc(hidden)]
pub fn finder_stats(data: &[u8], p: &LzParams) -> Vec<(usize, u64, u64)> {
    let mut mf = build_finder(data, p);
    let mut out = Vec::with_capacity(64);
    let mut seen = [0u64; 8];
    let mut dist = [0u64; 8];
    let mut pos = 0usize;
    while pos + 4 <= data.len() {
        mf.find(data, pos, p.nice_len, &mut out);
        for (len, d) in &out {
            let l = (*len as usize).min(7);
            if l >= 3 {
                seen[l] += 1;
                dist[l] += *d as u64;
            }
        }
        mf.insert(data, pos);
        pos += 1;
    }
    seen.iter()
        .zip(dist.iter())
        .enumerate()
        .map(|(i, (s, d))| (i, *s, d.checked_div(*s).unwrap_or(0)))
        .collect()
}

/// Test/diagnostic seam: the parser's decisions for `data` with `p`, as
/// `(position, length, distance - 1)`; `distance - 1 == u32::MAX` marks a
/// literal.
#[doc(hidden)]
pub fn parse_ops(data: &[u8], p: &LzParams) -> Vec<(usize, usize, u32)> {
    let mut sink = Vec::new();
    let mut rec = Vec::new();
    // Same coder configuration the payload writer uses, so this is the parse the
    // encoder would actually emit: the literal model is what the DP prices its
    // literals with, and a seam that hard-codes a different one measures a
    // different parser (it also timed one, which is why it was 20% off).
    let mixed = wants_mixed_literals(p);
    let mut e = Enc::new(
        &mut sink,
        p.lit_ctx_bits,
        p.lit_pos_bits,
        mixed,
        p.lit_mix,
        p.lit_mix_inputs,
        p.lit_sse,
    );
    encode_optimal(&mut e, data, p, 0, None, Some(&mut rec));
    rec
}

/// Decode one block payload into `out`, appending exactly `expected_len` bytes.
/// Partial output is rolled back on error.
pub fn decode_block(payload: &[u8], out: &mut Vec<u8>, expected_len: usize) -> Result<()> {
    let start = out.len();
    let res = decode_inner(payload, out, expected_len, 0, 0);
    if res.is_err() {
        out.truncate(start);
    }
    res
}

/// `allow_back` is the number of bytes physically in `out` immediately before
/// the block that the stream may reference (a dictionary). It is `0` for
/// ordinary blocks, which keeps blocks independent: a distance that reaches
/// before the block start is rejected.
/// Decode any LZ payload, resolving dictionary ids through `lookup`.
///
/// Method 5 blocks are decoded into a scratch window that starts with the
/// dictionary bytes — exactly the window the encoder searched — so the block
/// decodes as if the dictionary came before it. A missing dictionary is an
/// error, never a panic. The length is checked against the block header: if the
/// caller's dictionary for that id is not the one the encoder used, the block is
/// rejected instead of decoded into garbage.
pub fn decode_block_with_dicts<'a>(
    payload: &[u8],
    out: &mut Vec<u8>,
    expected_len: usize,
    lookup: &dyn Fn(u32) -> Option<&'a [u8]>,
) -> Result<()> {
    // New payloads wrap themselves (method 7 + parameters); the dictionary
    // method id lives inside that wrapper, so look through it first and keep the
    // parameters for the repacked block below.
    let mut hpos = 0usize;
    let mut params: Option<u8> = None;
    if payload.first() == Some(&METHOD_LZ_SELF) {
        params = payload.get(1).copied();
        hpos = 2;
    }
    if payload.get(hpos) != Some(&METHOD_LZ_DICT) {
        return decode_block(payload, out, expected_len);
    }
    hpos += 1;
    let raw_id = read_varint(payload, &mut hpos)?;
    let dict_len = read_varint(payload, &mut hpos)?;
    let declared_mem = read_varint(payload, &mut hpos)?;
    if raw_id > u32::MAX as u64 {
        return Err(Error::Corrupt("dictionary id out of range"));
    }
    let dict =
        lookup(raw_id as u32).ok_or(Error::Unsupported("dictionary not installed for this id"))?;
    if (dict.len() as u64) < dict_len {
        return Err(Error::Corrupt(
            "dictionary is shorter than the block header says",
        ));
    }
    // The *suffix* is the window, so a caller that keeps a longer rolling tail
    // than this block asked for still describes the same bytes. Requiring an
    // exact length made every prefix-dictionary block depend on its predecessor
    // having guessed the same window size, which a reader cannot know before it
    // has seen this header.
    let dict = &dict[dict.len() - dict_len as usize..];
    // Repack as a plain method-1 block (same declared memory, same body) and
    // decode it into a window pre-filled with the dictionary.
    let mut plain = Vec::with_capacity(payload.len() - hpos + 9);
    if let Some(params) = params {
        plain.push(METHOD_LZ_SELF);
        plain.push(params);
    }
    plain.push(METHOD_LZ);
    write_varint(&mut plain, declared_mem);
    plain.extend_from_slice(&payload[hpos..]);
    let mut window = Vec::with_capacity(dict.len() + expected_len.min(1 << 20));
    window.extend_from_slice(dict);
    let start = window.len();
    decode_inner(&plain, &mut window, expected_len, start, 0)?;
    out.extend_from_slice(&window[start..]);
    Ok(())
}

/// Common prefix of `x` and `y` from `start`, capped at `max`: four `u64` words a round.
///
/// The one-word form (`x ^ y != 0`, then `trailing_zeros`) is what this replaced, and it
/// was already a large win over a byte loop; what is left in it is one test and one
/// branch per eight bytes, on a loop whose whole job is to answer "do these two runs
/// agree" for runs that are usually far shorter than 32 bytes. Four words a round cuts
/// the number of tests and branches by four and the loop bookkeeping with it, and ORing
/// the four differences is cheaper than the three branches it removes. On x86-64 a
/// `u64` load is one instruction and `trailing_zeros` is `tzcnt`, so nothing here needs
/// `unsafe` or an intrinsic - which is what keeps it inside this crate's policy.
///
/// The answer is exactly the scalar loop's, so a caller's token stream cannot move:
/// `tests::swar_matches_byte_loop` pins it over every length up to 64 and every offset.
#[inline]
pub(crate) fn common_prefix_from(x: &[u8], y: &[u8], start: usize, max: usize) -> usize {
    debug_assert!(start <= max);
    debug_assert!(x.len() >= max && y.len() >= max);
    let mut n = start;
    while n + 32 <= max {
        let d0 = u64::from_le_bytes(x[n..n + 8].try_into().unwrap())
            ^ u64::from_le_bytes(y[n..n + 8].try_into().unwrap());
        let d1 = u64::from_le_bytes(x[n + 8..n + 16].try_into().unwrap())
            ^ u64::from_le_bytes(y[n + 8..n + 16].try_into().unwrap());
        let d2 = u64::from_le_bytes(x[n + 16..n + 24].try_into().unwrap())
            ^ u64::from_le_bytes(y[n + 16..n + 24].try_into().unwrap());
        let d3 = u64::from_le_bytes(x[n + 24..n + 32].try_into().unwrap())
            ^ u64::from_le_bytes(y[n + 24..n + 32].try_into().unwrap());
        if (d0 | d1 | d2 | d3) != 0 {
            // Find which word differs first; the others are irrelevant.
            let (word, base) = if d0 != 0 {
                (d0, n)
            } else if d1 != 0 {
                (d1, n + 8)
            } else if d2 != 0 {
                (d2, n + 16)
            } else {
                (d3, n + 24)
            };
            return base + (word.trailing_zeros() >> 3) as usize;
        }
        n += 32;
    }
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

/// Append `len` bytes of match data from `dist` bytes back.
///
/// The old loop pushed one byte at a time with a bounds check on both the load
/// and the `push`, which measured 43 MB/s on an 8 MiB run of zeros - slower than
/// decoding the same data as literals, i.e. the copy was the decoder's bottleneck.
/// `extend_from_within` is a `memcpy` (LLVM lowers it to one, with the length
/// checks hoisted), and a match that overlaps the bytes it produces (distance <
/// length, the common case for runs) is satisfied by doubling the available
/// pattern, so a distance-1 run costs ~log2(len) memcpys instead of `len` copies.
#[inline]
pub(crate) fn copy_match(out: &mut Vec<u8>, dist: usize, len: usize) {
    debug_assert!(dist >= 1, "match distance is 1-based");
    debug_assert!(dist <= out.len(), "match distance beyond block start");
    crate::stats::bump(crate::stats::Counter::CopyBytes, len as u64);
    let pattern = out.len() - dist;
    let mut done = 0;
    while done < len {
        // Bytes of pattern available to copy in this round: the first round has
        // `dist`, the second `2*dist`, and so on.
        let available = out.len() - pattern;
        let chunk = available.min(len - done);
        out.extend_from_within(pattern..pattern + chunk);
        done += chunk;
    }
}

fn decode_inner(
    payload: &[u8],
    out: &mut Vec<u8>,
    expected_len: usize,
    allow_back: usize,
    depth: u32,
) -> Result<()> {
    let start = out.len();
    let mut hpos = 0usize;
    let mut method = *payload.first().ok_or(Error::Truncated)?;
    hpos += 1;
    // A self-describing payload states its model in a parameters byte and then
    // repeats the ordinary payload; the old ids are frozen at the parameters
    // their writers used, so pre-existing archives keep decoding.
    let mut lit_ctx_bits = LEGACY_LIT_CTX_BITS;
    let mut lit_pos_bits = 0u32;
    let mut mixed_literals = false;
    let mut lit_mix = false;
    let mut lit_sse = false;
    let mut wrapper_mix2 = false;
    if matches!(
        method,
        METHOD_LZ_SELF | METHOD_LZ_MIX | METHOD_LZ_MIX2 | METHOD_LZ_MIX_SSE | METHOD_LZ_MIX2_SSE
    ) {
        let wrapper = method;
        wrapper_mix2 = wrapper == METHOD_LZ_MIX2 || wrapper == METHOD_LZ_MIX2_SSE;
        let params = *payload.get(hpos).ok_or(Error::Truncated)?;
        hpos += 1;
        (lit_ctx_bits, lit_pos_bits, mixed_literals, lit_mix) = parse_params(wrapper, params)?;
        lit_sse = wrapper == METHOD_LZ_MIX_SSE || wrapper == METHOD_LZ_MIX2_SSE;
        if lit_sse && !lit_mix {
            return Err(Error::Corrupt(
                "LZ payload selects the estimation stage without the literal mixture",
            ));
        }
        if lit_pos_bits > crate::lz::models::MAX_LIT_POS_BITS {
            return Err(Error::Corrupt("literal position bits out of range"));
        }
        if lit_ctx_bits > MAX_LIT_CTX_BITS {
            return Err(Error::Corrupt("literal context bits out of range"));
        }
        method = *payload.get(hpos).ok_or(Error::Truncated)?;
        hpos += 1;
        if method == METHOD_LZ_SELF {
            return Err(Error::Corrupt("nested LZ parameters wrapper"));
        }
    }
    if method == METHOD_LZ_WORDS || method == METHOD_LZ_WORDS_1B {
        let words_1b = method == METHOD_LZ_WORDS_1B;
        let tok_len = read_varint(payload, &mut hpos)?;
        if tok_len > (expected_len as u64) * 2 + 64 {
            return Err(Error::LengthMismatch {
                expected: expected_len,
                actual: tok_len as usize,
            });
        }
        let mut tokenised = Vec::with_capacity(tok_len as usize);
        // Bounded: a payload of repeated `METHOD_LZ_WORDS` bytes used to recurse once
    // per layer and overflow the stack instead of returning an error. One wrapper is
    // all the encoder ever writes.
    if depth >= 1 {
        return Err(Error::Corrupt("nested word-wrapper payload"));
    }
    decode_inner(&payload[hpos..], &mut tokenised, tok_len as usize, 0, depth + 1)?;
        let expanded = if words_1b {
            crate::filters::words_decode_1b(&tokenised)
        } else {
            crate::filters::words_decode(&tokenised)
        };
        let plain = expanded.ok_or(Error::Corrupt("word token stream malformed"))?;
        if plain.len() != expected_len {
            return Err(Error::LengthMismatch {
                expected: expected_len,
                actual: plain.len(),
            });
        }
        out.extend_from_slice(&plain);
        return Ok(());
    }
    match method {
        METHOD_STORED => {
            let body = &payload[hpos..];
            if body.len() != expected_len {
                return Err(Error::LengthMismatch {
                    expected: expected_len,
                    actual: body.len(),
                });
            }
            out.extend_from_slice(body);
            return Ok(());
        }
        METHOD_LZ => {}
        METHOD_LZ_FILTERED => {}
        // Written by `encode_dict_block`; `decode_block_with_dicts` resolves the
        // dictionary and re-enters here with `allow_back` set.
        METHOD_LZ_DICT => return Err(Error::Corrupt("dictionary block needs a dictionary lookup")),
        _ => return Err(Error::Corrupt("unknown LZ method byte")),
    }
    let mut stride = 0u16;
    let filter = if method == METHOD_LZ_FILTERED {
        let f = *payload.get(hpos).ok_or(Error::Truncated)?;
        hpos += 1;
        if !crate::filters::is_in_place(f) {
            return Err(Error::Corrupt("unknown filter id"));
        }
        if f == crate::filters::FILTER_UP {
            let b = payload.get(hpos..hpos + 2).ok_or(Error::Truncated)?;
            stride = u16::from_le_bytes([b[0], b[1]]);
            hpos += 2;
            // A zero stride would make the predictor the identity while claiming
            // to be a filter: reject rather than decode something surprising.
            if stride == 0 {
                return Err(Error::Corrupt("up filter needs a stride"));
            }
        }
        f
    } else {
        crate::filters::FILTER_NONE
    };
    let _declared_mem = read_varint(payload, &mut hpos)?;
    let body = &payload[hpos..];
    // A dictionary block starts mid-history, so the order-2 context of its first
    // literal is not in the archive. The encoder never writes the bit there.
    let mixed_literals = mixed_literals && allow_back == 0;
    // `parse_params` rejects the mixture for the one wrapper that sets `allow_back`,
    // and the model constructor below turns the pair into a single decision: without
    // this, a payload claiming `lit_mix` with `allow_back` set built a model with
    // `lit2`/`lit3` empty and indexed them (a panic on hostile input). `parse_params`
    // is the first line of defence; this is the invariant the rest of the function
    // relies on.
    let lit_mix = lit_mix && mixed_literals;
    if expected_len > 0 {
        out.reserve_exact(expected_len.min(64 << 20));
    }

    let mut m = if mixed_literals {
        LzModels::with_mixed_literals_lp(lit_ctx_bits, lit_pos_bits)
    } else {
        LzModels::with_lit_ctx_bits_lp(lit_ctx_bits, lit_pos_bits)
    };
    let mut reps = [0u32; 4];
    let mut state = 0usize;
    let mix_inputs = if wrapper_mix2 { 2usize } else { 3 };
    let mut pmix = crate::lz::models::ProbMix::new(crate::lz::models::JOINT_CTXS, mix_inputs);
    let mut apm = crate::lz::models::Apm::new();
    let mut rc = RangeDecoder::new(body)?;

    while out.len() - start < expected_len {
        let olen = out.len() - start;
        let ps = (olen + allow_back) & (POS_STATES - 1);
        if rc.decode_bit(&mut m.is_match[state][ps]) == 0 {
            // With a dictionary the byte before the block start is its last
            // byte, and the encoder used it as the literal context too.
            let prev = if olen > 0 || allow_back > 0 {
                out[out.len() - 1]
            } else {
                0
            };
            let match_byte = if state >= 7 {
                let d = reps[0] as usize + 1;
                if d <= olen + allow_back {
                    Some(out[out.len() - d])
                } else {
                    None
                }
            } else {
                None
            };
            let ctx = m.lit_offset_at(prev, olen + allow_back);
            let prev2 = if olen + allow_back >= 2 {
                out[out.len() - 2]
            } else {
                0
            };
            let b = if lit_mix && match_byte.is_none() {
                let base = LzModels::lit2_offset(prev2);
                let jbase = crate::lz::models::joint_offset(prev, prev2);
                {
                    let a1: &mut [crate::rc::Prob; LIT_SIZE] =
                        (&mut m.lit[ctx..ctx + LIT_SIZE]).try_into().unwrap();
                    let a2: &mut [crate::rc::Prob; LIT_SIZE] = (&mut m.lit2
                        [base..base + LIT_SIZE])
                        .try_into()
                        .unwrap();
                    let a3: &mut [crate::rc::Prob; LIT_SIZE] = (&mut m.lit3
                        [jbase..jbase + LIT_SIZE])
                        .try_into()
                        .unwrap();
                    match (pmix.n, lit_sse) {
                        (3, true) => {
                            decode_literal_pmix::<3, true>(&mut rc, a1, a2, a3, &mut pmix, &mut apm)
                        }
                        (3, false) => {
                            decode_literal_pmix::<3, false>(&mut rc, a1, a2, a3, &mut pmix, &mut apm)
                        }
                        (_, true) => {
                            decode_literal_pmix::<2, true>(&mut rc, a1, a2, a3, &mut pmix, &mut apm)
                        }
                        (_, false) => {
                            decode_literal_pmix::<2, false>(&mut rc, a1, a2, a3, &mut pmix, &mut apm)
                        }
                    }
                }
            } else if mixed_literals && match_byte.is_none() {
                let base = LzModels::lit2_offset(prev2);
                decode_literal_mixed(
                    &mut rc,
                    &mut m.lit[ctx..ctx + LIT_SIZE],
                    &mut m.lit2[base..base + LIT_SIZE],
                )
            } else {
                decode_literal(&mut rc, &mut m.lit[ctx..ctx + LIT_SIZE], match_byte)
            };
            out.push(b);
            crate::stats::bump(crate::stats::Counter::DecodeLiterals, 1);
            state = state_update_char(state);
            continue;
        }
        let len;
        if rc.decode_bit(&mut m.is_rep[state]) == 0 {
            len = decode_len(&mut rc, &mut m.len, ps);
            let dist = decode_dist(&mut rc, &mut m.dist);
            reps.copy_within(0..3, 1);
            reps[0] = dist;
            state = state_update_match(state);
        } else {
            let idx;
            if rc.decode_bit(&mut m.is_rep_g0[state]) == 0 {
                idx = 0;
                if rc.decode_bit(&mut m.is_rep0_long[state][ps]) == 0 {
                    let d = reps[0] as usize + 1;
                    if d > olen + allow_back {
                        return Err(Error::Corrupt("short rep before block start"));
                    }
                    let b = out[out.len() - d];
                    out.push(b);
                    state = state_update_short_rep(state);
                    continue;
                }
            } else if rc.decode_bit(&mut m.is_rep_g1[state]) == 0 {
                idx = 1;
            } else if rc.decode_bit(&mut m.is_rep_g2[state]) == 0 {
                idx = 2;
            } else {
                idx = 3;
            }
            if idx != 0 {
                let r = reps[idx];
                reps.copy_within(0..idx, 1);
                reps[0] = r;
            }
            len = decode_len(&mut rc, &mut m.rep_len, ps);
            state = state_update_rep(state);
        }
        let dist = reps[0] as usize + 1;
        if dist > olen + allow_back {
            return Err(Error::Corrupt("match distance beyond block start"));
        }
        if len > expected_len - olen {
            return Err(Error::OutputOverrun {
                expected: expected_len,
                actual: olen + len,
            });
        }
        crate::stats::bump(crate::stats::Counter::DecodeMatches, 1);
        crate::stats::bump(crate::stats::Counter::DecodeMatchBytes, len as u64);
        copy_match(out, dist, len);
    }
    // The stream has to have supplied every byte this block needed. `next_byte`
    // zero-fills rather than panicking (which is what keeps a hostile payload from
    // crashing the process), but that means a body that ends early still "decodes" a
    // whole block of zeros and would be reported as a success: `expect`ed length,
    // plausible bytes, no error. `RangeDecoder::exhausted` exists for exactly this
    // and had no caller, so the truncation it documents was invisible to everyone.
    // A correct stream never overruns: the encoder's `finish` flushes the five bytes
    // the decoder needs, so this cannot reject an archive worth reading.
    if rc.exhausted() {
        return Err(Error::Truncated);
    }
    if filter != crate::filters::FILTER_NONE {
        crate::filters::apply_with_stride(filter, &mut out[start..], true, stride as usize);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn roundtrip(data: &[u8], p: &LzParams) {
        let enc = encode_block(data, p);
        let mut out = Vec::new();
        decode_block(&enc, &mut out, data.len()).expect("decode");
        assert_eq!(out.len(), data.len());
        assert_eq!(out, data, "roundtrip mismatch for {} bytes", data.len());
    }

    fn corpus() -> Vec<u8> {
        let mut v = Vec::new();
        for i in 0..2000 {
            v.extend_from_slice(
                format!("line {i}: the quick brown fox {}\n", i * 37 % 101).as_bytes(),
            );
        }
        v.extend_from_slice(&b"the quick brown fox jumps over the lazy dog. ".repeat(300));
        v
    }

    #[test]
    fn roundtrip_empty_and_tiny() {
        let p = LzParams::balanced();
        for n in 0..20 {
            let data: Vec<u8> = (0..n).map(|i| (i * 7 % 251) as u8).collect();
            roundtrip(&data, &p);
        }
    }

    /// The DP relaxes prices out of precomputed tables; this pins them to the
    /// scalar pricing they replaced, so a table cannot silently change a decision
    /// and with it the archive bytes.
    #[test]
    fn price_tables_match_scalar_prices() {
        let mut m = LzModels::with_lit_ctx_bits(SHIPPED_LIT_CTX_BITS);
        // Make the models non-uniform: a fresh model prices every bit at 1.0 and
        // would hide an indexing bug.
        m.len.choice = 733;
        m.len.choice2 = 1241;
        for ps in 0..POS_STATES {
            for k in 0..8 {
                m.len.low[ps][k] = 300 + (k as u16 * 211) % 1700;
                m.rep_len.low[ps][k] = 400 + (k as u16 * 173) % 1500;
            }
        }
        for (i, p) in m.rep_len.high.iter_mut().enumerate() {
            *p = 500 + (i as u16 * 59) % 1400;
        }
        let pmix = ProbMix::default();
        let apm = Apm::default();
        let coder = LiteralCoder {
            mixed_literals: false,
            lit_mix: false,
            lit_mix_inputs: 0,
            lit_sse: false,
            lit2: &m.lit2,
            lit3: &m.lit3,
            pmix: &pmix,
            apm: &apm,
        };
        let snap = Snapshot::take(&m, coder, 100, 0);
        for st in 0..NUM_STATES {
            for ps in 0..POS_STATES {
                for dist in [0u32, 1, 3, 4, 17, 4095, 65_535] {
                    let head = snap.match_head(st, ps, dist);
                    for len in MATCH_LEN_MIN..=MATCH_LEN_MAX {
                        assert_eq!(
                            head + snap.len_price[ps][len],
                            snap.price_match(st, ps, len, dist),
                            "match price differs at state {st} pos_state {ps} len {len} dist {dist}"
                        );
                    }
                    for rep in 0..4 {
                        let head = snap.rep_head(st, ps, rep);
                        for len in MATCH_LEN_MIN..=MATCH_LEN_MAX {
                            assert_eq!(
                                head + snap.rep_len_price[ps][len],
                                snap.price_rep(st, ps, len, rep),
                                "rep price differs at state {st} pos_state {ps} len {len} rep {rep}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn roundtrip_text_like_and_random() {
        let p = LzParams::balanced();
        roundtrip(&corpus(), &p);
        let mut rnd = Vec::new();
        let mut x = 0x1234_5678u32;
        for _ in 0..50_000 {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            rnd.push((x >> 16) as u8);
        }
        roundtrip(&rnd, &p);
    }

    #[test]
    fn roundtrip_all_parsers() {
        let text = corpus();
        roundtrip(&text, &LzParams::greedy());
        roundtrip(&text, &LzParams::balanced());
        roundtrip(&text, &LzParams::max());
    }

    #[test]
    fn bounded_length_set_still_roundtrips_and_covers_the_input() {
        // The DP knob trades ratio for speed; it must never break decodability or
        // leave a gap in the parse.
        let text = corpus();
        let p = LzParams::balanced().with_fast_lengths();
        roundtrip(&text, &p);
        let ops = parse_ops(&text, &p);
        let mut pos = 0;
        for (at, len, _) in ops {
            assert_eq!(at, pos, "bounded-length parse left a gap or overlap");
            assert!(len >= 1);
            pos += len;
        }
        assert_eq!(pos, text.len());
        // And it must stay in the same size ballpark as the full length set: the
        // DP minimises an *approximate* price table, so a smaller length set can
        // legitimately cost a little. This corpus is generated from two repeating
        // patterns, i.e. the one shape where the length decision is everything: the
        // bounded set measures 8.3% there (3,157 against 2,916), up from 2% before
        // the two-slot parser learned to exploit length choice better. On real
        // content it is 0.46% (text) and 0.03% (sqlite) with one slot, 0.96% and
        // 0.05% with two, so the option stays off by default and the guard only has
        // to catch gross regressions - a broken bounded path is far past this.
        let full = encode_block(&text, &LzParams::balanced());
        let bounded = encode_block(&text, &p);
        assert!(
            bounded.len() <= full.len() + full.len() / 7 + 64,
            "bounded length set costs more than 14%: {} vs {}",
            bounded.len(),
            full.len()
        );
    }

    /// The literal mixture reads the order-2 and joint tables, which only exist
    /// when the mixed-literal bit is set. A payload that claims the mixture without
    /// them used to index an empty slice and panic the *decoder*, so corrupt input
    /// could turn into a panic; `parse_params` rejects the pair now. This builds
    /// such a payload by clearing the bit from a real one and asserts an error.
    #[test]
    fn mixture_without_its_tables_is_rejected_not_indexed() {
        let text = corpus();
        // `balanced` ships the order-1 + matched-literal coders (an earlier sweep), so the
        // mixture payload this guard is about is built explicitly rather than taken
        // from the profile.
        let mut p = LzParams::balanced();
        p.lit_mix = true;
        let mut payload = encode_block(&text, &p);
        assert_eq!(payload[0], METHOD_LZ_MIX2, "lit_mix selects the two-input mix");
        assert_ne!(payload[1] & PARAMS_MIXED_LITERALS, 0);
        payload[1] &= !PARAMS_MIXED_LITERALS;
        let mut out = Vec::new();
        let err = decode_block(&payload, &mut out, text.len());
        assert!(err.is_err(), "a mixture without tables must be refused");
    }

    /// Asking for the mixture without the mixed model is a contradiction: the
    /// parameters are normalised so the payload is self-consistent, and it has to
    /// round-trip.
    #[test]
    fn mixture_implies_the_tables_it_reads() {
        let text = corpus();
        let mut p = LzParams::balanced();
        p.mixed_literals = false;
        p.lit_mix = true;
        assert!(wants_mixed_literals(&p));
        let payload = encode_block(&text, &p);
        assert_ne!(payload[1] & PARAMS_MIXED_LITERALS, 0, "normalised");
        let mut out = Vec::new();
        decode_block(&payload, &mut out, text.len()).expect("round-trip");
        assert_eq!(out, text);
    }

    /// Payloads written before method 26 existed are `[method][uvar mem][stream]`
    /// with the model hard-coded at `lc=3`. Those archives must keep decoding, so
    /// the legacy ids pin exactly that model; this builds such a payload by hand
    /// and decodes it through the public entry point.
    #[test]
    fn legacy_method1_payloads_still_decode_at_lc3() {
        let text = corpus();
        let p = LzParams::balanced();
        let mut legacy = vec![METHOD_LZ];
        write_varint(
            &mut legacy,
            decoder_mem_bytes_for_block(p.dict_size, text.len(), p.lit_pos_bits),
        );
        {
            let mut e = Enc::new(&mut legacy, LEGACY_LIT_CTX_BITS, 0, false, false, 3, false);
            encode_optimal(&mut e, &text, &p, 0, None, None);
            e.rc.finish();
        }
        // Sanity: the same stream coded at the shipped setting is a different
        // payload, which is why the parameters byte had to be added.
        let modern = encode_block(&text, &p);
        assert_ne!(modern[0], METHOD_LZ, "new payloads are self-describing");
        assert!(
            modern[2..].len() != legacy.len(),
            "lc=3 and lc=6 streams differ in length on this sample"
        );
        let mut out = Vec::new();
        decode_block(&legacy, &mut out, text.len()).expect("legacy payload must decode");
        assert_eq!(out, text, "legacy payload must decode byte-exactly");
    }

    /// The LZ and CM lanes share one method-byte space inside a codec payload, so
    /// their tables must stay disjoint: method 26 was picked after 7 collided with
    /// `cm::METHOD_CM_DICT` and silently routed LZ payloads to the CM decoder.
    #[test]
    fn lz_and_cm_method_ids_do_not_collide() {
        let lz = [
            METHOD_STORED,
            METHOD_LZ,
            METHOD_LZ_FILTERED,
            METHOD_LZ_DICT,
            METHOD_LZ_WORDS,
            METHOD_LZ_SELF,
        ];
        let cm = [
            crate::cm::METHOD_CM,
            crate::cm::METHOD_CM_FILTERED,
            crate::cm::METHOD_CM_DICT,
            crate::cm::METHOD_CM_TUNED,
            crate::cm::METHOD_CM_V2,
            crate::cm::METHOD_CM_V2_FILTERED,
            crate::cm::METHOD_CM_TUNED_V2,
            crate::cm::METHOD_CM_SLOW_V2,
            crate::cm::METHOD_CM_V3,
            crate::cm::METHOD_CM_V3_FILTERED,
            crate::cm::METHOD_CM_TUNED_V3,
            crate::cm::METHOD_CM_WIDE_V3,
            crate::cm::METHOD_CM_V4,
            crate::cm::METHOD_CM_V4_FILTERED,
            crate::cm::METHOD_CM_TUNED_V4,
            crate::cm::METHOD_CM_WIDE_V4,
            crate::cm::METHOD_CM_TUNED_V4_BLEND,
            crate::cm::METHOD_CM_WIDE_V2_BLEND,
            crate::cm::METHOD_CM_TUNED_V4_ADAPT,
            crate::cm::METHOD_CM_WIDE_V2_ADAPT,
            crate::cm::METHOD_CM_WIDE_V2,
        ];
        for a in lz {
            for b in cm {
                assert_ne!(a, b, "method id {a} is claimed by both lanes");
            }
        }
    }

    #[test]
    fn the_literal_mixture_round_trips_under_its_own_method_id() {
        // v1.1: the learned probability-domain mixture gets method 27, so a
        // decoder without it refuses the payload instead of decoding it with the
        // wrong model. That is the whole reason it is not a free bit of 26.
        let mut data = Vec::new();
        for i in 0..4000u32 {
            data.extend_from_slice(
                format!(
                    "row {i}: the quick brown fox {i}
"
                )
                .as_bytes(),
            );
        }
        let mut p = LzParams::balanced();
        p.lit_mix = true;
        p.lit_mix_inputs = 3;
        let enc = encode_block(&data, &p);
        assert_eq!(enc[0], METHOD_LZ_MIX);
        assert!(parse_params(enc[0], enc[1]).unwrap().3);
        let mut out = Vec::new();
        decode_block(&enc, &mut out, data.len()).unwrap();
        assert_eq!(out, data, "method 27 must round-trip byte-exactly");

        p.lit_mix_inputs = 2;
        let two = encode_block(&data, &p);
        assert_eq!(two[0], METHOD_LZ_MIX2);
        let mut out2 = Vec::new();
        decode_block(&two, &mut out2, data.len()).unwrap();
        assert_eq!(out2, data, "method 28 must round-trip byte-exactly");

        p.lit_mix = false;
        let plain = encode_block(&data, &p);
        assert_eq!(plain[0], METHOD_LZ_SELF);
        assert_ne!(
            enc[2..],
            plain[2..],
            "the mixture has to change the coding, or this test proves nothing"
        );
        let mut out3 = Vec::new();
        decode_block(&plain, &mut out3, data.len()).unwrap();
        assert_eq!(out3, data);
    }

    #[test]
    fn literal_position_bits_round_trip_and_are_declared() {
        // The field now has a model behind it: a payload that declares position bits
        // must decode to the same bytes, and its parameters byte must say so.
        assert_eq!(params_byte(6, 0, true, false), 0x86);
        assert_eq!(
            parse_params(METHOD_LZ_SELF, params_byte(6, 2, true, false)).unwrap(),
            (6, 2, true, false)
        );
        assert!(
            parse_params(METHOD_LZ_SELF, 0x40).is_err(),
            "bit 6 stays reserved for method 26"
        );
        // ... and means "literal mixture" for method 27, which is why that id exists.
        assert_eq!(
            parse_params(METHOD_LZ_MIX, params_byte(6, 0, true, true)).unwrap(),
            (6, 0, true, true)
        );
        assert_eq!(
            parse_params(METHOD_LZ_MIX2, params_byte(6, 0, true, true)).unwrap(),
            (6, 0, true, true)
        );
        assert!(
            parse_params(METHOD_LZ_MIX2, params_byte(6, 0, true, false)).is_ok(),
            "the bit is optional on both mixture ids"
        );

        let data = b"literal position bits
"
        .repeat(40);
        for lp in 0..=3u32 {
            let mut p = LzParams::balanced();
            p.lit_pos_bits = lp;
            let payload = encode_block(&data, &p);
            assert_eq!(
                ((payload[1] & PARAMS_LP_MASK) >> PARAMS_LP_SHIFT) as u32,
                lp,
                "the payload must state its position bits"
            );
            let mut out = Vec::new();
            decode_block(&payload, &mut out, data.len()).expect("decode");
            assert_eq!(out, data, "lp {lp} must round-trip");
        }
        // Declared decoder memory grows with the table the payload asks for.
        assert!(
            decoder_mem_bytes_for_block(1 << 20, 1 << 20, 3)
                > decoder_mem_bytes_for_block(1 << 20, 1 << 20, 0)
        );
    }

    #[test]
    fn estimation_stage_round_trips_declares_itself_and_never_expands() {
        let text = b"the estimation stage refines the mixture, and the decoder mirrors it.
"
            .repeat(300);
        let mut base = LzParams::balanced();
        base.lit_mix = true;
        base.lit_mix_inputs = 2;
        let plain = encode_block(&text, &base);
        assert_eq!(plain[0], METHOD_LZ_MIX2);

        let mut two = base.clone();
        two.lit_sse = true;
        let with_two = encode_block(&text, &two);
        assert_eq!(with_two[0], METHOD_LZ_MIX2_SSE, "two-input SSE id");
        assert_eq!(
            parse_params(with_two[0], with_two[1]).unwrap(),
            (SHIPPED_LIT_CTX_BITS, 0, true, true),
            "the stage rides on the mixture and the parameters byte still states it"
        );
        let mut out = Vec::new();
        decode_block(&with_two, &mut out, text.len()).expect("decode");
        assert_eq!(out, text, "two-input SSE must round-trip");

        let mut three = two.clone();
        three.lit_mix_inputs = 3;
        let with_three = encode_block(&text, &three);
        assert_eq!(with_three[0], METHOD_LZ_MIX_SSE, "three-input SSE id");
        let mut out = Vec::new();
        decode_block(&with_three, &mut out, text.len()).expect("decode");
        assert_eq!(out, text, "three-input SSE must round-trip");

        // The stage is a correction on the mixture, not a different coder: on text it
        // has to make the payload smaller, or the extra decode work buys nothing.
        assert!(
            with_three.len() < plain.len(),
            "SSE {} vs plain {}",
            with_three.len(),
            plain.len()
        );

        // `lit_sse` without `lit_mix` is normalised away: there is no blend to refine.
        let mut mixed = LzParams::balanced();
        mixed.lit_sse = true;
        assert_eq!(encode_block(&text, &mixed)[0], METHOD_LZ_SELF);

        // Incompressible input must never expand, whatever the coder: the stored
        // fallback is the contract, and a coder that adds a stage must not break it.
        let mut rng = 0x243f_6a88_85a3_08d3u64;
        let random: Vec<u8> = (0..64 * 1024)
            .map(|_| {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                (rng >> 24) as u8
            })
            .collect();
        let stored = encode_block(&random, &three);
        assert_eq!(stored[0], METHOD_STORED, "random must be stored");
        assert_eq!(stored.len(), random.len() + 1);
        let mut out = Vec::new();
        decode_block(&stored, &mut out, random.len()).expect("decode");
        assert_eq!(out, random);

        // A payload claiming the stage without the mixture bit cannot be decoded: the
        // stage refines a probability that no model produces.
        let mut broken = with_two.clone();
        broken[1] &= !PARAMS_LITERAL_MIX;
        assert!(
            decode_block(&broken, &mut Vec::new(), text.len()).is_err(),
            "stage without the mixture must be refused"
        );
    }

    #[test]
    fn declared_decoder_memory_tracks_the_block_not_the_window() {
        // A 64 KiB block under the balanced preset (64 MiB window) must declare
        // the block, not the window: a container sizing a decoder pool from this
        // number would otherwise reserve 64 MiB per block.
        let data = vec![b'a'; 64 * 1024];
        let enc = encode_block(&data, &LzParams::balanced());
        // `[26][params][inner method][uvar mem][stream]`
        assert_eq!(
            enc[0], METHOD_LZ_SELF,
            "balanced without the mixture uses the matched-literal coder"
        );
        assert_eq!(
            parse_params(enc[0], enc[1]).unwrap(),
            (SHIPPED_LIT_CTX_BITS, 0, true, false),
            "the payload must state the model it was coded with"
        );
        assert_eq!(enc[2], METHOD_LZ);
        let mut hpos = 3usize;
        let declared = read_varint(&enc, &mut hpos).expect("declared memory");
        assert!(
            declared >= data.len() as u64,
            "must cover the block: {declared}"
        );
        assert!(
            declared < (8u64 << 20),
            "must not declare the 64 MiB window: {declared}"
        );

        // The helper is the contract: a 1 MiB block under the 512 MiB max preset
        // must declare the block, not the window. (Encoding 1 MiB here would make
        // the test suite pay for a full max-preset parse.)
        let declared = decoder_mem_bytes_for_block(512 << 20, 1 << 20, 0);
        assert!(declared < (16u64 << 20), "max preset declared {declared}");
        assert!(declared >= (1u64 << 20), "must cover the block: {declared}");
    }

    #[test]
    fn parse_ops_cover_input_exactly() {
        let text = corpus();
        let ops = parse_ops(&text, &LzParams::balanced());
        let mut pos = 0;
        for (p, len, _) in ops {
            assert_eq!(p, pos, "parser left a gap or overlap");
            assert!(len >= 1);
            pos += len;
        }
        assert_eq!(pos, text.len());
    }

    /// The parser prices the literal the coder emits, so the parse is a function of
    /// all three literal tables plus the distance term. This pins the archive length
    /// the shipped balanced point produces on the in-file corpus: a price change that
    /// moves the parse has to be justified with a measurement across the tuning
    /// corpora, not re-blessed here.
    ///
    /// Note which lane this pins: `LzParams::balanced()` is the dictionary path's
    /// params (the two-table literal sum, not the pmix), so its pair stays the
    /// historical (120, 64) and this number is unchanged by an earlier sweep. The parse
    /// `--profile balanced` actually emits is pinned separately, by
    /// `codec::tests::the_balanced_profile_pins_its_price_pair`.
    ///
    /// 3,012, and the number it replaced is the point of the pin. `3392d86` shipped this
    /// parse with the *honest* distance term, `(num_direct - 4) * 16`, and the archive
    /// here was 3,102. On the harness quick-tier slices that term cost +0.229 % enwik8,
    /// +0.372 % silesia, +0.244 % versioned and +0.054 % json at `balanced` against the
    /// frozen baseline - the whole round-3 `balanced` regression - because the coder's own
    /// price is not the price the parse wants while the model is still low elsewhere (see
    /// the comment on `price_dist`). With the four-bit over-charge back this corpus
    /// encodes 90 bytes (2.9 %) smaller.
    #[test]
    fn exact_literal_price_pins_the_balanced_parse() {
        let text = corpus();
        let enc = encode_block(&text, &LzParams::balanced());
        assert_eq!(
            enc.len(),
            3_012,
            "the balanced parse moved: {} bytes",
            enc.len()
        );
    }

    #[test]
    fn optimal_beats_greedy_on_structured_text() {
        let text = corpus();
        let g = encode_block(&text, &LzParams::greedy()).len();
        let b = encode_block(&text, &LzParams::balanced()).len();
        assert!(b < g, "optimal parse ({b}) should beat greedy ({g})");
    }

    #[test]
    fn compresses_repetitive_text() {
        let text = b"the quick brown fox jumps over the lazy dog. ".repeat(1000);
        let enc = encode_block(&text, &LzParams::balanced());
        assert!(
            enc.len() < text.len() / 8,
            "ratio too weak: {} -> {}",
            text.len(),
            enc.len()
        );
    }

    /// Regression pin for the original engine's `the notes` C-2: a 1 MiB run of one byte took 58 s at
    /// `balanced`, because the DP relaxed every length of every candidate at every
    /// position. The fix commits to a long match and skips its interior (LZMA's
    /// `Skip`), which drops the cost per skipped byte to zero.
    ///
    /// The bound is deliberately loose: it is a "did the quadratic behaviour come
    /// back" check, not a throughput measurement (that is the benchmark suite's job).
    #[test]
    fn repetitive_blocks_encode_in_bounded_time() {
        let size = if cfg!(debug_assertions) {
            64 * 1024
        } else {
            1024 * 1024
        };
        for data in [
            vec![0u8; size],
            (0..size).map(|i| (i % 256) as u8).collect(),
        ] {
            let started = std::time::Instant::now();
            let enc = encode_block(&data, &LzParams::balanced());
            let elapsed = started.elapsed();
            assert!(
                elapsed.as_secs() < 20,
                "{} bytes of repetitive data took {:?} (C-2 regressed)",
                size,
                elapsed
            );
            let mut back = Vec::new();
            decode_block(&enc, &mut back, data.len()).expect("must decode");
            assert_eq!(back, data, "skipping positions must not change the output");
        }
    }

    #[test]
    fn truncated_payloads_error_without_panic() {
        let data = b"hello hello hello hello world world".repeat(50);
        let enc = encode_block(&data, &LzParams::balanced());
        for cut in 0..enc.len() {
            let mut out = Vec::new();
            let r = decode_block(&enc[..cut], &mut out, data.len());
            assert!(
                r.is_err() || out.len() == data.len(),
                "cut {cut} produced wrong length"
            );
        }
    }

    #[test]
    fn words_block_roundtrips_and_is_deterministic() {
        // Sizes are *not* asserted here: the transform pays on real markup (xml
        // -2.1% at 1 MiB blocks, measured through the trait in the measurement log) but
        // loses on synthetic data whose rows LZ already matches whole, so the
        // gain belongs in the corpus numbers, not in a hand-made fixture. What
        // must hold for every input is a byte-exact round-trip and determinism.
        let mut markup = Vec::new();
        let mut v: u32 = 7;
        while markup.len() < 64 * 1024 {
            v = v.wrapping_mul(1664525).wrapping_add(1013904223);
            let row = format!(
                "<row id=\"{}\" kind=\"alpha\"><name>widget</name><value>{}</value></row>",
                v,
                v >> 3
            );
            markup.extend_from_slice(row.as_bytes());
            markup.push(10u8);
        }
        let prose = b"the quick brown fox jumps over the lazy dog, again and again. ".repeat(1200);
        let mixed: Vec<u8> = (0..40_000u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 17) as u8)
            .collect();
        for data in [&markup[..], &prose[..], &mixed[..]] {
            for p in [LzParams::balanced(), LzParams::max()] {
                let enc = encode_words_block(data, &p);
                assert_eq!(
                    enc,
                    encode_words_block(data, &p),
                    "encoder must be deterministic"
                );
                let mut out = Vec::new();
                decode_block(&enc, &mut out, data.len()).expect("decode");
                assert_eq!(out, data);
            }
        }
    }

    #[test]
    fn words_block_rejects_hostile_headers() {
        let data = b"some text with words here. ".repeat(200);
        let enc = encode_words_block(&data, &LzParams::balanced());
        // Declared tokenised length far beyond what the block could justify.
        let mut huge = Vec::new();
        huge.push(METHOD_LZ_WORDS);
        write_varint(&mut huge, u64::MAX / 2);
        huge.extend_from_slice(&enc[2..]);
        let mut out = Vec::new();
        assert!(decode_block(&huge, &mut out, data.len()).is_err());
        assert!(out.is_empty());
        // Truncated inner payload, and a method-6 byte with nothing after it.
        let mut out = Vec::new();
        assert!(decode_block(&enc[..enc.len() / 2], &mut out, data.len()).is_err());
        assert!(out.is_empty());
        let mut out = Vec::new();
        assert!(decode_block(&[METHOD_LZ_WORDS], &mut out, data.len()).is_err());
        assert!(out.is_empty());
        // A body that is not a word stream must be rejected, not decoded.
        let mut bad = Vec::new();
        bad.push(METHOD_LZ_WORDS);
        write_varint(&mut bad, 4);
        bad.push(METHOD_STORED);
        bad.extend_from_slice(b"abcd");
        let mut out = Vec::new();
        assert!(decode_block(&bad, &mut out, 4).is_err());
        assert!(out.is_empty());
        // Single-byte mutations of a valid word block: never a panic, never more
        // output than the block declares.
        for seed in 0..64u32 {
            let mut c = enc.clone();
            let idx = (seed as usize * 7919) % c.len();
            c[idx] ^= 0x5A;
            let mut out = Vec::new();
            let _ = decode_block(&c, &mut out, data.len());
            assert!(out.len() <= data.len(), "decoder over-wrote expected_len");
        }
    }

    #[test]
    fn corrupt_payloads_error_without_panic() {
        let data = b"abcabcabcabcabcabcabcabc".repeat(100);
        let enc = encode_block(&data, &LzParams::balanced());
        for seed in 0..64u32 {
            let mut c = enc.clone();
            let idx = (seed as usize * 7919) % c.len();
            c[idx] ^= 0x5A;
            let mut out = Vec::new();
            let _ = decode_block(&c, &mut out, data.len());
            assert!(out.len() <= data.len(), "decoder over-wrote expected_len");
        }
    }

    #[test]
    fn expected_len_is_enforced() {
        let data = b"xyz".repeat(100);
        let enc = encode_block(&data, &LzParams::balanced());
        let mut out = Vec::new();
        let r = decode_block(&enc, &mut out, 10);
        assert!(r.is_err(), "decoding into a shorter block must fail");
        assert!(out.is_empty(), "failed decode must leave no partial output");
    }

    #[test]
    fn encoder_is_deterministic() {
        let text = corpus();
        let a = encode_block(&text, &LzParams::balanced());
        let b = encode_block(&text, &LzParams::balanced());
        assert_eq!(a, b);
    }

    #[test]
    fn local_speed_smoke() {
        // Not a benchmark: a coarse guard against algorithmic regressions.
        let text = corpus();
        let t = Instant::now();
        let enc = encode_block(&text, &LzParams::balanced());
        let enc_ms = t.elapsed().as_millis();
        let t = Instant::now();
        let mut out = Vec::new();
        decode_block(&enc, &mut out, text.len()).unwrap();
        let dec_ms = t.elapsed().as_millis();
        assert_eq!(out, text);
        // Coarse guard against algorithmic blow-ups, run in the debug profile
        // under parallel test execution: generous on purpose, because a tight
        // bound here only produces flakes, not information.
        assert!(
            enc_ms < 60_000,
            "encode too slow: {enc_ms} ms for {} bytes",
            text.len()
        );
        assert!(dec_ms < 20_000, "decode too slow: {dec_ms} ms");
    }

    /// The four-word compare must answer exactly what the byte loop answers, for every
    /// length and every alignment: this is the whole safety argument for replacing three
    /// hand-written loops with it, because a caller's token stream keys on the number.
    #[test]
    fn swar_matches_byte_loop() {
        // Every length 0..=64 against a byte loop, at every start, for data that
        // matches to a chosen depth and then differs - and for data that matches all
        // the way to `max`, where the answer is `max` itself.
        for max in 0..=64usize {
            for start in 0..=max {
                for same in 0..=max {
                    let mut x = vec![0xAAu8; max + 40];
                    let mut y = vec![0xAAu8; max + 40];
                    // Make y agree on [0, same) and differ at `same` when it exists.
                    if same < max {
                        y[same] = 0x55;
                    }
                    // A difference before `start` must not be seen.
                    for i in 0..start {
                        y[i] = x[i];
                        x[i] = 0x11;
                        y[i] = 0x11;
                    }
                    let want = {
                        let mut n = start;
                        while n < max && x[n] == y[n] {
                            n += 1;
                        }
                        n
                    };
                    assert_eq!(
                        super::common_prefix_from(&x, &y, start, max),
                        want,
                        "max {max} start {start} same {same}"
                    );
                }
            }
        }
        // And the real shape: two overlapping windows of a pseudo-random buffer, which
        // is what the finder and the binary tree actually compare.
        let mut buf = vec![0u8; 4096];
        let mut s = 12345u64;
        for b in buf.iter_mut() {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            *b = (s >> 24) as u8;
        }
        for a in 0..64usize {
            for b in (a + 1)..96usize {
                for max in 0..=200usize.min(buf.len() - b) {
                    let want = {
                        let mut n = 0;
                        while n < max && buf[a + n] == buf[b + n] {
                            n += 1;
                        }
                        n
                    };
                    assert_eq!(
                        super::common_prefix_from(&buf[a..], &buf[b..], 0, max),
                        want,
                        "a {a} b {b} max {max}"
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod dict_tests {
    use super::*;

    fn dict_corpus() -> Vec<u8> {
        let mut v = Vec::new();
        for i in 0..3000 {
            v.extend_from_slice(
                format!(
                    "record {i:05}: status=active user=contributor-{} tag=worker\n",
                    i % 17
                )
                .as_bytes(),
            );
        }
        v
    }

    #[test]
    fn dictionary_block_roundtrips_and_beats_plain_lz() {
        let dict = dict_corpus();
        // A block that echoes dictionary material: exactly what a dictionary is
        // for (small files from the same family).
        let block = &dict[8000..8000 + 4096];
        let p = LzParams::balanced();
        let with = encode_dict_block(block, &p, &dict, 9);
        let without = encode_block(block, &p);
        assert_eq!(
            (with[0], with[2]),
            (METHOD_LZ_SELF, METHOD_LZ_DICT),
            "dictionary path must announce itself"
        );
        assert!(
            with.len() < without.len(),
            "dictionary payload {} should beat plain {}",
            with.len(),
            without.len()
        );
        let mut out = Vec::new();
        decode_block_with_dicts(&with, &mut out, block.len(), &|id| {
            if id == 9 {
                Some(&dict[..])
            } else {
                None
            }
        })
        .expect("decode with dictionary");
        assert_eq!(out, block);
    }

    #[test]
    fn missing_or_mismatched_dictionary_is_an_error_never_a_panic() {
        let dict = dict_corpus();
        let block = &dict[100..100 + 2048];
        let enc = encode_dict_block(block, &LzParams::balanced(), &dict, 3);

        let mut out = Vec::new();
        assert!(decode_block_with_dicts(&enc, &mut out, block.len(), &|_| None).is_err());
        assert!(out.is_empty(), "a failed decode must not leave output");

        // Same id, different bytes: rejected on the length check.
        let short = [7u8; 100];
        let mut out2 = Vec::new();
        assert!(
            decode_block_with_dicts(&enc, &mut out2, block.len(), &|_| Some(&short[..])).is_err()
        );

        // A decoder without dictionary support refuses the method outright.
        let mut out3 = Vec::new();
        assert!(decode_block(&enc, &mut out3, block.len()).is_err());
    }

    /// The scratch window that holds `dictionary ++ block` between calls is
    /// keyed on the dictionary's *content*, not just the index object's address.
    ///
    /// The one-shot `encode_dict_block` builds a fresh index per call, and the
    /// allocator hands the same address back for the next call. Keyed on the
    /// address alone, a block could be coded against the previous dictionary:
    /// fuzzing found this as `match distance beyond block start`, because a
    /// match reached into bytes the decoder's dictionary does not have. Two
    /// dictionaries of the same length, used alternately, reproduce it.
    #[test]
    fn dict_window_is_keyed_by_content_not_address() {
        let p = LzParams::balanced();
        // Same length, different bytes, and blocks that echo each dictionary, so
        // a stale window would produce matches into the wrong dictionary.
        let a = dict_corpus();
        let mut b = a.clone();
        for (i, byte) in b.iter_mut().enumerate() {
            *byte = byte.wrapping_add(1 + (i % 7) as u8);
        }
        let block_a = &a[8000..8000 + 2048];
        let block_b = &b[12000..12000 + 2048];
        for _ in 0..4 {
            for (dict, block) in [(&a, block_a), (&b, block_b)] {
                let payload = encode_dict_block(block, &p, dict, 9);
                let mut out = Vec::new();
                let look = |id: u32| if id == 9 { Some(&dict[..]) } else { None };
                decode_block_with_dicts(&payload, &mut out, block.len(), &look)
                    .expect("a dictionary block must decode with its own dictionary");
                assert_eq!(out, block, "dictionary round-trip mismatch");
            }
        }
    }

    #[test]
    fn dictionary_block_decodes_only_from_the_dictionary_window() {
        // Truncating the dictionary by one byte must not silently decode: the
        // header pins the length.
        let dict = dict_corpus();
        let block = &dict[40..40 + 1024];
        let enc = encode_dict_block(block, &LzParams::greedy(), &dict, 5);
        let short = &dict[..dict.len() - 1];
        let mut out = Vec::new();
        assert!(decode_block_with_dicts(&enc, &mut out, block.len(), &|_| Some(short)).is_err());
    }

}
